defmodule TermelixWeb.AgentControllerTest do
  @moduledoc """
  The agent surface, and above all what a key must NOT be able to do.

  A scoped credential is only worth something if every widening is closed: a key must not reach
  a host it does not name, a host its owner does not own, a verb it was not granted, or any of
  the human-only surface. Each of those is a separate test here, because each is a separate
  mistake someone could make later — and a key that quietly works everywhere is
  indistinguishable from a key that works correctly until the day it matters.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, AgentInbox, ApiKeys, Hosts, RateLimiter, WebApproval}
  alias Termelix.Tmux.Watcher

  setup do
    {:ok, user, _} = Accounts.register_user("agent-#{unique()}", "password-123-abc")
    {:ok, other, _} = Accounts.register_user("agent-o-#{unique()}", "password-123-abc")

    {:ok, host} = create_host(user.id, "in-scope")
    {:ok, unscoped} = create_host(user.id, "not-in-scope")
    {:ok, foreign} = create_host(other.id, "someone-elses")

    {:ok, _key, read_token} =
      ApiKeys.create(user.id, %{name: "reader", scopes: ["tmux:read"], host_ids: [host.id]})

    {:ok, _key, write_token} =
      ApiKeys.create(user.id, %{
        name: "writer",
        scopes: ["tmux:read", "tmux:write"],
        host_ids: [host.id]
      })

    {:ok, _key, full_token} =
      ApiKeys.create(user.id, %{
        name: "full",
        scopes: ["tmux:read", "tmux:write", "tmux:wait"],
        host_ids: [host.id]
      })

    %{
      user: user,
      host: host,
      unscoped: unscoped,
      foreign: foreign,
      read_token: read_token,
      write_token: write_token,
      full_token: full_token
    }
  end

  defp unique, do: System.unique_integer([:positive])

  defp create_host(user_id, name) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: 22,
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  defp with_key(token), do: put_req_header(build_conn(), "authorization", "Bearer #{token}")

  describe "authentication" do
    test "no key is 401" do
      assert build_conn() |> get("/agent/hosts") |> json_response(401)
    end

    test "a bad key is 401, and says nothing about which part was wrong" do
      body = with_key("tmx_nope") |> get("/agent/hosts") |> json_response(401)
      assert body["error"] == "Invalid API key"
    end

    test "the X-Api-Key header works too — a shell script and an MCP client reach for
          different ones and neither is wrong",
         ctx do
      assert build_conn()
             |> put_req_header("x-api-key", ctx.read_token)
             |> get("/agent/hosts")
             |> json_response(200)
    end

    test "an expired key is refused, and SAYS it expired", ctx do
      past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()

      {:ok, _key, token} =
        ApiKeys.create(ctx.user.id, %{
          name: "stale",
          scopes: ["tmux:read"],
          host_ids: [ctx.host.id],
          expires_at: past
        })

      body = with_key(token) |> get("/agent/hosts") |> json_response(401)
      # Distinct from "invalid": conflating them sends whoever is debugging the agent looking
      # for a typo.
      assert body["error"] =~ "expired"
    end
  end

  describe "host scope — the boundary the whole feature rests on" do
    test "a key sees only the hosts it names", ctx do
      body = with_key(ctx.read_token) |> get("/agent/hosts") |> json_response(200)

      names = Enum.map(body["hosts"], & &1["name"])
      assert names == ["in-scope"]
      refute "not-in-scope" in names
      refute "someone-elses" in names
    end

    test "the host list is a four-field projection, and that is the only thing keeping
          credentials out of it",
         ctx do
      # `Termelix.Agent.hosts/1` reads rows with `decrypt: false`, which is a DEK/cost choice
      # and NOT a safety property: `Hosts.list_for_user/2` documents it as leaving secret
      # columns "as stored (ciphertext envelopes or legacy plaintext)". So the struct behind
      # this call may well hold a readable password, and the only reason none reaches the wire
      # is the explicit map. Widen it and the guarantee is gone silently — hence this test, on
      # both doors (see mcp_controller_test.exs for the MCP half).
      body = with_key(ctx.read_token) |> get("/agent/hosts") |> json_response(200)

      assert [host] = body["hosts"]
      assert Map.keys(host) |> Enum.sort() == ["folder", "id", "name", "tmuxMonitor"]

      for secret <- ~w(password key keyPassword username ip port authType) do
        refute Map.has_key?(host, secret), "GET /agent/hosts leaked #{secret}"
      end
    end

    test "a host the key does not name is refused", ctx do
      assert with_key(ctx.read_token)
             |> get("/agent/hosts/#{ctx.unscoped.id}/panes")
             |> json_response(403)
    end

    test "another user's host is refused with the SAME status as an out-of-scope one", ctx do
      # Both 403, deliberately. Different statuses would let a key enumerate which host ids
      # exist by comparing the answers.
      assert with_key(ctx.read_token)
             |> get("/agent/hosts/#{ctx.foreign.id}/panes")
             |> json_response(403)

      assert with_key(ctx.read_token)
             |> get("/agent/hosts/999999/panes")
             |> json_response(403)
    end

    test "a key cannot be created naming someone else's host", ctx do
      # Refused, not silently narrowed: quietly issuing a key that does less than asked is how
      # an automation gets debugged for an hour before anyone looks at the key.
      assert {:error, {:hosts_not_owned, [id]}} =
               ApiKeys.create(ctx.user.id, %{
                 name: "sneaky",
                 scopes: ["tmux:read"],
                 host_ids: [ctx.foreign.id]
               })

      assert id == ctx.foreign.id
    end
  end

  describe "verb scope" do
    test "a read key cannot dispatch", ctx do
      body =
        with_key(ctx.read_token)
        |> post("/agent/hosts/#{ctx.host.id}/dispatch", %{paneId: "%1", command: "ls"})
        |> json_response(403)

      assert body["error"] =~ "tmux:write"
    end

    test "a read key cannot send keys", ctx do
      assert with_key(ctx.read_token)
             |> post("/agent/hosts/#{ctx.host.id}/send-keys", %{paneId: "%1", text: "y"})
             |> json_response(403)
    end

    test "a write key still cannot wait — that is its own scope", ctx do
      # A wait holds a connection for minutes. Handing that out is a resource decision, not a
      # data-access one, so it is not implied by read or write.
      assert with_key(ctx.write_token)
             |> post("/agent/hosts/#{ctx.host.id}/wait", %{paneId: "%1"})
             |> json_response(403)
    end

    test "an unknown scope cannot be granted at all", ctx do
      assert {:error, {:unknown_scopes, ["hosts:write"]}} =
               ApiKeys.create(ctx.user.id, %{
                 name: "too much",
                 scopes: ["hosts:write"],
                 host_ids: [ctx.host.id]
               })
    end

    test "a key with no scopes is refused at creation, not left useless", ctx do
      assert {:error, :scopes_required} =
               ApiKeys.create(ctx.user.id, %{name: "empty", scopes: [], host_ids: [ctx.host.id]})
    end
  end

  describe "the human-only surface stays human-only" do
    test "an API key cannot mint another API key", ctx do
      # If it could, every scope boundary would be decorative: a narrow key would simply issue
      # itself a broad one.
      assert with_key(ctx.write_token)
             |> post("/api-keys", %{name: "escalated", scopes: ["tmux:write"]})
             |> json_response(401)
    end

    test "an API key cannot read hosts through the human API", ctx do
      assert with_key(ctx.read_token) |> get("/host/db/host") |> json_response(401)
    end

    test "an API key cannot reach the admin surface", ctx do
      assert with_key(ctx.write_token) |> get("/audit-logs") |> json_response(401)
    end
  end

  describe "revocation reaches API keys" do
    test "a revoked user's key stops working", ctx do
      # The surface that would have made the other four pointless. A key is long-lived by
      # design and carries no session, so stopping a user's terminals, tunnels, pooled
      # connections and watchers left the one credential that can re-open all of it working.
      assert with_key(ctx.read_token) |> get("/agent/hosts") |> json_response(200)

      assert %{keys: keys} = Termelix.Revocation.revoke_user(ctx.user.id, :test)
      assert keys >= 1

      assert with_key(ctx.read_token) |> get("/agent/hosts") |> json_response(401)
    end

    test "the key ROW survives, so the audit trail still explains what it did", ctx do
      Termelix.Revocation.revoke_user(ctx.user.id, :test)

      # Deactivated, not deleted: the row is the link between an action in the audit log and
      # the credential that took it, and destroying it erases what a revocation most needs to
      # explain afterwards.
      keys = ApiKeys.list_for_user(ctx.user.id)
      assert keys != []
      assert Enum.all?(keys, &(&1.isActive == false))
    end

    test "one user's revocation does not touch another's keys", ctx do
      {:ok, other, _} = Accounts.register_user("rev-k-#{unique()}", "password-123-abc")
      {:ok, other_host} = create_host(other.id, "theirs")

      {:ok, _k, other_token} =
        ApiKeys.create(other.id, %{
          name: "theirs",
          scopes: ["tmux:read"],
          host_ids: [other_host.id]
        })

      Termelix.Revocation.revoke_user(ctx.user.id, :test)

      assert with_key(other_token) |> get("/agent/hosts") |> json_response(200)
    end
  end

  describe "concurrent waits are bounded" do
    setup ctx do
      # A wait-capable key, and the wait table ready to be seeded directly. Holding a cap by
      # inserting the counter beats opening real connections: the property under test is the
      # counter, and N held HTTP requests would make this a slow test of Bandit.
      {:ok, _k, _token} =
        ApiKeys.create(ctx.user.id, %{
          name: "waiter",
          scopes: ["tmux:wait"],
          host_ids: [ctx.host.id]
        })

      key = ApiKeys.list_for_user(ctx.user.id) |> Enum.find(&(&1.name == "waiter"))
      Termelix.Agent.ensure_wait_table()

      on_exit(fn ->
        for k <- [:node, {:user, ctx.user.id}, {:pane, ctx.user.id, "%1"}] do
          :ets.delete(:termelix_agent_waits, k)
        end
      end)

      %{key: key}
    end

    test "a ninth simultaneous wait for one user is refused rather than pinning a connection",
         ctx do
      # A wait holds a connection for up to fifteen minutes and is exempt from the per-host
      # command budget, so without this it had NO bound: an agent in a loop pins one Bandit
      # process per call, indefinitely.
      :ets.insert(:termelix_agent_waits, {{:user, ctx.user.id}, 8})

      assert {:error, :too_many_waits} =
               Termelix.Agent.wait(ctx.key, ctx.host.id, "%1", timeout_ms: 100)

      assert Termelix.Agent.status(:too_many_waits) == 429

      # And the slot is given back, so a finished wait does not leak the budget. A row at zero
      # is deleted rather than left behind (see `release_counter/1`), so the table does not grow
      # forever with one row per user or pane that has EVER waited — the row's absence is what
      # "given back" means now, not a lingering `0`.
      :ets.insert(:termelix_agent_waits, {{:user, ctx.user.id}, 0})
      Termelix.Agent.wait(ctx.key, ctx.host.id, "%1", timeout_ms: 100)
      assert :ets.lookup(:termelix_agent_waits, {:user, ctx.user.id}) == []
    end

    test "a fifth wait on the SAME pane is refused even under the user ceiling", ctx do
      # The per-pane cap catches the case the per-user cap cannot: one runaway loop pinning
      # every slot it is allowed against a single pane.
      :ets.insert(:termelix_agent_waits, {{:pane, ctx.user.id, "%1"}, 4})

      assert {:error, :too_many_waits_pane} =
               Termelix.Agent.wait(ctx.key, ctx.host.id, "%1", timeout_ms: 100)

      assert Termelix.Agent.status(:too_many_waits_pane) == 429
    end

    test "a node-wide ceiling refuses a wait even when the user is well under theirs", ctx do
      # Many users at eight each still add up to more connections than the node should hold, so
      # there is a ceiling above all of them.
      :ets.insert(:termelix_agent_waits, {:node, 128})

      assert {:error, :too_many_waits_node} =
               Termelix.Agent.wait(ctx.key, ctx.host.id, "%1", timeout_ms: 100)

      assert Termelix.Agent.status(:too_many_waits_node) == 429
    end
  end

  describe "wait-output and dispatch-wait guard their inputs" do
    test "wait-output refuses a regex param rather than compiling it", ctx do
      # A caller-supplied pattern against a live stream is a ReDoS the server would wear, so a
      # regex param is a 400 — never silently ignored, which would leave the caller waiting for a
      # marker that never appears.
      body =
        with_key(ctx.full_token)
        |> post("/agent/hosts/#{ctx.host.id}/wait-output", %{
          paneId: "%1",
          match: "DONE",
          regex: ".*"
        })
        |> json_response(400)

      assert body["error"] =~ "regex" or body["error"] =~ "literal"
    end

    test "wait-output refuses a marker longer than 200 characters", ctx do
      assert with_key(ctx.full_token)
             |> post("/agent/hosts/#{ctx.host.id}/wait-output", %{
               paneId: "%1",
               match: String.duplicate("x", 201)
             })
             |> json_response(400)
    end

    test "wait-output needs the wait scope, which read+write does not imply", ctx do
      assert with_key(ctx.write_token)
             |> post("/agent/hosts/#{ctx.host.id}/wait-output", %{paneId: "%1", match: "DONE"})
             |> json_response(403)
    end

    test "wait-output is bounded by the same wait cap", ctx do
      Termelix.Agent.ensure_wait_table()
      :ets.insert(:termelix_agent_waits, {{:user, ctx.user.id}, 8})
      on_exit(fn -> :ets.delete(:termelix_agent_waits, {:user, ctx.user.id}) end)

      assert with_key(ctx.full_token)
             |> post("/agent/hosts/#{ctx.host.id}/wait-output", %{paneId: "%1", match: "DONE"})
             |> json_response(429)
    end

    test "dispatch-wait needs BOTH write and wait — a write-only key is refused", ctx do
      assert with_key(ctx.write_token)
             |> post("/agent/hosts/#{ctx.host.id}/dispatch-wait", %{paneId: "%1", command: "ls"})
             |> json_response(403)
    end

    test "dispatch-wait rejects a multi-line command like plain dispatch does", ctx do
      assert with_key(ctx.full_token)
             |> post("/agent/hosts/#{ctx.host.id}/dispatch-wait", %{
               paneId: "%1",
               command: "ls\nrm -rf /"
             })
             |> json_response(400)
    end
  end

  describe "the timeout clamp is echoed, not silent" do
    test "timeout_info reports the effective value and whether it clamped" do
      # A silent clamp is indistinguishable from a wedged worker, so both doors read this.
      assert %{effective: 900_000, clamped: true} =
               TermelixWeb.AgentParams.timeout_info(5_000_000)

      assert %{effective: 120_000, clamped: false} =
               TermelixWeb.AgentParams.timeout_info(120_000)

      assert %{effective: 300_000, clamped: false} =
               TermelixWeb.AgentParams.timeout_info("garbage")
    end

    test "a wait echoes the effective timeout it actually used", ctx do
      {:ok, _k, _t} =
        ApiKeys.create(ctx.user.id, %{
          name: "echoer",
          scopes: ["tmux:wait"],
          host_ids: [ctx.host.id]
        })

      key = ApiKeys.list_for_user(ctx.user.id) |> Enum.find(&(&1.name == "echoer"))

      assert {:ok, payload} =
               Termelix.Agent.wait(key, ctx.host.id, "%1",
                 timeout_ms: 250,
                 timeout_clamped: false
               )

      assert payload.timedOut == true
      assert payload.effectiveTimeoutMs == 250
      assert payload.timeoutClamped == false
    end
  end

  describe "the awaiting-input inbox" do
    setup ctx do
      # A recording tmux host, so the answer path's re-capture and send-keys have somewhere real
      # to land — the answer verb types into a live terminal, and 409 vs success both hinge on
      # what a capture returns.
      {port, daemon, sink, capture} = recording_tmux_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, rhost} =
        Hosts.create_host(ctx.user.id, %{
          name: "inbox-host",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, _k, read} =
        ApiKeys.create(ctx.user.id, %{name: "ibx-r", scopes: ["tmux:read"], host_ids: [rhost.id]})

      {:ok, _k, write} =
        ApiKeys.create(ctx.user.id, %{
          name: "ibx-w",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [rhost.id]
        })

      on_exit(fn -> Watcher.stop(ctx.user.id, rhost.id) end)
      %{rhost: rhost, ibx_read: read, ibx_write: write, sink: sink, capture: capture}
    end

    test "list returns the user's blocked panes, scoped to the key's hosts", ctx do
      item = seed_item(ctx)

      body = with_key(ctx.ibx_read) |> get("/agent/inbox") |> json_response(200)
      assert [req] = body["requests"]
      assert req["id"] == item.id
      assert req["paneId"] == "%1"
      assert req["options"] == [%{"n" => 1, "label" => "Yes"}, %{"n" => 2, "label" => "No"}]
    end

    test "a read-only key cannot answer — that is tmux:write", ctx do
      item = seed_item(ctx)

      body =
        with_key(ctx.ibx_read)
        |> post("/agent/inbox/#{item.id}/answer", %{option: 2})
        |> json_response(403)

      assert body["error"] =~ "tmux:write"
      # And nothing was typed at the pane.
      refute Enum.any?(Agent.get(ctx.sink, & &1), &String.contains?(&1, "send-keys"))
    end

    test "a matching option answer succeeds and sends the digit", ctx do
      Agent.update(ctx.capture, fn _ -> "Choose an option\n❯ 1. Yes\n  2. No\n" end)
      item = seed_item(ctx)

      body =
        with_key(ctx.ibx_write)
        |> post("/agent/inbox/#{item.id}/answer", %{option: 2})
        |> json_response(200)

      assert body["status"] == "answered"
      assert sent_literal?(ctx.sink, "2")
    end

    test "answering a prompt that has changed is a 409, and sends nothing — the first 409", ctx do
      # The screen no longer shows option 2, so the answer must be refused rather than fired at a
      # dialog that is gone.
      Agent.update(ctx.capture, fn _ -> "user@host:~$ \n" end)
      item = seed_item(ctx)

      body =
        with_key(ctx.ibx_write)
        |> post("/agent/inbox/#{item.id}/answer", %{option: 2})
        |> json_response(409)

      assert body["error"] =~ "terminal" or body["error"] =~ "changed"
      refute Enum.any?(Agent.get(ctx.sink, & &1), &String.contains?(&1, "send-keys"))
    end

    test "an unknown item id is a 404", ctx do
      assert with_key(ctx.ibx_write)
             |> post("/agent/inbox/999999/answer", %{option: 1})
             |> json_response(404)
    end

    test "a request with no choice is a 400", ctx do
      item = seed_item(ctx)

      assert with_key(ctx.ibx_write)
             |> post("/agent/inbox/#{item.id}/answer", %{})
             |> json_response(400)
    end

    test "one key cannot answer another user's item", ctx do
      {:ok, other, _} = Accounts.register_user("ibx-o-#{unique()}", "password-123-abc")
      {:ok, other_host} = create_host(other.id, "theirs")

      {:ok, item, :created} =
        AgentInbox.observe_awaiting(other.id, other_host.id, "%1", %{prompt_text: "theirs"})

      # ctx.user's key does not own the item -> 404, the same as a missing one.
      assert with_key(ctx.ibx_write)
             |> post("/agent/inbox/#{item.id}/answer", %{text: "no"})
             |> json_response(404)
    end
  end

  describe "the deliver-on-idle prompt queue" do
    setup ctx do
      {port, daemon, sink, _capture} = recording_tmux_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, rhost} =
        Hosts.create_host(ctx.user.id, %{
          name: "pq-host",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, _k, read} =
        ApiKeys.create(ctx.user.id, %{name: "pq-r", scopes: ["tmux:read"], host_ids: [rhost.id]})

      {:ok, _k, write} =
        ApiKeys.create(ctx.user.id, %{
          name: "pq-w",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [rhost.id]
        })

      on_exit(fn ->
        Watcher.stop(ctx.user.id, rhost.id)
        Termelix.PromptQueue.stop(ctx.user.id)
      end)

      %{rhost: rhost, pq_read: read, pq_write: write, pq_sink: sink}
    end

    test "enqueue queues a prompt for a shell pane", ctx do
      body =
        with_key(ctx.pq_write)
        |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "run the tests"})
        |> json_response(200)

      assert body["paneId"] == "%1"
      assert body["queued"] == 1
    end

    test "a read key cannot enqueue — that is tmux:write", ctx do
      body =
        with_key(ctx.pq_read)
        |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "nope"})
        |> json_response(403)

      assert body["error"] =~ "tmux:write"
    end

    test "a multi-line prompt is a 400", ctx do
      body =
        with_key(ctx.pq_write)
        |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "a\nb"})
        |> json_response(400)

      assert body["error"] =~ "single line"
    end

    test "list is a read and returns the redacted queued prompts", ctx do
      with_key(ctx.pq_write)
      |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "queued one"})
      |> json_response(200)

      body =
        with_key(ctx.pq_read) |> get("/agent/hosts/#{ctx.rhost.id}/prompts") |> json_response(200)

      assert [prompt] = body["prompts"]
      assert prompt["paneId"] == "%1"
      assert prompt["textLength"] == 10
      # The redacted listing never carries the full text under a `text` key.
      refute Map.has_key?(prompt, "text")
    end

    test "cancel removes a queued prompt by id", ctx do
      with_key(ctx.pq_write)
      |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "cancel me"})
      |> json_response(200)

      listed =
        with_key(ctx.pq_read) |> get("/agent/hosts/#{ctx.rhost.id}/prompts") |> json_response(200)

      [%{"id" => id}] = listed["prompts"]

      body =
        with_key(ctx.pq_write)
        |> delete("/agent/hosts/#{ctx.rhost.id}/prompts/#{id}")
        |> json_response(200)

      assert body["cancelled"] == true

      empty =
        with_key(ctx.pq_read) |> get("/agent/hosts/#{ctx.rhost.id}/prompts") |> json_response(200)

      assert empty["prompts"] == []
    end

    test "a full queue is a 429 and keeps the 16 already queued", ctx do
      for n <- 1..16 do
        assert with_key(ctx.pq_write)
               |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "p#{n}"})
               |> json_response(200)
      end

      assert with_key(ctx.pq_write)
             |> post("/agent/hosts/#{ctx.rhost.id}/prompts", %{paneId: "%1", text: "overflow"})
             |> json_response(429)

      listed =
        with_key(ctx.pq_read) |> get("/agent/hosts/#{ctx.rhost.id}/prompts") |> json_response(200)

      assert length(listed["prompts"]) == 16
    end
  end

  describe "key lifecycle" do
    test "the token is returned exactly once and never again", ctx do
      conn = login_conn(ctx.user)

      created =
        conn
        |> post("/api-keys", %{name: "once", scopes: ["tmux:read"], hostIds: [ctx.host.id]})
        |> json_response(200)

      assert String.starts_with?(created["token"], "tmx_")
      assert created["warning"] =~ "once"

      listed = login_conn(ctx.user) |> get("/api-keys") |> json_response(200)
      key = Enum.find(listed["keys"], &(&1["name"] == "once"))

      assert key
      # The prefix, so a human can tell keys apart — and nothing that could be replayed.
      assert key["keyPrefix"]
      refute Map.has_key?(key, "token")
      refute Map.has_key?(key, "keyHash")
    end

    test "a deleted key stops working immediately", ctx do
      {:ok, key, token} =
        ApiKeys.create(ctx.user.id, %{
          name: "doomed",
          scopes: ["tmux:read"],
          host_ids: [ctx.host.id]
        })

      assert with_key(token) |> get("/agent/hosts") |> json_response(200)
      :ok = ApiKeys.delete(ctx.user.id, key.id)
      assert with_key(token) |> get("/agent/hosts") |> json_response(401)
    end

    test "one user cannot delete another user's key", ctx do
      {:ok, key, token} =
        ApiKeys.create(ctx.user.id, %{
          name: "mine",
          scopes: ["tmux:read"],
          host_ids: [ctx.host.id]
        })

      {:ok, thief, _} = Accounts.register_user("thief-#{unique()}", "password-123-abc")
      :ok = ApiKeys.delete(thief.id, key.id)

      # Still works: the delete was scoped to the caller and matched nothing.
      assert with_key(token) |> get("/agent/hosts") |> json_response(200)
    end
  end

  # The recorded command is `/bin/sh -c '<escaped tmux script>'`; unwrap it before asserting on
  # the `send-keys -l '<text>'` the answer produced.
  defp sent_literal?(sink, text) do
    sink
    |> Agent.get(& &1)
    |> Enum.map(&unwrap_script/1)
    |> Enum.any?(&String.contains?(&1, "-l '#{text}'"))
  end

  defp unwrap_script("/bin/sh -c " <> quoted) do
    quoted
    |> binary_part(1, byte_size(quoted) - 2)
    |> String.replace("'\\''", "'")
  end

  defp unwrap_script(other), do: other

  defp seed_item(ctx, opts \\ []) do
    {:ok, item, :created} =
      AgentInbox.observe_awaiting(ctx.user.id, ctx.rhost.id, "%1", %{
        prompt_text: Keyword.get(opts, :prompt, "Choose an option"),
        options: Keyword.get(opts, :options, [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}])
      })

    item
  end

  # A tmux host that answers the overview with a fixture and the capture with whatever the test
  # set, recording every command so the answer path's send-keys (or absence of one) is assertable.
  defp recording_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_ibx_ctl_#{unique()}")
    File.mkdir_p!(dir)

    {_, 0} =
      System.cmd("ssh-keygen", [
        "-t",
        "ed25519",
        "-f",
        Path.join(dir, "ssh_host_ed25519_key"),
        "-N",
        "",
        "-q"
      ])

    sink = start_supervised!({Agent, fn -> [] end}, id: {:sink, unique()})

    capture =
      start_supervised!({Agent, fn -> "Do you want to proceed? [y/N]" end}, id: {:cap, unique()})

    handler = fn command ->
      cmd = to_string(command)
      Agent.update(sink, &[cmd | &1])

      cond do
        String.contains?(cmd, "TERMELIX-TMUX:version") -> {:ok, overview_fixture()}
        String.contains?(cmd, "capture-pane -p -J -t") -> {:ok, Agent.get(capture, & &1)}
        true -> {:ok, ""}
      end
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler}
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, sink, capture}
  end

  defp overview_fixture do
    sep = Termelix.Tmux.sep()
    line = fn fields -> Enum.join(fields, sep) <> "\n" end

    "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
      "===TERMELIX-TMUX:sessions===\n" <>
      line.(["work", "1710000000", "1710000500", "1"]) <>
      "===TERMELIX-TMUX:windows===\n" <>
      line.(["work", "0", "1", "editor"]) <>
      "===TERMELIX-TMUX:panes===\n" <>
      line.(["work", "0", "%1", "1", "1250", "0", "80", "24", "bash", "/home/t", "s"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1250     1  0.0  0.1  1000 bash\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%1===\nDo you want to proceed? [y/N]\n"
  end

  describe "web approval (Feature 4)" do
    setup do
      WebApproval.reset_all()
      RateLimiter.reset_all()
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      on_exit(fn ->
        Application.delete_env(:termelix, :web_approval_enabled)
        Application.delete_env(:termelix, :web_approval_default_on)
        WebApproval.reset_all()
      end)

      :ok
    end

    test "a gated write verb answers 202 with the code (and NOT the generic error)", ctx do
      body =
        with_key(ctx.write_token)
        |> post("/agent/hosts/#{ctx.host.id}/dispatch", %{paneId: "%1", command: "ls"})
        |> json_response(202)

      assert body["ok"] == false
      assert body["error"] == "approval_required"
      assert body["code"] =~ ~r/^[0-9A-F]{4}-[0-9A-F]{4}$/
      assert body["hostId"] == ctx.host.id
      assert body["approvalId"]
      assert body["expiresAt"]
      assert body["scope"]
    end

    test "a read verb on the same protected host is NOT gated", ctx do
      # `hosts/1` gates on nothing, so an agent's own discovery never trips approval.
      assert with_key(ctx.read_token) |> get("/agent/hosts") |> json_response(200)
    end

    test "the long-poll route times out as a 200, echoing the clamp", ctx do
      pending = WebApproval.ensure_pending(agent_key(ctx.write_token), ctx.host)
      {:error, {:approval_required, meta}} = pending

      body =
        with_key(ctx.write_token)
        |> post("/agent/approvals/#{meta.approvalId}/wait", %{timeoutMs: 50})
        |> json_response(200)

      assert body["ok"] == true
      assert body["approvalId"] == meta.approvalId
      assert body["timedOut"] == true
      assert body["effectiveTimeoutMs"] == 50
    end

    test "an unknown approval id is a 404 with no enumeration oracle", ctx do
      body =
        with_key(ctx.write_token)
        |> post("/agent/approvals/nope-nope-nope/wait", %{timeoutMs: 50})
        |> json_response(404)

      assert body["error"]
    end

    test "end to end: gated dispatch → 202 → human approves → retry passes the gate", ctx do
      first =
        with_key(ctx.write_token)
        |> post("/agent/hosts/#{ctx.host.id}/dispatch", %{paneId: "%1", command: "ls"})
        |> json_response(202)

      # The human reproduces the code in the SPA.
      {:ok, _} = WebApproval.approve(ctx.user.id, first["approvalId"], first["code"], "this_host")

      # The agent's long-poll now returns approved.
      wait =
        with_key(ctx.write_token)
        |> post("/agent/approvals/#{first["approvalId"]}/wait", %{timeoutMs: 2_000})
        |> json_response(200)

      assert wait["decision"] == "approved"

      # And the retried dispatch is no longer gated — it reaches the SSH layer (and fails there,
      # with no real host), which is the point: it is NOT a 202 any more.
      retry =
        with_key(ctx.write_token)
        |> post("/agent/hosts/#{ctx.host.id}/dispatch", %{paneId: "%1", command: "ls"})

      assert retry.status != 202
    end
  end

  describe "dryRun on write verbs" do
    setup ctx do
      WebApproval.reset_all()
      RateLimiter.reset_all()

      # A recording host: a dry run must leave its command log EMPTY, which is the proof that it
      # opened no SSH and typed nothing.
      {port, daemon, sink, _capture} = recording_tmux_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, rhost} =
        Hosts.create_host(ctx.user.id, %{
          name: "dry-host",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, _k, write} =
        ApiKeys.create(ctx.user.id, %{
          name: "dry-w",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [rhost.id]
        })

      {:ok, _k, full} =
        ApiKeys.create(ctx.user.id, %{
          name: "dry-f",
          scopes: ["tmux:read", "tmux:write", "tmux:wait"],
          host_ids: [rhost.id]
        })

      on_exit(fn ->
        Application.delete_env(:termelix, :web_approval_enabled)
        Application.delete_env(:termelix, :web_approval_default_on)
        WebApproval.reset_all()
        RateLimiter.reset_all()
        Watcher.stop(ctx.user.id, rhost.id)
        Termelix.PromptQueue.stop(ctx.user.id)
      end)

      %{rhost: rhost, dry_write: write, dry_full: full, dry_sink: sink}
    end

    # Every write verb on the REST door, with valid input and `dryRun: true`.
    defp dry_requests(ctx) do
      base = "/agent/hosts/#{ctx.rhost.id}"

      [
        {"ensure_session", :post, "#{base}/sessions", %{session: "dry-run"}},
        {"dispatch", :post, "#{base}/dispatch", %{paneId: "%1", command: "ls"}},
        {"send_keys", :post, "#{base}/send-keys", %{paneId: "%1", text: "y"}},
        {"dispatch_wait", :post, "#{base}/dispatch-wait", %{paneId: "%1", command: "ls"}},
        {"enqueue_prompt", :post, "#{base}/prompts", %{paneId: "%1", text: "go"}},
        {"cancel_queued", :delete, "#{base}/prompts/nope", %{}}
      ]
    end

    defp dry_call(token, method, path, params) do
      conn = with_key(token)
      params = Map.put(params, :dryRun, true)

      case method do
        :post -> post(conn, path, params)
        :delete -> delete(conn, path, params)
      end
    end

    defp audit_actions(user_id) do
      import Ecto.Query

      Termelix.Repo.all(
        from a in Termelix.Schema.AuditLog, where: a.userId == ^user_id, select: a.action
      )
    end

    test "every write verb answers a dry run without touching the host", ctx do
      for {verb, method, path, params} <- dry_requests(ctx) do
        body = dry_call(ctx.dry_full, method, path, params) |> json_response(200)

        assert body["ok"] == true, verb
        assert body["dryRun"] == true, verb
        assert body["verb"] == verb
        assert body["hostId"] == ctx.rhost.id
        assert body["approval"] == "not_required"
        assert body["budget"]["allowed"] == true
        assert is_map(body["target"])
        assert is_list(body["reasons"])
      end

      # No SSH exec reached the host, so nothing was typed, created or captured.
      assert Agent.get(ctx.dry_sink, & &1) == []

      # Each dry run is audited AS a dry run, and no real action row exists.
      actions = audit_actions(ctx.user.id)

      for verb <- ~w(ensure_session dispatch send_keys dispatch_wait enqueue_prompt cancel_queued) do
        assert "agent_#{verb}_dry_run" in actions
      end

      refute Enum.any?(actions, &(&1 in ~w(agent_ensure_session agent_dispatch agent_send_keys
                                            agent_dispatch_wait)))

      # Enqueue did not start a prompt queue, let alone queue anything.
      assert Termelix.PromptQueue.whereis(ctx.user.id) == nil
    end

    test "valid input on a clean host would run; the budget is not charged", ctx do
      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "%1",
          command: "ls"
        })
        |> json_response(200)

      assert body["wouldRun"] == true
      assert body["reasons"] == []
      assert body["budget"] == %{"allowed" => true, "wouldCharge" => true}
      # No watcher snapshot exists and a dry run never polls, so the pane is unknown.
      assert body["target"] == %{"paneId" => "%1", "known" => nil}

      # Well past the 60-per-minute budget: dry runs never spend a token.
      for _ <- 1..65 do
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "%1",
          command: "ls"
        })
      end

      assert RateLimiter.check_orchestrate(ctx.user.id, ctx.rhost.id) == :ok
    end

    test "bad input is reported as reasons, all at once, not as an error", ctx do
      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "nope",
          command: "a\nb"
        })
        |> json_response(200)

      assert body["wouldRun"] == false
      codes = Enum.map(body["reasons"], & &1["code"])
      assert "invalid_pane" in codes
      assert "multiline_command" in codes
      assert Enum.all?(body["reasons"], &is_binary(&1["message"]))
    end

    test "an exhausted budget is a reason, with the retry-after", ctx do
      for _ <- 1..60, do: RateLimiter.record_orchestrate(ctx.user.id, ctx.rhost.id)

      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/send-keys", %{
          paneId: "%1",
          text: "y"
        })
        |> json_response(200)

      assert body["wouldRun"] == false
      assert body["budget"]["allowed"] == false
      assert body["budget"]["retryAfterSeconds"] > 0
      assert Enum.map(body["reasons"], & &1["code"]) == ["rate_limited"]
    end

    test "a full wait cap is a reason for dispatch-wait, and no slot is claimed", ctx do
      Termelix.Agent.ensure_wait_table()
      key = {:pane, ctx.user.id, "%1"}
      :ets.insert(:termelix_agent_waits, {key, 4})
      on_exit(fn -> :ets.delete(:termelix_agent_waits, key) end)

      body =
        dry_call(ctx.dry_full, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch-wait", %{
          paneId: "%1",
          command: "ls"
        })
        |> json_response(200)

      assert Enum.map(body["reasons"], & &1["code"]) == ["too_many_waits_pane"]
      assert :ets.lookup(:termelix_agent_waits, key) == [{key, 4}]
    end

    test "authorization failures stay errors with the real call's status", ctx do
      # Missing scope: a read key.
      assert dry_call(ctx.read_token, :post, "/agent/hosts/#{ctx.host.id}/dispatch", %{
               paneId: "%1",
               command: "ls"
             })
             |> json_response(403)

      # Out-of-scope and foreign hosts answer the SAME 403, so a dry run is no enumeration oracle.
      for host <- [ctx.unscoped, ctx.foreign] do
        assert dry_call(ctx.dry_write, :post, "/agent/hosts/#{host.id}/dispatch", %{
                 paneId: "%1",
                 command: "ls"
               })
               |> json_response(403)
      end

      # dispatch-wait still needs tmux:wait.
      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch-wait", %{
          paneId: "%1",
          command: "ls"
        })
        |> json_response(403)

      assert body["error"] =~ "tmux:wait"
    end

    test "an unrecognised dryRun value is a 400, never a real run", ctx do
      body =
        with_key(ctx.dry_write)
        |> post("/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "%1",
          command: "ls",
          dryRun: "yes"
        })
        |> json_response(400)

      assert body["error"] =~ "dryRun"
      assert Agent.get(ctx.dry_sink, & &1) == []
    end

    test "on a protected host the dry run says approval is required and mints NOTHING", ctx do
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "%1",
          command: "ls"
        })
        |> json_response(200)

      assert body["approval"] == "required"
      assert body["wouldRun"] == false
      assert Enum.map(body["reasons"], & &1["code"]) == ["approval_required"]
      refute Map.has_key?(body, "approvalId")
      refute Map.has_key?(body, "code")

      # The point of the feature: no pending approval exists, so no human was asked anything.
      assert WebApproval.list_pending(ctx.user.id) == []
    end

    test "after a human approves, the dry run reports the grace as granted", ctx do
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      first =
        with_key(ctx.dry_write)
        |> post("/agent/hosts/#{ctx.rhost.id}/dispatch", %{paneId: "%1", command: "ls"})
        |> json_response(202)

      {:ok, _} = WebApproval.approve(ctx.user.id, first["approvalId"], first["code"], "this_host")

      body =
        dry_call(ctx.dry_write, :post, "/agent/hosts/#{ctx.rhost.id}/dispatch", %{
          paneId: "%1",
          command: "ls"
        })
        |> json_response(200)

      assert body["approval"] == "granted"
      assert body["wouldRun"] == true
    end

    test "inbox answer dry run validates the choice and leaves the item live", ctx do
      item =
        AgentInbox.observe_awaiting(ctx.user.id, ctx.rhost.id, "%1", %{
          prompt_text: "Choose an option",
          options: [%{n: 1, label: "Yes"}]
        })
        |> elem(1)

      body =
        dry_call(ctx.dry_write, :post, "/agent/inbox/#{item.id}/answer", %{option: 1})
        |> json_response(200)

      assert body["verb"] == "inbox_answer"
      assert body["wouldRun"] == true
      assert body["target"]["inboxItemId"] == item.id
      assert body["target"]["paneId"] == "%1"

      bad =
        dry_call(ctx.dry_write, :post, "/agent/inbox/#{item.id}/answer", %{})
        |> json_response(200)

      assert Enum.map(bad["reasons"], & &1["code"]) == ["invalid_choice"]

      # No re-capture, no keys, and the item is still answerable.
      assert Agent.get(ctx.dry_sink, & &1) == []
      assert AgentInbox.get_live(ctx.user.id, item.id)

      # An unknown item stays a 404, exactly like the real call.
      assert dry_call(ctx.dry_write, :post, "/agent/inbox/999999/answer", %{option: 1})
             |> json_response(404)
    end
  end

  describe "run history" do
    setup ctx do
      {:ok, _k, a} =
        ApiKeys.create(ctx.user.id, %{
          name: "hist-a",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [ctx.host.id]
        })

      {:ok, _k, b} =
        ApiKeys.create(ctx.user.id, %{
          name: "hist-b",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [ctx.host.id]
        })

      on_exit(fn ->
        Application.delete_env(:termelix, :web_approval_enabled)
        Application.delete_env(:termelix, :web_approval_default_on)
        WebApproval.reset_all()
      end)

      %{hist_a: a, hist_b: b}
    end

    defp dry_dispatch(token, host_id, command) do
      with_key(token)
      |> post("/agent/hosts/#{host_id}/dispatch", %{paneId: "%1", command: command, dryRun: true})
      |> json_response(200)
    end

    # A row exactly as `Termelix.Agent`'s audit writes it for a real dispatch.
    defp audit_real_dispatch(token, host_id, command) do
      key = agent_key(token)

      Termelix.Audit.log(
        %{id: key.userId, username: "key:" <> key.keyPrefix},
        "agent_dispatch",
        "host",
        %{
          resource_id: to_string(host_id),
          resource_name: "%1",
          details: Jason.encode!(%{command: command, apiKey: key.keyPrefix}),
          ip_address: "10.0.0.9"
        }
      )
    end

    test "lists the key's own actions newest first, dry runs flagged", ctx do
      dry_dispatch(ctx.hist_a, ctx.host.id, "one")
      audit_real_dispatch(ctx.hist_a, ctx.host.id, "two")
      dry_dispatch(ctx.hist_a, ctx.host.id, "a\nb")
      dry_dispatch(ctx.hist_b, ctx.host.id, "not-a")

      body = with_key(ctx.hist_a) |> get("/agent/history") |> json_response(200)

      assert body["ok"] == true
      assert body["nextBefore"] == nil
      [newest, real, oldest] = body["entries"]

      assert newest["verb"] == "dispatch"
      assert newest["action"] == "agent_dispatch_dry_run"
      assert newest["dryRun"] == true
      assert newest["outcome"] == "would_not_run"
      assert newest["details"]["reasons"] == ["multiline_command"]
      assert newest["hostId"] == ctx.host.id
      assert newest["target"] == "%1"
      assert is_binary(newest["timestamp"])

      assert real["dryRun"] == false
      assert real["outcome"] == "ok"
      assert real["details"] == %{"command" => "two"}

      # The one with valid input on an unprotected host would have run.
      assert oldest["outcome"] == "would_run"

      # A projection: no IP, no user agent, no key prefix echoed back.
      for entry <- body["entries"] do
        refute Map.has_key?(entry, "ipAddress")
        refute Map.has_key?(entry, "userAgent")
        refute Map.has_key?(entry["details"], "apiKey")
      end
    end

    test "is scoped to the calling key, not just its user", ctx do
      dry_dispatch(ctx.hist_a, ctx.host.id, "a-only")

      body = with_key(ctx.hist_b) |> get("/agent/history") |> json_response(200)
      assert body["entries"] == []

      # Another user's key sees none of it either.
      {:ok, _k, foreign} =
        ApiKeys.create(ctx.foreign.userId, %{
          name: "hist-f",
          scopes: ["tmux:read"],
          host_ids: [ctx.foreign.id]
        })

      assert with_key(foreign)
             |> get("/agent/history")
             |> json_response(200)
             |> Map.get("entries") ==
               []
    end

    test "paginates with nextBefore and caps the page size", ctx do
      for n <- 1..5, do: dry_dispatch(ctx.hist_a, ctx.host.id, "cmd-#{n}")

      first = with_key(ctx.hist_a) |> get("/agent/history?limit=2") |> json_response(200)
      assert length(first["entries"]) == 2
      assert first["nextBefore"]

      second =
        with_key(ctx.hist_a)
        |> get("/agent/history?limit=2&before=#{first["nextBefore"]}")
        |> json_response(200)

      third =
        with_key(ctx.hist_a)
        |> get("/agent/history?limit=2&before=#{second["nextBefore"]}")
        |> json_response(200)

      assert length(third["entries"]) == 1
      assert third["nextBefore"] == nil

      ids = Enum.flat_map([first, second, third], & &1["entries"]) |> Enum.map(& &1["id"])
      assert ids == Enum.sort(ids, :desc)
      assert length(Enum.uniq(ids)) == 5

      capped = with_key(ctx.hist_a) |> get("/agent/history?limit=100000") |> json_response(200)
      assert capped["limit"] == 200
    end

    test "needs tmux:read", ctx do
      {:ok, _k, write_only} =
        ApiKeys.create(ctx.user.id, %{
          name: "hist-wo",
          scopes: ["tmux:write"],
          host_ids: [ctx.host.id]
        })

      body = with_key(write_only) |> get("/agent/history") |> json_response(403)
      assert body["error"] =~ "tmux:read"
    end

    test "is never gated by web approval", ctx do
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      assert with_key(ctx.hist_a) |> get("/agent/history") |> json_response(200)
      assert WebApproval.list_pending(ctx.user.id) == []
    end
  end

  # The `%ApiKey{}` behind a token, so a test can drive `WebApproval` directly with the SAME key the
  # HTTP door authenticates.
  defp agent_key(token) do
    {:ok, key} = ApiKeys.authenticate(token)
    key
  end

  # A real login, because these tests are about the boundary between the two credential kinds
  # and a hand-minted token would not exercise it.
  defp login_conn(user) do
    login =
      post(build_conn(), "/users/login", %{
        username: user.username,
        password: "password-123-abc"
      })

    %{"jwt" => %{value: token}} = login.resp_cookies
    put_req_header(build_conn(), "authorization", "Bearer #{token}")
  end
end
