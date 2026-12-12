defmodule TermelixWeb.McpControllerTest do
  @moduledoc """
  MCP is the door an agent walks through without being taught anything, so the properties that
  matter are the ones an agent depends on: a tool list it can trust, errors it can read, and
  the same scope boundaries as every other door.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, ApiKeys, Hosts}

  setup do
    {:ok, user, _} = Accounts.register_user("mcp-#{unique()}", "password-123-abc")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "mcp-host",
        ip: "127.0.0.1",
        port: 22,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    {:ok, _k, read} =
      ApiKeys.create(user.id, %{name: "r", scopes: ["tmux:read"], host_ids: [host.id]})

    {:ok, _k, full} =
      ApiKeys.create(user.id, %{
        name: "f",
        scopes: ["tmux:read", "tmux:write", "tmux:wait"],
        host_ids: [host.id]
      })

    {:ok, _k, wait_only} =
      ApiKeys.create(user.id, %{name: "w", scopes: ["tmux:wait"], host_ids: [host.id]})

    %{user: user, host: host, read: read, full: full, wait_only: wait_only}
  end

  defp unique, do: System.unique_integer([:positive])

  defp rpc(token, method, params \\ nil, id \\ 1) do
    body = %{jsonrpc: "2.0", id: id, method: method}
    body = if params, do: Map.put(body, :params, params), else: body

    build_conn()
    |> put_req_header("authorization", "Bearer #{token}")
    |> put_req_header("content-type", "application/json")
    |> post("/mcp", Jason.encode!(body))
  end

  describe "handshake" do
    test "initialize advertises tools and a protocol version", ctx do
      body = rpc(ctx.full, "initialize") |> json_response(200)

      assert body["jsonrpc"] == "2.0"
      assert body["id"] == 1
      assert body["result"]["protocolVersion"]
      assert body["result"]["capabilities"]["tools"]
      assert body["result"]["serverInfo"]["name"] == "termelix"
    end

    test "an unknown method is a JSON-RPC error, not a 404", ctx do
      # A client must be able to tell "this server does not implement that" from "wrong URL".
      body = rpc(ctx.full, "resources/list") |> json_response(200)
      assert body["error"]["code"] == -32_601
      assert body["error"]["message"] =~ "resources/list"
    end

    test "no key is 401 before any JSON-RPC parsing happens" do
      conn =
        build_conn()
        |> put_req_header("content-type", "application/json")
        |> post("/mcp", Jason.encode!(%{jsonrpc: "2.0", id: 1, method: "initialize"}))

      assert json_response(conn, 401)
    end
  end

  describe "tools/list is filtered by scope" do
    test "a read-only key is not shown the write tools", ctx do
      tools = rpc(ctx.read, "tools/list") |> json_response(200) |> get_in(["result", "tools"])
      names = Enum.map(tools, & &1["name"])

      assert "list_hosts" in names
      assert "list_panes" in names
      assert "capture_pane" in names
      # The inbox read tool gates on tmux:read too.
      assert "list_input_requests" in names
      # And listing queued prompts is a read.
      assert "list_queued_prompts" in names

      # An agent offered a tool it will be refused will call it, read the error as a transient
      # fault, and retry. The honest list is the one it can actually use.
      refute "run_command" in names
      refute "send_keys" in names
      refute "wait_for_pane" in names
      # Answering types into a live terminal — tmux:write, not offered to a reader.
      refute "answer_input_request" in names
      # Enqueuing and cancelling a queued prompt type into a live terminal too — tmux:write.
      refute "enqueue_prompt" in names
      refute "cancel_queued_prompt" in names
    end

    test "a full key sees all of them", ctx do
      tools = rpc(ctx.full, "tools/list") |> json_response(200) |> get_in(["result", "tools"])
      names = Enum.map(tools, & &1["name"])
      assert length(tools) == 16
      assert "list_agent_history" in names
      assert "list_input_requests" in names
      assert "answer_input_request" in names
      assert "enqueue_prompt" in names
      assert "list_queued_prompts" in names
      assert "cancel_queued_prompt" in names
      # Feature 4's escape hatch — offered to every key (scope: nil), like list_hosts.
      assert "wait_for_approval" in names
    end

    test "wait_for_approval is offered to every key, even a read-only one", ctx do
      # scope: nil — a key must be able to wait on an approval a gated verb just handed it, whatever
      # scopes it holds.
      names =
        rpc(ctx.read, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      assert "wait_for_approval" in names
    end

    test "the wait tools appear only for a key that holds tmux:wait", ctx do
      # `wait_for_output` and `run_and_wait` both gate on tmux:wait. `run_and_wait` also needs
      # tmux:write, which the core re-checks — a single tool `scope` field cannot express "both",
      # so the honest listing is "offered to a wait-capable key", and the core is the real gate.
      wait_names =
        rpc(ctx.wait_only, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      assert "wait_for_output" in wait_names
      assert "run_and_wait" in wait_names

      # A read-only key holds no tmux:wait, so neither is offered.
      read_names =
        rpc(ctx.read, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      refute "wait_for_output" in read_names
      refute "run_and_wait" in read_names
    end

    test "list_hosts is offered to every key, including one with no read scope", ctx do
      # `tmux:wait` is separate from `tmux:read` on purpose, so a wait-only key is a supported
      # configuration — and it needs a hostId for the one verb it CAN use. Gating list_hosts on
      # tmux:read left such a key unable to discover the ids it was granted, while the REST
      # door (`Termelix.Agent.hosts/1`, which gates on nothing) answered the same key normally.
      names =
        rpc(ctx.wait_only, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      assert "list_hosts" in names
      assert "wait_for_pane" in names
      # Everything it genuinely lacks is still withheld.
      refute "list_panes" in names
      refute "capture_pane" in names
      refute "run_command" in names
      refute "send_keys" in names
      refute "list_input_requests" in names
      refute "answer_input_request" in names
      # The prompt-queue tools gate on read (list) or write (enqueue/cancel) — a wait-only key
      # holds neither.
      refute "enqueue_prompt" in names
      refute "list_queued_prompts" in names
      refute "cancel_queued_prompt" in names
    end

    test "every tool ships a usable input schema", ctx do
      tools = rpc(ctx.full, "tools/list") |> json_response(200) |> get_in(["result", "tools"])

      for tool <- tools do
        assert tool["description"] != "", "#{tool["name"]} has no description"
        assert tool["inputSchema"]["type"] == "object"
        assert is_map(tool["inputSchema"]["properties"])
      end
    end
  end

  describe "tools/call" do
    test "list_hosts returns only the key's hosts", ctx do
      body =
        rpc(ctx.read, "tools/call", %{name: "list_hosts", arguments: %{}}) |> json_response(200)

      refute body["result"]["isError"]
      [%{"type" => "text", "text" => text}] = body["result"]["content"]

      payload = Jason.decode!(text)
      assert [%{"name" => "mcp-host"}] = payload["hosts"]
    end

    test "a wait-only key can actually call list_hosts and learn its host ids", ctx do
      # The other half of the same defect: being offered the tool is useless if dispatch
      # refuses it. Both gates read the same table, so both had to change.
      body =
        rpc(ctx.wait_only, "tools/call", %{name: "list_hosts", arguments: %{}})
        |> json_response(200)

      refute body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      payload = Jason.decode!(text)

      assert [%{"name" => "mcp-host", "id" => id} = host] = payload["hosts"]
      assert id == ctx.host.id
      assert payload["scopes"] == ["tmux:wait"]

      # Pin the exposure, since removing the scope gate is only defensible if this stays
      # bounded. Four fields about a host the key was already granted, and no credential —
      # not "only what the key already carries", which would be wrong: the key names ids, and
      # this adds the name and folder.
      assert Map.keys(host) |> Enum.sort() == ["folder", "id", "name", "tmuxMonitor"]

      for secret <- ~w(password key keyPassword username ip port authType) do
        refute Map.has_key?(host, secret), "list_hosts leaked #{secret}"
      end
    end

    test "a scope it really lacks is still refused at dispatch", ctx do
      body =
        rpc(ctx.wait_only, "tools/call", %{
          name: "list_panes",
          arguments: %{hostId: ctx.host.id}
        })
        |> json_response(200)

      assert body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      assert text =~ "tmux:read"
    end

    test "calling a tool outside the key's scope is a TOOL error, not a transport error", ctx do
      body =
        rpc(ctx.read, "tools/call", %{
          name: "run_command",
          arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls"}
        })
        |> json_response(200)

      # `isError` on the result, and a 200 on the wire: the agent should read this and adapt,
      # not treat the connection as broken and reconnect.
      assert body["result"]["isError"]
      refute body["error"]
      [%{"text" => text}] = body["result"]["content"]
      assert text =~ "tmux:write"
    end

    test "a host outside the key's scope is refused through MCP too", ctx do
      {:ok, other, _} = Accounts.register_user("mcp-o-#{unique()}", "password-123-abc")

      {:ok, foreign} =
        Hosts.create_host(other.id, %{
          name: "foreign",
          ip: "127.0.0.1",
          port: 22,
          username: "t",
          authType: "password",
          password: "s"
        })

      body =
        rpc(ctx.read, "tools/call", %{name: "list_panes", arguments: %{hostId: foreign.id}})
        |> json_response(200)

      assert body["result"]["isError"]
    end

    test "an unknown tool is a JSON-RPC error", ctx do
      body =
        rpc(ctx.full, "tools/call", %{name: "rm_rf", arguments: %{}}) |> json_response(200)

      assert body["error"]["code"] == -32_602
    end

    test "the request id is echoed, so a client can match replies", ctx do
      body = rpc(ctx.full, "initialize", nil, 4242) |> json_response(200)
      assert body["id"] == 4242
    end
  end

  describe "the prompt queue over MCP" do
    test "enqueue_prompt is a tmux:write tool — a read key is refused at dispatch", ctx do
      body =
        rpc(ctx.read, "tools/call", %{
          name: "enqueue_prompt",
          arguments: %{hostId: ctx.host.id, paneId: "%1", text: "run the tests"}
        })
        |> json_response(200)

      assert body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      assert text =~ "tmux:write"
    end

    test "list_queued_prompts is a read tool and returns an empty list when nothing is queued",
         ctx do
      body =
        rpc(ctx.read, "tools/call", %{
          name: "list_queued_prompts",
          arguments: %{hostId: ctx.host.id}
        })
        |> json_response(200)

      refute body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      assert Jason.decode!(text)["prompts"] == []
    end

    test "cancelling a prompt that was never queued is a not-found tool error", ctx do
      body =
        rpc(ctx.full, "tools/call", %{
          name: "cancel_queued_prompt",
          arguments: %{hostId: ctx.host.id, itemId: "nope"}
        })
        |> json_response(200)

      assert body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      assert text =~ "queued prompt"
    end
  end

  describe "web approval over MCP (Feature 4)" do
    setup do
      Termelix.WebApproval.reset_all()
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      on_exit(fn ->
        Application.delete_env(:termelix, :web_approval_enabled)
        Application.delete_env(:termelix, :web_approval_default_on)
        Termelix.WebApproval.reset_all()
      end)

      :ok
    end

    test "a gated tool rides isError:true with the approval_required payload (code included)",
         ctx do
      body =
        rpc(ctx.full, "tools/call", %{
          name: "run_command",
          arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls"}
        })
        |> json_response(200)

      # MCP's "the tool said no" — a 200 on the wire, isError on the result.
      assert body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      payload = Jason.decode!(text)

      assert payload["error"] == "approval_required"
      assert payload["code"] =~ ~r/^[0-9A-F]{4}-[0-9A-F]{4}$/
      assert payload["approvalId"]
      assert payload["hostId"] == ctx.host.id
    end

    test "door parity: the MCP and REST approval_required bodies carry the SAME field set", ctx do
      rest =
        build_conn()
        |> put_req_header("authorization", "Bearer #{ctx.full}")
        |> post("/agent/hosts/#{ctx.host.id}/dispatch", %{paneId: "%1", command: "ls"})
        |> json_response(202)

      mcp =
        rpc(ctx.full, "tools/call", %{
          name: "run_command",
          arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls"}
        })
        |> json_response(200)
        |> get_in(["result", "content"])
        |> hd()
        |> Map.fetch!("text")
        |> Jason.decode!()

      assert Map.keys(rest) |> Enum.sort() == Map.keys(mcp) |> Enum.sort()
    end
  end

  describe "dryRun" do
    setup do
      Termelix.WebApproval.reset_all()
      Termelix.RateLimiter.reset_all()

      on_exit(fn ->
        Application.delete_env(:termelix, :web_approval_enabled)
        Application.delete_env(:termelix, :web_approval_default_on)
        Termelix.WebApproval.reset_all()
        Termelix.RateLimiter.reset_all()
      end)

      :ok
    end

    @write_tools ~w(open_session run_command send_keys run_and_wait answer_input_request
                    enqueue_prompt cancel_queued_prompt)

    test "every write tool advertises dryRun, and no read tool does", ctx do
      tools = rpc(ctx.full, "tools/list") |> json_response(200) |> get_in(["result", "tools"])

      for tool <- tools do
        has_dry_run = Map.has_key?(tool["inputSchema"]["properties"], "dryRun")
        assert has_dry_run == tool["name"] in @write_tools, tool["name"]

        if has_dry_run do
          assert tool["inputSchema"]["properties"]["dryRun"]["type"] == "boolean"
        end
      end
    end

    test "run_command with dryRun resolves without running, and is not an MCP error", ctx do
      body =
        rpc(ctx.full, "tools/call", %{
          name: "run_command",
          arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls", dryRun: true}
        })
        |> json_response(200)

      refute body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      payload = Jason.decode!(text)

      assert payload["dryRun"] == true
      assert payload["wouldRun"] == true
      assert payload["verb"] == "dispatch"
      assert payload["approval"] == "not_required"
      assert Termelix.RateLimiter.check_orchestrate(ctx.user.id, ctx.host.id) == :ok
    end

    test "every write tool answers a dry run through the MCP door", ctx do
      args = %{hostId: ctx.host.id, paneId: "%1", dryRun: true}

      calls = [
        {"open_session", %{hostId: ctx.host.id, session: "dry", dryRun: true}, "ensure_session"},
        {"run_command", Map.put(args, :command, "ls"), "dispatch"},
        {"send_keys", Map.put(args, :text, "y"), "send_keys"},
        {"run_and_wait", Map.put(args, :command, "ls"), "dispatch_wait"},
        {"enqueue_prompt", Map.put(args, :text, "go"), "enqueue_prompt"},
        {"cancel_queued_prompt", %{hostId: ctx.host.id, itemId: "x", dryRun: true},
         "cancel_queued"}
      ]

      for {name, arguments, verb} <- calls do
        body =
          rpc(ctx.full, "tools/call", %{name: name, arguments: arguments}) |> json_response(200)

        refute body["result"]["isError"], name
        [%{"text" => text}] = body["result"]["content"]
        assert %{"dryRun" => true, "verb" => ^verb} = Jason.decode!(text)
      end
    end

    test "a dry run on a protected host mints no approval through the MCP door either", ctx do
      Application.put_env(:termelix, :web_approval_enabled, true)
      Application.put_env(:termelix, :web_approval_default_on, true)

      body =
        rpc(ctx.full, "tools/call", %{
          name: "run_command",
          arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls", dryRun: true}
        })
        |> json_response(200)

      [%{"text" => text}] = body["result"]["content"]
      payload = Jason.decode!(text)

      assert payload["approval"] == "required"
      assert payload["wouldRun"] == false
      refute Map.has_key?(payload, "approvalId")
      assert Termelix.WebApproval.list_pending(ctx.user.id) == []
    end
  end

  describe "list_agent_history" do
    test "a read key is offered it and gets its own (empty) history", ctx do
      names =
        rpc(ctx.read, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      assert "list_agent_history" in names

      body =
        rpc(ctx.read, "tools/call", %{name: "list_agent_history", arguments: %{limit: 5}})
        |> json_response(200)

      refute body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      assert %{"entries" => [], "nextBefore" => nil, "limit" => 5} = Jason.decode!(text)
    end

    test "a dry run made through MCP shows up in that key's history", ctx do
      rpc(ctx.full, "tools/call", %{
        name: "run_command",
        arguments: %{hostId: ctx.host.id, paneId: "%1", command: "ls", dryRun: true}
      })

      body =
        rpc(ctx.full, "tools/call", %{name: "list_agent_history", arguments: %{}})
        |> json_response(200)

      [%{"text" => text}] = body["result"]["content"]

      assert [%{"verb" => "dispatch", "dryRun" => true, "hostId" => host_id}] =
               Jason.decode!(text)["entries"]

      assert host_id == ctx.host.id
    end

    test "a wait-only key is not offered it", ctx do
      names =
        rpc(ctx.wait_only, "tools/list")
        |> json_response(200)
        |> get_in(["result", "tools"])
        |> Enum.map(& &1["name"])

      refute "list_agent_history" in names
    end
  end
end
