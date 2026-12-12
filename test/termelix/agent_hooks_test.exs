defmodule Termelix.AgentHooksTest do
  @moduledoc """
  The server-side ground-truth pipeline: mint a per-pane token, POST-equivalent an event through
  it, and watch it become ground truth the classifier prefers over its own guess.

  The properties that make this worth building are the ones pinned hardest:

    * a hook is ground truth, so ingesting one must NOT cost an SSH overview — the watcher merges
      it from cache and republishes;
    * `:ready` ("the turn ended") is the signal the heuristic cannot produce, and it must arrive
      as an agent transition WITHOUT masquerading as a new `:state`;
    * the done-holdoff and ordering reducer must survive the parallel, out-of-order hooks agent
      CLIs actually emit;
    * ground truth expires into a fallback rather than freezing a dead agent at `:working`.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts}
  alias Termelix.AgentHooks
  alias Termelix.AgentHooks.Claude
  alias Termelix.AgentHooks.Normalizer
  alias Termelix.AgentHooks.Tokens
  alias Termelix.AgentInbox
  alias Termelix.RateLimiter
  alias Termelix.Schema.AgentHookToken
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.HookState.Sweeper
  alias Termelix.Tmux.Watcher

  defp unique, do: System.unique_integer([:positive])

  setup do
    {:ok, user, _} = Accounts.register_user("hook-#{unique()}", "password-123-abc")
    on_exit(fn -> HookState.delete_user(user.id) end)
    %{user: user}
  end

  # --- the pure done-holdoff / ordering reducer -------------------------------

  describe "reduce/3 — the ordering + done-holdoff reducer (pure, injected clock)" do
    test "a first event with no prior state is always accepted" do
      assert {:ok, entry} = AgentHooks.reduce(nil, working(seq: 1), 1_000)
      assert entry.phase == :working
      assert entry.received_at == 1_000
    end

    test "a late :working within 3s of a :ready does NOT un-finish the turn" do
      ready = entry(:ready, seq: 5, received_at: 10_000)
      # A PostToolUse straggler arriving 2s after the Stop — the parallel-hooks race.
      assert AgentHooks.reduce(ready, working(seq: 6), 12_000) == :drop
    end

    test "past the holdoff, a plain :working is allowed to take over again" do
      ready = entry(:ready, seq: 5, received_at: 10_000)
      assert {:ok, entry} = AgentHooks.reduce(ready, working(seq: 6), 14_000)
      assert entry.phase == :working
    end

    test "a new_turn? UserPromptSubmit overwrites a held :ready even inside the holdoff" do
      ready = entry(:ready, seq: 5, received_at: 10_000)
      incoming = working(seq: 6, new_turn?: true)
      assert {:ok, entry} = AgentHooks.reduce(ready, incoming, 12_000)
      assert entry.phase == :working
    end

    test "an out-of-order (older or equal) seq is dropped" do
      stored = entry(:working, seq: 5, received_at: 10_000)
      assert AgentHooks.reduce(stored, working(seq: 4), 11_000) == :drop
      assert AgentHooks.reduce(stored, working(seq: 5), 11_000) == :drop
      assert {:ok, _} = AgentHooks.reduce(stored, working(seq: 6), 11_000)
    end

    test "a new_turn? bypasses the seq ordering — a fresh prompt resets the lifecycle" do
      stored = entry(:working, seq: 5, received_at: 10_000)
      assert {:ok, entry} = AgentHooks.reduce(stored, working(seq: 1, new_turn?: true), 11_000)
      assert entry.phase == :working
    end
  end

  # --- the Claude normalizer --------------------------------------------------

  describe "Claude.normalize/1 — event -> phase" do
    test "UserPromptSubmit is a working turn that STARTS a new turn" do
      assert {:ok, %{phase: :working, new_turn?: true}} =
               Claude.normalize(%{"event" => "UserPromptSubmit"})
    end

    test "Pre/PostToolUse are working and carry the tool" do
      assert {:ok, %{phase: :working, tool: "Bash", new_turn?: false}} =
               Claude.normalize(%{"event" => "PreToolUse", "tool" => "Bash"})

      assert {:ok, %{phase: :working, tool: "Edit"}} =
               Claude.normalize(%{"event" => "PostToolUse", "tool" => "Edit"})
    end

    test "Notification is an approval carrying the prompt and options" do
      assert {:ok, normalized} =
               Claude.normalize(%{
                 "event" => "Notification",
                 "prompt" => "Do you want to run this?",
                 "options" => [%{"n" => 1, "label" => "Yes"}, %{"n" => 2, "label" => "No"}]
               })

      assert normalized.phase == :awaiting_approval
      assert normalized.prompt == "Do you want to run this?"
      assert normalized.options == [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
    end

    test "a Notification that is not a permission prompt is IGNORED, not an approval" do
      # Claude Code fires `Notification` for idle reminders, auth notices and elicitations too.
      # Treating all of them as "blocked on a human" pages someone, and creates an inbox item they
      # cannot answer, for an agent that is merely idle. Widening a match to be safe is the unsafe
      # direction: recognise a closed set and ignore the rest.
      assert :ignore =
               Claude.normalize(%{
                 "event" => "Notification",
                 "prompt" => "Claude is waiting for your input"
               })

      assert :ignore =
               Claude.normalize(%{"event" => "Notification", "notificationType" => "idle"})

      # ...while the permission shapes still come through, by explicit type or by carrying options.
      assert {:ok, %{phase: :awaiting_approval}} =
               Claude.normalize(%{"event" => "Notification", "notificationType" => "permission"})

      assert {:ok, %{phase: :awaiting_approval}} =
               Claude.normalize(%{
                 "event" => "Notification",
                 "options" => [%{"n" => 1, "label" => "Yes"}]
               })
    end

    test "Stop is ready; SubagentStop is NOT — the parent turn is still going" do
      assert {:ok, %{phase: :ready}} = Claude.normalize(%{"event" => "Stop"})
      assert {:ok, %{phase: :working}} = Claude.normalize(%{"event" => "SubagentStop"})
    end

    test "Stop carries the interrupted flag when the user stopped it" do
      assert {:ok, %{phase: :ready, interrupted: true}} =
               Claude.normalize(%{"event" => "Stop", "interrupted" => true})
    end

    test "SessionStart is working; SessionEnd is the teardown signal" do
      assert {:ok, %{phase: :working}} = Claude.normalize(%{"event" => "SessionStart"})
      assert {:ok, %{phase: :session_end}} = Claude.normalize(%{"event" => "SessionEnd"})
    end

    test "an unknown event is ignored, and dispatch on an unknown agent kind is too" do
      assert Claude.normalize(%{"event" => "Nope"}) == :ignore
      assert Claude.normalize(%{}) == :ignore
      assert Normalizer.normalize("borg", %{"event" => "Stop"}) == :ignore
    end

    test "a prompt over the byte cap is truncated on a codepoint boundary, never mid-character" do
      # 8191 ASCII bytes, then a 3-byte codepoint straddling the 8192-byte cap, then more
      # filler so the whole thing is well over the limit. A byte-offset `binary_part/3` cut at
      # 8192 keeps the euro sign's FIRST byte only — an invalid trailing fragment that makes
      # the result fail `String.valid?/1` and later crash `Jason.encode!/1` wherever
      # `promptText` is served (inbox SSE/REST/MCP).
      filler = String.duplicate("a", 8191)
      prompt = filler <> "€" <> String.duplicate("b", 100)
      assert byte_size(prompt) > 8_192

      assert {:ok, %{prompt: truncated}} =
               Claude.normalize(%{
                 "event" => "Notification",
                 "notificationType" => "permission",
                 "prompt" => prompt
               })

      assert String.valid?(truncated)
      assert byte_size(truncated) <= 8_192
      # The incomplete euro-sign fragment is dropped along with everything after it, rather
      # than kept as invalid trailing bytes.
      assert truncated == filler
    end
  end

  # --- tokens -----------------------------------------------------------------

  describe "Tokens — mint / authenticate / expiry / revoke" do
    setup %{user: user} do
      {:ok, host} = create_host(user.id)
      %{host: host}
    end

    test "mint returns the plaintext once, stores only its hash, and it authenticates", %{
      user: user,
      host: host
    } do
      {:ok, token_row, plaintext} =
        Tokens.mint(user.id, host.id, "%1", session_name: "work", agent_kind: "claude")

      assert String.starts_with?(plaintext, "tmxh_")
      # Stored as a hash, never the plaintext.
      assert token_row.tokenHash == Tokens.hash(plaintext)
      refute token_row.tokenHash == plaintext

      assert {:ok, auth} = Tokens.authenticate(plaintext)
      assert auth.user_id == user.id
      assert auth.host_id == host.id
      assert auth.pane_id == "%1"
      assert auth.agent_kind == "claude"
      assert auth.session_name == "work"
      assert auth.token_prefix == token_row.tokenPrefix
    end

    test "the tmxh_ scheme is distinct from an api key's tmx_", %{user: user, host: host} do
      {:ok, _row, plaintext} = Tokens.mint(user.id, host.id, "%1")
      # An api-key token would start `tmx_` (4 chars). A hook token starts `tmxh_` (5), so a
      # lookup can never confuse the two even by prefix.
      refute String.starts_with?(plaintext, "tmx_") and
               not String.starts_with?(plaintext, "tmxh_")

      assert String.starts_with?(plaintext, "tmxh_")
    end

    test "a bad token is :invalid, and a garbage value does not crash" do
      assert Tokens.authenticate("tmxh_nope") == {:error, :invalid}
      assert Tokens.authenticate(nil) == {:error, :invalid}
      assert Tokens.authenticate(42) == {:error, :invalid}
    end

    test "an expired token says so, distinctly from invalid", %{user: user, host: host} do
      {:ok, row, plaintext} = Tokens.mint(user.id, host.id, "%1")
      past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()
      Repo.update_all(from(t in AgentHookToken, where: t.id == ^row.id), set: [expiresAt: past])

      assert Tokens.authenticate(plaintext) == {:error, :expired}
    end

    test "revoke_for_pane deactivates just that pane's tokens", %{user: user, host: host} do
      {:ok, _r1, t1} = Tokens.mint(user.id, host.id, "%1")
      {:ok, _r2, t2} = Tokens.mint(user.id, host.id, "%2")

      assert Tokens.revoke_for_pane(user.id, host.id, "%1") == 1
      assert Tokens.authenticate(t1) == {:error, :invalid}
      # %2's token is untouched.
      assert {:ok, _} = Tokens.authenticate(t2)
    end

    test "deactivate_all_for_user deactivates every active token", %{user: user, host: host} do
      {:ok, _r1, t1} = Tokens.mint(user.id, host.id, "%1")
      {:ok, _r2, t2} = Tokens.mint(user.id, host.id, "%2")

      assert Tokens.deactivate_all_for_user(user.id) == 2
      assert Tokens.authenticate(t1) == {:error, :invalid}
      assert Tokens.authenticate(t2) == {:error, :invalid}
    end

    test "last_seen_at is buffered and written on flush, not per request", %{
      user: user,
      host: host
    } do
      {:ok, row, plaintext} = Tokens.mint(user.id, host.id, "%1")
      # Fresh mint: no last_seen yet.
      assert Repo.get(AgentHookToken, row.id).lastSeenAt == nil

      {:ok, _auth} = Tokens.authenticate(plaintext)
      # The authenticate touched only the buffer; the row is still unwritten until a flush.
      Tokens.Usage.flush()
      assert Repo.get(AgentHookToken, row.id).lastSeenAt != nil
    end
  end

  # --- HookState freshness ----------------------------------------------------

  describe "HookState freshness" do
    test "a stale entry reads as :miss, so classification falls back to the heuristic", %{
      user: user
    } do
      old = System.monotonic_time(:millisecond) - (HookState.ttl_ms() + 60_000)
      HookState.put(user.id, 1, "%1", entry(:working, seq: 1, received_at: old))

      assert HookState.get(user.id, 1, "%1") == :miss
    end

    test "a fresh entry reads back", %{user: user} do
      now = System.monotonic_time(:millisecond)
      HookState.put(user.id, 1, "%1", entry(:ready, seq: 1, received_at: now))
      assert {:ok, %{phase: :ready}} = HookState.get(user.id, 1, "%1")
    end
  end

  # --- ingestion, over a recording tmux host ----------------------------------

  describe "ingest/2 — the merge into the watcher" do
    setup %{user: user} do
      {port, daemon, sink} = recording_tmux_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, host} = create_host(user.id, port)
      on_exit(fn -> Watcher.stop(user.id, host.id) end)
      %{host: host, sink: sink}
    end

    test "a Stop event becomes :ready ground truth and publishes an agent transition — with NO
          new SSH overview",
         %{user: user, host: host, sink: sink} do
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(user.id))
      {:ok, _pid} = Watcher.ensure_started(user.id, host.id)

      # Let the watcher establish its baseline snapshot (one overview).
      assert_receive {:tmux_state, _id, _snapshot}, 10_000
      baseline = overview_count(sink)
      assert baseline >= 1

      auth = auth_for(user, host, "%1")
      assert AgentHooks.ingest(auth, %{"event" => "Stop", "seq" => 1}) == :ok

      # The store reflects it immediately.
      assert {:ok, %{phase: :ready}} = HookState.get(user.id, host.id, "%1")

      # The agent transition rides its OWN message — :ready did not move :state to a new enum.
      assert_receive {:tmux_agent_transition, _id, %{pane_id: "%1", from: nil, to: :ready}},
                     5_000

      # And a state snapshot refresh, carrying the pane's agentPhase.
      assert_receive {:tmux_state, _id, snapshot}, 5_000
      pane = find_pane(snapshot, "%1")
      assert pane.agentPhase == :ready

      # The whole point: a hook cost ZERO extra SSH overviews.
      assert overview_count(sink) == baseline
    end

    test "a payload paneId that disagrees with the token binding is applied to the BOUND pane", %{
      user: user,
      host: host
    } do
      {:ok, _pid} = Watcher.ensure_started(user.id, host.id)
      auth = auth_for(user, host, "%1")

      # Token is bound to %1; the untrusted body claims %0. The binding wins.
      assert AgentHooks.ingest(auth, %{"event" => "Stop", "paneId" => "%0", "seq" => 1}) == :ok

      assert {:ok, %{phase: :ready}} = HookState.get(user.id, host.id, "%1")
      assert HookState.get(user.id, host.id, "%0") == :miss
    end
  end

  # --- the inbox integration --------------------------------------------------

  describe "inbox" do
    setup %{user: user} do
      {:ok, host} = create_host(user.id)
      # ingest/2 starts a watcher on the pane's host; stop it so it does not poll a closed port
      # in the background past the test.
      on_exit(fn -> Watcher.stop(user.id, host.id) end)
      %{host: host}
    end

    test "an :awaiting_approval hook creates an item directly, with the hook's prompt/options", %{
      user: user,
      host: host
    } do
      auth = auth_for(user, host, "%1")

      assert AgentHooks.ingest(auth, %{
               "event" => "Notification",
               "prompt" => "Run rm -rf?",
               "options" => [%{"n" => 1, "label" => "Yes"}, %{"n" => 2, "label" => "No"}],
               "seq" => 1
             }) == :ok

      [item] = AgentInbox.list_pending(user.id)
      assert item.paneId == "%1"
      assert item.promptText == "Run rm -rf?"

      assert AgentInbox.decode_options(item.options) == [
               %{n: 1, label: "Yes"},
               %{n: 2, label: "No"}
             ]
    end

    test "the consumer skips the heuristic transition for a hook-owned pane — no duplicate", %{
      user: user,
      host: host
    } do
      auth = auth_for(user, host, "%1")

      AgentHooks.ingest(auth, %{
        "event" => "Notification",
        "notificationType" => "permission",
        "prompt" => "Approve?",
        "seq" => 1
      })

      assert [_one] = AgentInbox.list_pending(user.id)

      # Now the heuristic's transition arrives for the SAME pane (the consumer's handler). It must
      # see the fresh :awaiting_approval hook and skip, leaving exactly one item.
      {:ok, _consumer} = Termelix.AgentInbox.Consumer.ensure_started(user.id)
      send_transition(user.id, host.id, "%1")

      # Give the consumer a moment to (not) create a duplicate.
      Process.sleep(50)
      assert [_still_one] = AgentInbox.list_pending(user.id)

      on_exit(fn -> Termelix.AgentInbox.Consumer.stop(user.id) end)
    end

    test "a :ready hook creates NO inbox item and NO awaiting_input transition", %{
      user: user,
      host: host
    } do
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(user.id))
      auth = auth_for(user, host, "%1")

      assert AgentHooks.ingest(auth, %{"event" => "Stop", "seq" => 1}) == :ok

      assert AgentInbox.list_pending(user.id) == []
      # A turn ending is not a prompt: no `-> :awaiting_input` transition is ever published.
      refute_receive {:tmux_transition, _id, %{to: :awaiting_input}}, 200
    end
  end

  # --- session end ------------------------------------------------------------

  describe "SessionEnd teardown" do
    setup %{user: user} do
      {:ok, host} = create_host(user.id)
      on_exit(fn -> Watcher.stop(user.id, host.id) end)
      %{host: host}
    end

    test "clears the pane's ground truth and revokes its token", %{user: user, host: host} do
      {:ok, _row, token} = Tokens.mint(user.id, host.id, "%1")
      {:ok, auth} = Tokens.authenticate(token)

      # Establish some state first.
      assert AgentHooks.ingest(auth, %{"event" => "SessionStart", "seq" => 1}) == :ok
      assert {:ok, %{phase: :working}} = HookState.get(user.id, host.id, "%1")

      assert AgentHooks.ingest(auth, %{"event" => "SessionEnd", "seq" => 2}) == :ok

      assert HookState.get(user.id, host.id, "%1") == :miss
      # The token is gone: the pane's agent is gone, so its credential is too.
      assert Tokens.authenticate(token) == {:error, :invalid}
    end
  end

  # --- the stale-working sweeper ----------------------------------------------

  describe "stale-working sweeper" do
    test "an entry stuck :working past the horizon is cleared and reclassified", %{user: user} do
      # A silently dead agent: :working, last heard from long ago, no SessionEnd.
      old = System.monotonic_time(:millisecond) - (HookState.ttl_ms() + 60_000)
      HookState.put(user.id, 1, "%1", entry(:working, seq: 1, received_at: old))

      # The sweeper is the ONE decider. With the clock advanced past the horizon it sweeps the
      # entry and nudges the (absent-here) watcher; the store must end empty.
      assert Sweeper.sweep(System.monotonic_time(:millisecond)) >= 1
      assert HookState.get(user.id, 1, "%1") == :miss
    end

    test "a fresh :working entry is left alone", %{user: user} do
      now = System.monotonic_time(:millisecond)
      HookState.put(user.id, 1, "%9", entry(:working, seq: 1, received_at: now))

      Sweeper.sweep(now)
      assert {:ok, %{phase: :working}} = HookState.get(user.id, 1, "%9")
    end
  end

  # --- rate limiting ----------------------------------------------------------

  describe "rate limiting" do
    test "the hook bucket is independent of the login bucket" do
      token_id = "tok-#{unique()}"
      ip = "10.0.0.#{:rand.uniform(250)}"

      # Exhaust the hook bucket for this token.
      for _ <- 1..600, do: RateLimiter.record_hook(token_id)
      assert {:error, _} = RateLimiter.check_hook(token_id)

      # A human login from the same moment is unaffected — a chatty agent must never lock out the
      # front door.
      assert RateLimiter.check_login(ip, "someone") == :ok
    end
  end

  # --- revocation -------------------------------------------------------------

  describe "revocation" do
    setup %{user: user} do
      {:ok, host} = create_host(user.id)
      %{host: host}
    end

    test "revoke_user deactivates hook tokens and clears hook state, with counts", %{
      user: user,
      host: host
    } do
      {:ok, _row, token} = Tokens.mint(user.id, host.id, "%1")
      HookState.put(user.id, host.id, "%1", entry(:working, seq: 1))

      stopped = Termelix.Revocation.revoke_user(user.id, :test)

      assert stopped.hook_tokens == 1
      assert stopped.hook_state == 1
      assert Tokens.authenticate(token) == {:error, :invalid}
      assert HookState.get(user.id, host.id, "%1") == :miss
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp create_host(user_id, port \\ nil) do
    Hosts.create_host(user_id, %{
      name: "hook-host-#{unique()}",
      ip: "127.0.0.1",
      port: port || closed_port(),
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  # A port with nothing listening — a watcher started on it fails to connect and backs off,
  # rather than accidentally reaching a real sshd on :22.
  defp closed_port do
    {:ok, socket} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  defp auth_for(user, host, pane_id) do
    {:ok, _row, token} = Tokens.mint(user.id, host.id, pane_id, session_name: "work")
    {:ok, auth} = Tokens.authenticate(token)
    auth
  end

  # A normalized event (what the reducer consumes).
  defp working(opts) do
    %{
      phase: :working,
      tool: opts[:tool],
      prompt: nil,
      options: [],
      session_id: opts[:session_id],
      new_turn?: Keyword.get(opts, :new_turn?, false),
      interrupted: false,
      seq: opts[:seq],
      ts: opts[:ts]
    }
  end

  # A stored HookState entry.
  defp entry(phase, opts) do
    %{
      phase: phase,
      tool: opts[:tool],
      prompt: opts[:prompt],
      options: opts[:options] || [],
      session_id: opts[:session_id],
      interrupted: false,
      seq: opts[:seq],
      received_at: opts[:received_at] || System.monotonic_time(:millisecond)
    }
  end

  defp send_transition(user_id, host_id, pane_id) do
    Phoenix.PubSub.broadcast(
      Termelix.PubSub,
      Watcher.user_topic(user_id),
      {:tmux_transition, host_id, %{pane_id: pane_id, from: :working, to: :awaiting_input}}
    )
  end

  defp find_pane(snapshot, pane_id) do
    snapshot.sessions
    |> Enum.flat_map(& &1.windows)
    |> Enum.flat_map(& &1.panes)
    |> Enum.find(&(&1.id == pane_id))
  end

  defp overview_count(sink) do
    sink
    |> Agent.get(& &1)
    |> Enum.count(&String.contains?(&1, "TERMELIX-TMUX:version"))
  end

  # A tmux host that answers the overview with a fixture and records every command it is asked to
  # run, so a test can assert on how many overviews were actually executed.
  defp recording_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_hook_#{unique()}")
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

    handler = fn command ->
      cmd = to_string(command)
      Agent.update(sink, &[cmd | &1])

      if String.contains?(cmd, "TERMELIX-TMUX:version"),
        do: {:ok, overview_fixture()},
        else: {:ok, ""}
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler}
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, sink}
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
      line.(["work", "0", "%0", "0", "1234", "1", "80", "24", "vim", "/home/t", "e"]) <>
      line.(["work", "0", "%1", "1", "1250", "0", "80", "24", "bash", "/home/t", "s"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1234     1 42.0  2.0  8000 vim\n" <>
      "  1250     1  0.0  0.1  1000 bash\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%0===\n~/src\n" <>
      "===TERMELIX-TMUX:pane:%1===\n~/project\n"
  end
end
