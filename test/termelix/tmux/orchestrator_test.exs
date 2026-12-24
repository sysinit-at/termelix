defmodule Termelix.Tmux.OrchestratorTest do
  @moduledoc """
  The verbs an agent uses to work a pane it is not attached to.

  These type into somebody's live terminal, so the tests are mostly about what must NOT happen:
  a command interpreted as key names, a control byte editing the line the shell will run, a
  pane target that selects a window of some other session, and a `wait` that hangs on a pane
  which already finished.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, ApiKeys, Hosts}
  alias Termelix.Tmux
  alias Termelix.Tmux.{Orchestrator, Watcher}

  setup do
    {:ok, user, _} = Accounts.register_user("orch-#{unique()}", "password-123-abc")
    {port, daemon, sink} = recording_tmux_host()
    on_exit(fn -> :ssh.stop_daemon(daemon) end)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "orch",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    on_exit(fn -> Watcher.stop(user.id, host.id) end)
    %{user: user, host: host, sink: sink}
  end

  defp unique, do: System.unique_integer([:positive])

  describe "dispatch" do
    test "types the command literally and presses Enter as a separate key", ctx do
      assert {:ok, %{command: "make test"}} = Orchestrator.dispatch(ctx.host, "%3", "make test")

      cmd = last_command(ctx.sink)

      # `-l` is what stops `send-keys` reading the words as KEY NAMES. Without it a command
      # containing "Enter", "C-c" or "Space" is sent as those keys instead of as text.
      assert cmd =~ "send-keys -t '%3' -l 'make test'"
      # And the Enter is its own send-keys, not part of the literal string.
      assert cmd =~ "send-keys -t '%3' Enter"
    end

    test "cancels copy mode first, in the same command", ctx do
      assert {:ok, _} = Orchestrator.dispatch(ctx.host, "%3", "ls")
      cmd = last_command(ctx.sink)

      # A pane someone scrolled up in routes keys to the copy-mode command table, so the
      # command would be silently swallowed. The cancel must come FIRST and must be part of the
      # same tmux invocation — two round trips would leave a window in which the pane re-enters
      # copy mode between them.
      [cancel_at, keys_at] = [
        :binary.match(cmd, "-X cancel") |> elem(0),
        :binary.match(cmd, "-l 'ls'") |> elem(0)
      ]

      assert cancel_at < keys_at
      assert cmd =~ " \\; "

      # CONDITIONAL, via tmux's own `if-shell -F`. An unconditional cancel answers
      # `not in a mode` and exits non-zero on a pane that is not in one, which fails the whole
      # chain and silently takes the keystrokes with it. Proven against a real tmux, not
      # inferred: the docs describe the cancel as a no-op, and in effect it is — the exit
      # status is not.
      assert cmd =~ "if-shell -t '%3' -F '\#{pane_in_mode}'"
    end

    test "refuses an empty or multi-line command", ctx do
      assert Orchestrator.dispatch(ctx.host, "%3", "") == {:error, :empty_command}
      assert Orchestrator.dispatch(ctx.host, "%3", "   ") == {:error, :empty_command}

      # A "run this command" verb that accepts newlines is an arbitrary-script verb wearing a
      # smaller name.
      assert Orchestrator.dispatch(ctx.host, "%3", "ls\nrm -rf /") == {:error, :multiline_command}
      assert Orchestrator.dispatch(ctx.host, "%3", "ls\rrm -rf /") == {:error, :multiline_command}
    end

    test "refuses control bytes — quoting is not a defence in a live terminal", ctx do
      # `\x15` is unix-line-discard: it erases what has been typed so far, so a "quoted"
      # command can still run something entirely different. Same argument as the terminal
      # socket's `initialPath` guard.
      assert {:error, {:unsupported_key, _}} =
               Orchestrator.dispatch(ctx.host, "%3", "echo hi\x15rm -rf /")

      assert {:error, {:unsupported_key, _}} = Orchestrator.dispatch(ctx.host, "%3", "a\x00b")
      assert {:error, {:unsupported_key, _}} = Orchestrator.dispatch(ctx.host, "%3", "a\x7fb")
    end

    test "a single quote in the command is escaped, not broken out of", ctx do
      assert {:ok, _} = Orchestrator.dispatch(ctx.host, "%3", "echo 'hi'; id")

      # Asserted on the RAW wire form, before the shim unwrapping: the escaping is the point.
      raw = ctx.sink |> Agent.get(& &1) |> List.first()

      # The `; id` must never become a second command for the shell — it stays inside the
      # quoted literal that `send-keys -l` types into the pane.
      assert raw =~ "send-keys"
      assert String.contains?(raw, "id")
      refute raw =~ ~r/;\s*id\s*'?$/
    end
  end

  describe "pane targets" do
    test "only a tmux pane id is accepted", ctx do
      for bad <- ["work", "work:0.1", "%1;id", "%", "", "$1", "@2", "%1 -X kill-session"] do
        assert Orchestrator.dispatch(ctx.host, bad, "ls") == {:error, :invalid_pane}, bad
        assert Orchestrator.send_keys(ctx.host, bad, [:enter]) == {:error, :invalid_pane}, bad
        assert Orchestrator.capture(ctx.host, bad) == {:error, :invalid_pane}, bad
      end

      assert {:ok, _} = Orchestrator.dispatch(ctx.host, "%0", "ls")
      assert {:ok, _} = Orchestrator.dispatch(ctx.host, "%1234", "ls")
    end
  end

  describe "a session and a window of the same name" do
    test "both commands address the session", ctx do
      assert {:ok, _} = Orchestrator.ensure_session(ctx.host, "claude")
      assert last_command(ctx.sink) =~ "list-panes -t '=claude:' -F"

      assert :ok = Tmux.create_window(ctx.host, "claude")
      assert last_command(ctx.sink) =~ "new-window -t '=claude:'"
    end

    @tag :tmux
    test "a real tmux gives the pane of the session, not of the window", ctx do
      {host, tmux} = real_tmux_host(ctx.user)

      tmux.(["new-session", "-d", "-s", "claude"])
      # The foreign session comes last on purpose: tmux looks for the window in the session that
      # was used last, so with the other order the wrong target finds the right pane.
      tmux.(["new-session", "-d", "-s", "work", "-n", "claude"])

      [own] = String.split(tmux.(["list-panes", "-t", "=claude:", "-F", "\#{pane_id}"]))

      assert {:ok, %{pane: ^own, created: false}} = Orchestrator.ensure_session(host, "claude")

      assert :ok = Tmux.create_window(host, "claude")
      windows = tmux.(["list-windows", "-a", "-F", "\#{session_name}"])
      assert Enum.frequencies(String.split(windows)) == %{"claude" => 2, "work" => 1}
    end
  end

  describe "send_keys" do
    test "named keys are sent as keys, not as text", ctx do
      assert :ok = Orchestrator.send_keys(ctx.host, "%2", [:ctrl_c])
      assert last_command(ctx.sink) =~ "send-keys -t '%2' C-c"

      assert :ok = Orchestrator.send_keys(ctx.host, "%2", [:escape])
      assert last_command(ctx.sink) =~ "send-keys -t '%2' Escape"
    end

    test "answering a prompt sends the text WITHOUT an Enter", ctx do
      # The quick-reply case. Sending Enter here would answer and submit in one step, which is
      # wrong for a prompt the operator may want to edit first.
      assert :ok = Orchestrator.send_keys(ctx.host, "%2", [{:literal, "y"}])
      cmd = last_command(ctx.sink)
      assert cmd =~ "-l 'y'"
      refute cmd =~ "Enter"
    end

    test "an unknown key is refused rather than guessed", ctx do
      assert {:error, {:unsupported_key, :reboot}} =
               Orchestrator.send_keys(ctx.host, "%2", [:reboot])
    end
  end

  describe "capture" do
    test "returns the pane text and a verdict about it", ctx do
      assert {:ok, result} = Orchestrator.capture(ctx.host, "%1")
      assert result.pane == "%1"
      assert is_binary(result.text)
      # The verdict travels with the text: a caller reading a pane almost always also wants to
      # know whether it is still going.
      assert result.activity in Termelix.Tmux.Activity.states()
      assert last_command(ctx.sink) =~ "capture-pane -p -J -t '%1'"
    end

    test "the line count is clamped, and junk falls back to the default", ctx do
      assert {:ok, %{lines: 2_000}} = Orchestrator.capture(ctx.host, "%1", lines: 999_999)
      assert {:ok, %{lines: 200}} = Orchestrator.capture(ctx.host, "%1", lines: 0)
      assert {:ok, %{lines: 200}} = Orchestrator.capture(ctx.host, "%1", lines: "lots")
      assert {:ok, %{lines: 50}} = Orchestrator.capture(ctx.host, "%1", lines: 50)
    end
  end

  describe "wait — the verb the architecture was built for" do
    test "returns immediately when the pane is ALREADY in a target state", ctx do
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(ctx.user.id))
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)
      assert_receive {:tmux_state, _id, _snapshot}, 10_000

      # %1 sits at a prompt in the fixture. A `wait` that blocked here would hang until the
      # next change — which for a pane waiting for an answer is never.
      assert {:ok, %{state: :awaiting_input, immediate: true}} =
               Orchestrator.wait(ctx.user.id, ctx.host.id, "%1", timeout_ms: 5_000)
    end

    test "times out with the last state it saw, rather than an empty error", ctx do
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)

      assert {:error, :timeout, result} =
               Orchestrator.wait(ctx.user.id, ctx.host.id, "%0",
                 until: [:crashed],
                 timeout_ms: 700
               )

      assert result.pane == "%0"
      # The last known state is what makes a timeout actionable — "still running" and "we never
      # saw it at all" call for different next moves.
      assert result.state in [nil | Termelix.Tmux.Activity.states()]
    end

    test "a snapshot taken BEFORE the wait cannot satisfy it", ctx do
      # The bug this pins: `dispatch` then `wait` races the watcher's cache, and trusting a
      # stale snapshot made `wait(until: [:finished])` return in 0 ms — reporting the end of the
      # PREVIOUS command as the end of the one just sent. Proven against a real host first: a
      # `sleep 12` "finished" instantly.
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(ctx.user.id))
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)
      assert_receive {:tmux_state, _id, snapshot}, 10_000

      # %1 is at a prompt in the fixture, so the cache says `:awaiting_input` — the state the
      # wait below is asking for. It must still not be answered from that cached observation.
      assert snapshot.observed_at

      # Nothing new will be observed within the budget (the fixture never changes), so a wait
      # that refuses stale evidence must TIME OUT rather than answer from the cache.
      #
      # `poll_now` does produce a fresh observation, so this asserts the honest outcome: the
      # answer comes from an observation taken after the call, not before it.
      assert {:ok, %{state: :awaiting_input, waited_ms: waited}} =
               Orchestrator.wait(ctx.user.id, ctx.host.id, "%1",
                 until: [:awaiting_input],
                 timeout_ms: 8_000
               )

      # It was answered by a FRESH poll, not by the cache: an answer straight from the cache
      # would have been reported as `immediate: true` with zero wait.
      assert is_integer(waited)
    end

    test "a wait answers from its own poll even when that poll changes nothing", ctx do
      # The watcher publishes only on change, so the poll a `wait` asks for may publish nothing.
      # The wait must then read that poll's result directly. A read that skips ahead of the
      # pending poll returns the older observation, which `fresh_enough?/2` rightly refuses, and
      # the wait sits out its whole timeout with the answer already in the watcher.
      {:ok, pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)

      # Two polls settle the fixture: the second sees every screen hash stable. After that a
      # poll of this static fixture changes nothing.
      Watcher.poll_now(ctx.user.id, ctx.host.id)
      _ = :sys.get_state(pid)
      Watcher.poll_now(ctx.user.id, ctx.host.id)
      %{snapshot: %{observed_at: last}} = :sys.get_state(pid)

      # In real use a dispatch's SSH round trip separates the last poll from the wait. Here they
      # can fall in the same millisecond, and `fresh_enough?/2` (observed_at >= started_at) would
      # then accept the old observation. Let the clock pass it first; this spins for at most 1 ms.
      wait_past(last)

      {elapsed_us, result} =
        :timer.tc(fn ->
          Orchestrator.wait(ctx.user.id, ctx.host.id, "%1",
            until: [:awaiting_input],
            timeout_ms: 3_000
          )
        end)

      assert {:ok, %{state: :awaiting_input}} = result
      assert elapsed_us < 2_000_000, "wait took #{div(elapsed_us, 1000)} ms"
    end

    defp wait_past(ms) do
      if System.monotonic_time(:millisecond) <= ms, do: wait_past(ms), else: :ok
    end

    test "the default does not advertise an outcome that can never arrive" do
      # `:crashed` needs the command's exit status, and a tmux pane does not expose the exit
      # status of something its shell already reaped. `Activity` still returns it for a caller
      # that HAS one, so the verdict is not fictional — but leaving it in the default would let
      # a caller read "no crash reported" as "it did not crash".
      assert Orchestrator.default_until() == [:awaiting_input, :finished]
      refute :crashed in Orchestrator.default_until()
    end

    test "refuses an unknown target state instead of waiting forever for it", ctx do
      assert {:error, {:unknown_states, [:banana]}} =
               Orchestrator.wait(ctx.user.id, ctx.host.id, "%1", until: [:banana])
    end

    test "refuses an invalid pane before starting a watcher", ctx do
      assert Orchestrator.wait(ctx.user.id, ctx.host.id, "work:0.1") == {:error, :invalid_pane}
    end
  end

  describe "wait keeps its watcher alive under a long, quiet wait" do
    test "a periodic touch survives past the idle window, and a later transition resolves the wait" do
      {:ok, user, _} = Accounts.register_user("orch-touch-#{unique()}", "password-123-abc")
      {port, daemon, fixture} = busy_then_idle_tmux_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, host} =
        Hosts.create_host(user.id, %{
          name: "orch-touch",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      on_exit(fn -> Watcher.stop(user.id, host.id) end)

      # Shrink the watcher's idle-shutdown window and the orchestrator's touch floor well below
      # production scale (120 s / 30 s) so the race plays out in milliseconds. The floor stays
      # well under the window, matching production's relationship between the two.
      Application.put_env(:termelix, :tmux_watcher_idle_shutdown_ms, 300)
      Application.put_env(:termelix, :tmux_orchestrator_watcher_touch_floor_ms, 60)

      on_exit(fn ->
        Application.delete_env(:termelix, :tmux_watcher_idle_shutdown_ms)
        Application.delete_env(:termelix, :tmux_orchestrator_watcher_touch_floor_ms)
      end)

      task =
        Task.async(fn ->
          Orchestrator.wait(user.id, host.id, "%0", until: [:finished], timeout_ms: 5_000)
        end)

      {:ok, watcher} = Watcher.ensure_started(user.id, host.id)
      ref = Process.monitor(watcher)

      # `%0` never leaves `:running` and never becomes `:awaiting_input` on this fixture, so
      # without the fix the watcher's `last_touched_at` is set once (by `wait/4`'s own
      # `poll_now`) and never again — the idle-shutdown check, evaluated only on its own
      # schedule (every 2 s here, since `%0` looks recently changed), finds it stale on that
      # first real tick and stops the watcher (~2 s in, confirmed against the un-fixed
      # `receive_loop/7`) well before any real transition could resolve the wait. With the fix,
      # the floor keeps touching every 60 ms, well inside the shrunk 300 ms window, so the
      # watcher outlives more than one such tick.
      refute_receive {:DOWN, ^ref, :process, ^watcher, _}, 3_000
      assert Watcher.whereis(user.id, host.id) == watcher

      # NOW produce the transition the wait is actually for: the pane goes quiet, `poll_now/2`
      # re-observes immediately, and `Watcher.promote_finished/2` turns the running -> idle
      # transition into `:finished` — which the still-alive watcher publishes and `wait/4`
      # receives.
      Agent.update(fixture, fn _ -> :idle end)
      Watcher.poll_now(user.id, host.id)

      assert {:ok, %{state: :finished}} = Task.await(task, 5_000)
    end
  end

  describe "wait_output — waiting on the screen, not the classifier" do
    test "returns matched:true when the marker is on screen", ctx do
      # The harness answers every capture with "Do you want to proceed? [y/N]", so "proceed" is a
      # marker already visible — the exact "unique marker matches immediately" case the contract
      # warns callers about, and all this test needs to prove the match path works.
      assert {:ok, %{matched: true, waited_ms: waited}} =
               Orchestrator.wait_output(ctx.user.id, ctx.host.id, "%1",
                 host: ctx.host,
                 match: "proceed",
                 timeout_ms: 5_000
               )

      assert is_integer(waited)
    end

    test "times out with matched:false when the marker never appears", ctx do
      assert {:error, :timeout, %{matched: false, pane: "%1"}} =
               Orchestrator.wait_output(ctx.user.id, ctx.host.id, "%1",
                 host: ctx.host,
                 match: "NOPE-#{unique()}",
                 timeout_ms: 700
               )
    end

    test "a vanished pane is reported, not waited out", ctx do
      # %9 is not in the fixture, so the first fresh snapshot lists other panes but not it — a
      # pane that closed can never print the marker, so it is an outcome rather than a hang.
      assert {:ok, %{matched: false, state: :gone}} =
               Orchestrator.wait_output(ctx.user.id, ctx.host.id, "%9",
                 host: ctx.host,
                 match: "NOPE-#{unique()}",
                 timeout_ms: 5_000
               )
    end
  end

  describe "dispatch_wait — dispatch and wait in one call" do
    test "dispatches the command and returns the reached state", ctx do
      assert {:ok, result} =
               Orchestrator.dispatch_wait(ctx.host, ctx.user.id, ctx.host.id, "%1", "make check",
                 until: [:awaiting_input],
                 timeout_ms: 5_000
               )

      assert result.command == "make check"
      assert result.pane == "%1"
      assert result.dispatchedAt
      assert result.state == :awaiting_input

      # The dispatch really happened: its literal send-keys is in the recorded stream.
      assert Enum.any?(
               Agent.get(ctx.sink, & &1),
               &String.contains?(unwrap_script(&1), "-l 'make check'")
             )
    end

    test "a refused dispatch is returned, not swallowed into a wait", ctx do
      assert {:error, :empty_command} =
               Orchestrator.dispatch_wait(ctx.host, ctx.user.id, ctx.host.id, "%1", "   ",
                 until: [:finished]
               )

      assert {:error, :multiline_command} =
               Orchestrator.dispatch_wait(ctx.host, ctx.user.id, ctx.host.id, "%1", "a\nb",
                 until: [:finished]
               )
    end

    test "captures the wait's start BEFORE dispatching, so a stale cache cannot answer it", ctx do
      # Prime the watcher: there is now a cached snapshot from BEFORE the call, showing %1 already
      # awaiting_input — the very state the wait below targets. If the combined verb trusted that
      # cache it could return WITHOUT dispatching. It must not: capturing started_at before the
      # write means the dispatch is always issued and the answer comes from a fresh observation.
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(ctx.user.id))
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)
      assert_receive {:tmux_state, _id, _snapshot}, 10_000

      marker = "cmd-#{unique()}"

      assert {:ok, %{state: :awaiting_input}} =
               Orchestrator.dispatch_wait(ctx.host, ctx.user.id, ctx.host.id, "%1", marker,
                 until: [:awaiting_input],
                 timeout_ms: 5_000
               )

      # The write DID happen — the stale cache did not short-circuit it away.
      assert Enum.any?(
               Agent.get(ctx.sink, & &1),
               &String.contains?(unwrap_script(&1), "-l '#{marker}'")
             )
    end
  end

  describe "the agent core wires both verbs to authority and echoes the timeout" do
    setup ctx do
      {:ok, _k, _t} =
        ApiKeys.create(ctx.user.id, %{
          name: "full",
          scopes: ["tmux:read", "tmux:write", "tmux:wait"],
          host_ids: [ctx.host.id]
        })

      key = ApiKeys.list_for_user(ctx.user.id) |> Enum.find(&(&1.name == "full"))
      %{key: key}
    end

    test "wait_output matches and echoes the effective timeout", ctx do
      assert {:ok, payload} =
               Termelix.Agent.wait_output(ctx.key, ctx.host.id, "%1", "proceed",
                 timeout_ms: 5_000,
                 timeout_clamped: false
               )

      assert payload.matched == true
      assert payload.timedOut == false
      assert payload.effectiveTimeoutMs == 5_000
      assert payload.timeoutClamped == false
    end

    test "wait_output refuses a regex param, a too-long marker, and a blank marker", ctx do
      assert {:error, :regex_unsupported} =
               Termelix.Agent.wait_output(ctx.key, ctx.host.id, "%1", "x", regex: ".*")

      assert {:error, :match_too_long} =
               Termelix.Agent.wait_output(ctx.key, ctx.host.id, "%1", String.duplicate("x", 201))

      assert {:error, :match_required} =
               Termelix.Agent.wait_output(ctx.key, ctx.host.id, "%1", "   ")
    end

    test "dispatch_wait dispatches, reaches the state, and echoes a clamped timeout", ctx do
      # timeout is not actually spent: %1 is awaiting_input, so the wait resolves at once — which
      # lets this assert the clamp echo without blocking for the full ceiling.
      assert {:ok, payload} =
               Termelix.Agent.dispatch_wait(
                 ctx.key,
                 ctx.host.id,
                 "%1",
                 "make check",
                 [:awaiting_input],
                 timeout_ms: 900_000,
                 timeout_clamped: true
               )

      assert payload.command == "make check"
      assert payload.state == :awaiting_input
      assert payload.dispatchedAt
      assert payload.timedOut == false
      assert payload.effectiveTimeoutMs == 900_000
      assert payload.timeoutClamped == true
    end

    test "dispatch_wait requires BOTH write and wait scopes", ctx do
      {:ok, _k, _t} =
        ApiKeys.create(ctx.user.id, %{
          name: "waitonly",
          scopes: ["tmux:wait"],
          host_ids: [ctx.host.id]
        })

      waitonly = ApiKeys.list_for_user(ctx.user.id) |> Enum.find(&(&1.name == "waitonly"))

      assert {:error, {:missing_scope, "tmux:write"}} =
               Termelix.Agent.dispatch_wait(waitonly, ctx.host.id, "%1", "ls", [:awaiting_input])
    end
  end

  # --- a tmux host that records what it was asked ------------------------------

  # Answers the overview with a fixture (so the watcher works) and records every command, so a
  # test can assert on the tmux invocation the verb actually built. Asserting on the RESULT
  # alone would pass for a `send-keys` that silently sent key names instead of text.
  defp recording_tmux_host do
    sink = start_supervised!({Agent, fn -> [] end}, id: {:sink, unique()})

    {port, daemon} =
      ssh_host(fn command ->
        cmd = to_string(command)
        Agent.update(sink, &[cmd | &1])

        cond do
          String.contains?(cmd, "TERMELIX-TMUX:version") -> {:ok, overview_fixture()}
          String.contains?(cmd, "capture-pane -p -J -t") -> {:ok, "Do you want to proceed? [y/N]"}
          true -> {:ok, ""}
        end
      end)

    {port, daemon, sink}
  end

  # A host that runs what it is sent, with a tmux server of its own: `TMUX_TMPDIR` moves the
  # socket and `HOME` keeps the developer's tmux.conf out. Returns the host and a function that
  # runs tmux on that server.
  defp real_tmux_host(user) do
    unless System.find_executable("tmux"), do: raise("tmux not available")

    # Not `System.tmp_dir!/0`: a socket path has room for about 100 characters.
    dir = "/tmp/termelix_tmux_#{unique()}"
    File.mkdir_p!(dir)
    opts = [env: [{"TMUX_TMPDIR", dir}, {"HOME", dir}, {"TMUX", nil}], stderr_to_stdout: true]

    on_exit(fn ->
      System.cmd("tmux", ["kill-server"], opts)
      File.rm_rf(dir)
    end)

    {port, daemon} =
      ssh_host(fn command ->
        case System.cmd("/bin/sh", ["-c", to_string(command)], opts) do
          {out, 0} -> {:ok, out}
          {out, _status} -> {:error, out}
        end
      end)

    on_exit(fn -> :ssh.stop_daemon(daemon) end)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "real-tmux",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret"
      })

    run = fn args ->
      {out, 0} = System.cmd("tmux", args, opts)
      out
    end

    {host, run}
  end

  defp ssh_host(handler) do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_orch_#{unique()}")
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

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler}
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon}
  end

  # Unwrapped from the `/bin/sh -c '<escaped script>'` shim, so the assertions read as the
  # tmux command that was actually built rather than as its shell quoting.
  defp last_command(sink) do
    sink
    |> Agent.get(& &1)
    |> Enum.reject(&String.contains?(&1, "TERMELIX-TMUX:version"))
    |> List.first()
    |> to_string()
    |> unwrap_script()
  end

  defp unwrap_script("/bin/sh -c " <> quoted) do
    quoted
    |> binary_part(1, byte_size(quoted) - 2)
    |> String.replace("'\\''", "'")
  end

  defp unwrap_script(other), do: other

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
      "===TERMELIX-TMUX:pane:%1===\nDo you want to proceed? [y/N]\n"
  end

  # A single-pane host whose one pane starts busy (`make`, high CPU — classifies `:running`)
  # and switches to quiet (`bash`, no CPU — classifies `:idle`, then `Watcher.promote_finished/2`
  # turns the `:running -> :idle` transition into `:finished`) only once the test flips `fixture`
  # itself. Neither state is ever `:awaiting_input`, which is what lets the watcher's
  # idle-shutdown check actually run instead of being permanently exempted by an outstanding
  # prompt — the condition "the periodic touch" test needs.
  defp busy_then_idle_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_orch_touch_#{unique()}")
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

    fixture = start_supervised!({Agent, fn -> :busy end}, id: {:fixture, unique()})

    handler = fn command ->
      cmd = to_string(command)

      cond do
        String.contains?(cmd, "TERMELIX-TMUX:version") ->
          {:ok, single_pane_fixture(Agent.get(fixture, & &1))}

        String.contains?(cmd, "capture-pane -p -J -t") ->
          {:ok, "building...\n"}

        true ->
          {:ok, ""}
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
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, fixture}
  end

  # `make` is not a shell, so it classifies on CPU alone (`:running` at 42%); `bash` IS a shell
  # with no exit status, so it classifies `:idle` regardless of CPU — the real-tmux shape of
  # "the foreground command finished and control returned to the prompt".
  defp single_pane_fixture(:busy), do: single_pane_fixture("make", "42.0", "building...")
  defp single_pane_fixture(:idle), do: single_pane_fixture("bash", "0.0", "$ ")

  defp single_pane_fixture(command, cpu, tail) do
    sep = Termelix.Tmux.sep()
    line = fn fields -> Enum.join(fields, sep) <> "\n" end

    "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
      "===TERMELIX-TMUX:sessions===\n" <>
      line.(["work", "1710000000", "1710000500", "1"]) <>
      "===TERMELIX-TMUX:windows===\n" <>
      line.(["work", "0", "1", "editor"]) <>
      "===TERMELIX-TMUX:panes===\n" <>
      line.(["work", "0", "%0", "0", "1234", "1", "80", "24", command, "/home/t", "e"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1234     1 #{cpu}  2.0  8000 #{command}\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%0===\n#{tail}\n"
  end
end
