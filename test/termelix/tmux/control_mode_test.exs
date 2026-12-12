defmodule Termelix.Tmux.ControlModeTest do
  @moduledoc """
  Control mode is the push half of the monitor, and it has two halves worth pinning
  separately.

  The **parser** is pure and is where the silent failures live: tmux's protocol is
  line-oriented over a byte stream, so a notification split across two reads is routine, and a
  naive substring search would fire on the contents of an `%output` line rather than on an
  event.

  The **design** is verified against a real tmux (tagged `:tmux`, skipped where there is
  none), because the entire safety argument rests on claims about tmux's behaviour that are
  worth nothing unasserted: that a control client attached to its OWN session still hears
  about structural change in OTHER sessions, that it never attaches to — and so never resizes
  — the sessions it is monitoring, and that the monitor session destroys itself when the
  client goes away.
  """
  # DataCase (not plain ExUnit.Case) because the pooled-connection-monitor test below needs a
  # real user/host row — the sandbox is otherwise unused by the tests in this file.
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts, Tmux}
  alias Termelix.Tmux.ControlMode

  describe "scan/2 (pure)" do
    test "counts structural notifications" do
      assert {1, ""} = ControlMode.scan("", "%window-add @3\n")
      assert {1, ""} = ControlMode.scan("", "%sessions-changed\n")
      assert {1, ""} = ControlMode.scan("", "%session-window-changed $0 @2\n")
      assert {1, ""} = ControlMode.scan("", "%unlinked-window-add @2\n")
      assert {1, ""} = ControlMode.scan("", "%layout-change @1 abcd,80x24,0,0,1\n")
    end

    test "ignores command-block framing and the client's own lifecycle" do
      assert {0, ""} = ControlMode.scan("", "%begin 1785269722 598998 0\n")
      assert {0, ""} = ControlMode.scan("", "%end 1785269722 598998 0\n")
      assert {0, ""} = ControlMode.scan("", "%error 1785269722 598998 0\n")
      assert {0, ""} = ControlMode.scan("", "%exit\n")
    end

    test "an %output line is never structural, whatever it happens to contain" do
      # The pane could be printing anything at all, including the text of a notification —
      # `cat` a log of tmux events and a substring search would fire on every line of it.
      assert {0, ""} = ControlMode.scan("", "%output %1 hello world\n")
      assert {0, ""} = ControlMode.scan("", "%output %1 %window-add @9 %sessions-changed\n")
      assert {0, ""} = ControlMode.scan("", "%output %1 \033[1m%\033[27m some prompt\n")
    end

    # A burst is one question ("has the shape changed?") with one answer, so it must cost the
    # watcher one poll and not one per line: creating a window alone emits three or four.
    test "a burst in one chunk asks the watcher once" do
      chunk = "%window-add @3\n%sessions-changed\n%layout-change @3 abcd\n"
      {count, ""} = ControlMode.scan("", chunk)
      assert count == 3, "scan/2 counts lines; coalescing is consume/2's job"
    end

    test "a notification split across two reads is counted once, not lost" do
      # This is the failure that would be invisible: half a line matches nothing, so the
      # monitor would simply stop reacting to a class of events with no error anywhere.
      {count, rest} = ControlMode.scan("", "%window-a")
      assert count == 0
      assert rest == "%window-a"

      assert {1, ""} = ControlMode.scan(rest, "dd @3\n")
    end

    test "several notifications in one read are all counted" do
      chunk = "%sessions-changed\n%window-add @3\n%output %1 noise\n%layout-change @3 abcd\n"
      assert {3, ""} = ControlMode.scan("", chunk)
    end

    # tmux ships `automatic-rename on`, so a window is renamed after EVERY foreground command.
    # Counting that as a shape change turns "somebody is typing" into one SSH overview per
    # command — the exact opposite of what holding this channel is for.
    test "a rename is not a shape change, however many arrive" do
      assert {0, ""} = ControlMode.scan("", "%window-renamed @3 zsh\n")
      assert {0, ""} = ControlMode.scan("", "%unlinked-window-renamed @3 vim\n")

      renames = String.duplicate("%window-renamed @3 make\n", 50)
      assert {0, ""} = ControlMode.scan("", renames)
    end

    test "carries a trailing partial line and tolerates CRLF" do
      assert {1, "%window-ad"} = ControlMode.scan("", "%sessions-changed\r\n%window-ad")
    end

    test "an empty read changes nothing" do
      assert {0, "partial"} = ControlMode.scan("partial", "")
    end
  end

  describe "the command" do
    test "attaches to its own monitor session, never to a user's" do
      command = Tmux.control_mode_command()

      assert command =~ "-C"
      assert command =~ Tmux.monitor_session_name()
      assert command =~ "new-session -A"

      # The safety property, asserted rather than assumed: a control client is an attached
      # client and tmux sizes a session to its smallest attached client, so attaching to a
      # monitored session could shrink the panes being monitored.
      refute command =~ "attach-session"
    end

    test "makes tmux destroy the monitor session when the client detaches" do
      # The only cleanup that still works when WE are the thing that died.
      assert Tmux.control_mode_command() =~ "destroy-unattached on"
    end

    test "runs sleep rather than a shell in the monitor session" do
      assert Tmux.control_mode_command() =~ "sleep"
    end
  end

  describe "enabled?/0" do
    test "is off unless switched on — the channel and the remote session are a footprint" do
      original = Application.get_env(:termelix, :tmux_control_mode_enabled)
      on_exit(fn -> Application.put_env(:termelix, :tmux_control_mode_enabled, original) end)

      Application.put_env(:termelix, :tmux_control_mode_enabled, false)
      refute ControlMode.enabled?()

      Application.put_env(:termelix, :tmux_control_mode_enabled, true)
      assert ControlMode.enabled?()
    end

    test "ensure_started/3 refuses while disabled, so callers just keep polling" do
      original = Application.get_env(:termelix, :tmux_control_mode_enabled)
      on_exit(fn -> Application.put_env(:termelix, :tmux_control_mode_enabled, original) end)
      Application.put_env(:termelix, :tmux_control_mode_enabled, false)

      assert ControlMode.ensure_started("u1", 1) == {:error, :disabled}
      assert ControlMode.whereis("u1", 1) == nil
    end
  end

  describe "the pooled ssh connection is monitored" do
    setup do
      original = Application.get_env(:termelix, :tmux_control_mode_enabled)
      Application.put_env(:termelix, :tmux_control_mode_enabled, true)
      on_exit(fn -> Application.put_env(:termelix, :tmux_control_mode_enabled, original) end)
      :ok
    end

    test "control mode exits when its pooled conn dies out from under it" do
      {:ok, user, _} =
        Accounts.register_user(
          "ctlmode-#{System.unique_integer([:positive])}",
          "password-123-abc"
        )

      {port, daemon} = accepting_ssh_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, host} =
        Hosts.create_host(user.id, %{
          name: "ctlmode",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, cm} = ControlMode.ensure_started(user.id, host.id, self())
      on_exit(fn -> ControlMode.stop(user.id, host.id) end)
      ref = Process.monitor(cm)

      # Blocks until `handle_continue(:connect)` has actually run — `:sys.get_state/1` is the
      # "instead of sleeping to synchronize" idiom, and `connect/1` really does dial the fake
      # SSH daemon above.
      %{conn: conn} = :sys.get_state(cm)
      assert is_pid(conn)

      # Kill the pooled conn OUT FROM UNDER control mode, the way a crash or a revocation
      # would. Before the fix nothing here ever noticed: a conn-process crash produces no
      # channel-level `:ssh_cm` close (only closing the CHANNEL does, and `conn` is not linked
      # to this process), so it sat on a dead conn/chan pair forever, structurally alive but
      # never receiving another notification — the watcher it feeds silently stopped getting
      # pushes.
      Process.exit(conn, :kill)

      assert_receive {:DOWN, ^ref, :process, ^cm, _reason}, 2_000
    end

    test "an unterminated stream past the buffer cap stops the process instead of growing" do
      {:ok, user, _} =
        Accounts.register_user(
          "ctlmode-cap-#{System.unique_integer([:positive])}",
          "password-123-abc"
        )

      {port, daemon} = accepting_ssh_host()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      {:ok, host} =
        Hosts.create_host(user.id, %{
          name: "ctlmode-cap",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, cm} = ControlMode.ensure_started(user.id, host.id, self())
      on_exit(fn -> ControlMode.stop(user.id, host.id) end)
      ref = Process.monitor(cm)

      %{conn: conn, chan: chan} = :sys.get_state(cm)
      assert is_pid(conn)

      # No newline anywhere in it, so it can only ever land in `state.buffer` — exactly the
      # shape a compromised or misbehaving host could hold this GenServer's heap open with.
      data = String.duplicate("a", 65_536 + 1)
      send(cm, {:ssh_cm, conn, {:data, chan, 0, data}})

      assert_receive {:DOWN, ^ref, :process, ^cm, {:output_too_large, 65_536}}, 2_000
    end

    defp accepting_ssh_host do
      {:ok, _} = Application.ensure_all_started(:ssh)
      dir = Path.join(System.tmp_dir!(), "termelix_ctlmode_#{System.unique_integer([:positive])}")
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

      # A real control-mode session's exec never returns on its own — it streams for as long
      # as the channel stays open. Answering it here (`{:ok, ""}`) would end the exec and close
      # the channel itself within a moment of connecting, which is a second, RACY way for the
      # process to stop and would make this test pass whether or not the fix does anything —
      # exactly the failure mode this item is about. Blocking forever means the channel closes
      # for exactly one reason: the client kills its own `conn`.
      handler = fn _command -> receive(do: (:never_arrives -> :ok)) end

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
  end

  # The claims the safety argument rests on, checked against a real tmux server on a private
  # socket. Without these the moduledoc is a hypothesis.
  describe "against a real tmux server" do
    @describetag :tmux

    setup do
      unless System.find_executable("tmux"), do: raise("tmux not available")

      socket = "termelix_ctl_test_#{System.unique_integer([:positive])}"
      on_exit(fn -> System.cmd("tmux", ["-L", socket, "kill-server"], stderr_to_stdout: true) end)

      {_, 0} =
        System.cmd(
          "tmux",
          [
            "-L",
            socket,
            "-f",
            "/dev/null",
            "new-session",
            "-d",
            "-s",
            "usersess",
            "-x",
            "200",
            "-y",
            "50"
          ],
          stderr_to_stdout: true
        )

      {:ok, socket: socket}
    end

    test "a control client on its own session hears structural change in another session, " <>
           "never attaches to it, and cleans itself up",
         %{socket: socket} do
      monitor = Tmux.monitor_session_name()

      port =
        Port.open({:spawn_executable, System.find_executable("tmux")}, [
          :binary,
          :exit_status,
          args: [
            "-L",
            socket,
            "-f",
            "/dev/null",
            "-C",
            "new-session",
            "-A",
            "-s",
            monitor,
            "-x",
            "80",
            "-y",
            "24",
            "sleep 2147483647",
            ";",
            "set-option",
            "-t",
            monitor,
            "destroy-unattached",
            "on"
          ]
        ])

      # Reshape the USER session while the control client watches its own.
      assert_receive {^port, {:data, _}}, 5_000
      run(socket, ["new-window", "-t", "usersess", "-n", "probewin"])
      run(socket, ["split-window", "-t", "usersess"])

      notifications = drain(port, 3_000)

      # The push we rely on: structural change in a session we are NOT attached to.
      assert {n, _rest} = ControlMode.scan("", notifications)
      assert n > 0, "expected structural notifications, got: #{inspect(notifications)}"
      # The safety property: the user's session was never attached, so it was never resized.
      {sessions, 0} =
        System.cmd(
          "tmux",
          ["-L", socket, "list-sessions", "-F", "#{}#{}"] ++
            ["-F", "#\{session_name} attached=#\{session_attached}"],
          stderr_to_stdout: true
        )

      assert sessions =~ "usersess attached=0"
      assert sessions =~ "#{monitor} attached=1"

      # And the cleanup: closing the control client destroys the monitor session.
      Port.close(port)

      wait_until(fn ->
        {out, _} =
          System.cmd("tmux", ["-L", socket, "list-sessions", "-F", "#\{session_name}"],
            stderr_to_stdout: true
          )

        not String.contains?(out, monitor)
      end)
    end

    defp run(socket, args) do
      {_, 0} = System.cmd("tmux", ["-L", socket] ++ args, stderr_to_stdout: true)
    end

    defp drain(port, timeout) do
      deadline = System.monotonic_time(:millisecond) + timeout
      collect(port, deadline, "")
    end

    defp collect(port, deadline, acc) do
      remaining = deadline - System.monotonic_time(:millisecond)

      if remaining <= 0 do
        acc
      else
        receive do
          {^port, {:data, data}} -> collect(port, deadline, acc <> data)
        after
          remaining -> acc
        end
      end
    end

    defp wait_until(fun, attempts \\ 50) do
      cond do
        fun.() -> :ok
        attempts == 0 -> flunk("monitor session was not destroyed after the client detached")
        true -> Process.sleep(100) && wait_until(fun, attempts - 1)
      end
    end
  end
end
