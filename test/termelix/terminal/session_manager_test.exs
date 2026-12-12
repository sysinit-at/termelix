defmodule Termelix.Terminal.SessionManagerTest do
  @moduledoc """
  The two caps that refuse a terminal session, and the trace each one leaves.

  Both refusals were already correct — they refuse, and they refuse for the right reason. What
  was missing is that neither said so anywhere: the atom went back to the socket and nothing was
  logged or emitted, so a node parked at its `max_children` bound and a node with a bug produced
  exactly the same evidence (none). These tests pin the observable half: which atom, which
  `[:termelix, :overload]` metadata, and that the per-user check reports before the node-wide one
  can, so a user at their own cap is never told the server is full.
  """
  use ExUnit.Case, async: false

  alias Termelix.Terminal.SessionManager

  @registry Termelix.Terminal.Registry
  @supervisor Termelix.Terminal.SessionSupervisor

  setup do
    ref = :telemetry_test.attach_event_handlers(self(), [[:termelix, :overload]])
    on_exit(fn -> :telemetry.detach(ref) end)
    %{user_id: "cap-user-#{System.unique_integer([:positive])}"}
  end

  describe "the per-user cap" do
    test "refuses with :session_limit and reports the limit it enforced", %{user_id: user_id} do
      fill_user(user_id)

      assert SessionManager.create(user_id, 1, "h", %{}) == {:error, :session_limit}

      assert_receive {[:termelix, :overload], _ref, %{count: 1}, meta}

      assert meta == %{
               resource: :terminal_session,
               scope: :user,
               limit: SessionManager.max_sessions_per_user(),
               user_id: user_id
             }
    end

    test "reports once per refusal, not once per session the user holds", %{user_id: user_id} do
      fill_user(user_id)

      assert {:error, :session_limit} = SessionManager.create(user_id, 1, "h", %{})

      assert_receive {[:termelix, :overload], _ref, _measurements, %{scope: :user}}
      refute_receive {[:termelix, :overload], _ref, _measurements, _meta}, 50
    end

    test "another user's sessions do not trip it", %{user_id: user_id} do
      fill_user("someone-else-#{System.unique_integer([:positive])}")

      # No overload for a user holding nothing — the cap is per account, and an event that fired
      # for the wrong one would make the metric read as node-wide pressure that does not exist.
      refute_receive {[:termelix, :overload], _ref, _measurements, %{user_id: ^user_id}}, 50
    end
  end

  describe "the node-wide cap" do
    test "a full SessionSupervisor refuses with :max_children and reports scope :node", %{
      user_id: user_id
    } do
      fill_supervisor(@supervisor)

      assert SessionManager.create(user_id, 1, "h", %{}) == {:error, :max_children}

      assert_receive {[:termelix, :overload], _ref, %{count: 1}, meta}

      # `limit` is nil on purpose: the bound lives on the supervisor in application.ex and is not
      # readable from here, and a hardcoded copy would drift the moment someone tuned it.
      assert meta == %{
               resource: :terminal_session,
               scope: :node,
               limit: nil,
               user_id: user_id
             }
    end

    test "a user at their own cap on a full node hears about their cap, not the node's", %{
      user_id: user_id
    } do
      # Both conditions hold at once. The per-user check runs first and short-circuits, which is
      # the useful ordering: the user can act on their own cap, and telling them the SERVER is
      # full when they are holding ten sessions sends them to an operator who can do nothing.
      fill_user(user_id)
      fill_supervisor(@supervisor)

      assert SessionManager.create(user_id, 1, "h", %{}) == {:error, :session_limit}

      assert_receive {[:termelix, :overload], _ref, _measurements, %{scope: :user}}
      refute_receive {[:termelix, :overload], _ref, _measurements, %{scope: :node}}, 50
    end
  end

  describe "create/4 admission under concurrency" do
    test "a burst of concurrent creates admits exactly the per-user cap", %{user_id: user_id} do
      # `create/4` used to read the Registry count and start the child as two separate
      # moments (`check_user_cap/1`, then `DynamicSupervisor.start_child/2` — the new
      # session only registers inside its own `init/1`). A burst of concurrent callers could
      # each read the same under-cap count before any of them registered, and all pass. This
      # fires `limit + 5` real creates at once and pins that exactly `limit` are admitted —
      # not `limit` at the Registry level after the fact, but `limit` at the moment `create/4`
      # answered each caller.
      limit = SessionManager.max_sessions_per_user()
      {port, daemon} = fake_sshd()
      on_exit(fn -> :ssh.stop_daemon(daemon) end)

      conn_opts = %{host: "127.0.0.1", port: port, username: "tester", password: "secret"}

      results =
        1..(limit + 5)
        |> Task.async_stream(
          fn _ -> SessionManager.create(user_id, 1, "h", conn_opts) end,
          max_concurrency: limit + 5,
          timeout: 15_000
        )
        |> Enum.map(fn {:ok, result} -> result end)

      successes = Enum.filter(results, &match?({:ok, _id, _pid}, &1))
      refusals = Enum.filter(results, &(&1 == {:error, :session_limit}))

      on_exit(fn ->
        Enum.each(successes, fn {:ok, _id, pid} ->
          if Process.alive?(pid), do: Process.exit(pid, :kill)
        end)
      end)

      assert length(successes) == limit
      assert length(refusals) == 5
    end
  end

  describe "stop_user_sessions/1" do
    test "stops several wedged sessions concurrently, not one at a time", %{user_id: user_id} do
      # Same fixture the cap tests use: a plain (non-trapping) spawned process registered the
      # way a real Session is. `Session.stop/1` sends `exit(pid, :normal)`, which is a no-op
      # against a process that is not trapping exits and not itself — so the fake session never
      # dies on its own, `GenServer.stop/3` times out after Session's own @stop_timeout_ms
      # (5 s), and the :kill fallback lands. That is "a fake Session that ignores :normal stop."
      pids = for i <- 1..3, do: register_fake_session(user_id, "wedged-#{user_id}-#{i}")

      started = System.monotonic_time(:millisecond)
      assert SessionManager.stop_user_sessions(user_id) == 3
      elapsed = System.monotonic_time(:millisecond) - started

      # Sequential would cost 3 * 5 s (15 s); concurrent costs ~one 5 s stop bound. The upper
      # bound leaves room for scheduler noise while still rejecting anything close to
      # sequential.
      assert elapsed < 9_000

      Enum.each(pids, fn pid ->
        refute Process.alive?(pid)
      end)
    end

    test "returns 0 without stopping anything when the user has no sessions", %{
      user_id: user_id
    } do
      assert SessionManager.stop_user_sessions(user_id) == 0
    end
  end

  describe "stop_auth_session/2 (single-session revocation)" do
    test "stops only the sessions opened by the given auth session", %{user_id: user_id} do
      pid_a = register_fake_terminal_session(user_id, "auth-a")
      pid_b = register_fake_terminal_session(user_id, "auth-b")

      assert SessionManager.stop_auth_session(user_id, "auth-a") == 1

      refute Process.alive?(pid_a)
      assert Process.alive?(pid_b)
    end

    test "a nil auth session id is refused rather than matching sessions with no auth session", %{
      user_id: user_id
    } do
      # A session created before this field existed, or by a caller with no auth session id,
      # also registers with `auth_session_id: nil` — a `nil` argument here must never
      # mass-match every one of them.
      pid = register_fake_terminal_session(user_id, nil)

      assert SessionManager.stop_auth_session(user_id, nil) == 0
      assert Process.alive?(pid)
    end
  end

  # A Registry entry backed by a real (if otherwise empty) GenServer, so
  # `Termelix.Terminal.Session.stop/1`'s plain `GenServer.stop/3` can actually stop it — unlike
  # `register_fake_session/2` below, which only needs to be listed, never stopped.
  defp register_fake_terminal_session(user_id, auth_session_id) do
    parent = self()

    {:ok, pid} =
      Agent.start_link(fn ->
        {:ok, _} =
          Registry.register(@registry, "fake-#{System.unique_integer([:positive])}", %{
            user_id: user_id,
            host_id: 1,
            host_name: "h",
            auth_session_id: auth_session_id,
            created_at: System.system_time(:millisecond),
            ready: true,
            last_detached_at: nil
          })

        send(parent, :registered)
      end)

    receive do
      :registered -> :ok
    after
      1000 -> flunk("fake terminal session never registered")
    end

    on_exit(fn -> if Process.alive?(pid), do: Agent.stop(pid) end)
    pid
  end

  # Registry entries with no live session behind them: the cap is decided from the registry
  # values alone, so processes that answer nothing are enough — and prove no call is made.
  defp fill_user(user_id) do
    for i <- 1..SessionManager.max_sessions_per_user() do
      register_fake_session(user_id, "fake-#{user_id}-#{i}")
    end
  end

  defp register_fake_session(user_id, id) do
    parent = self()

    pid =
      spawn(fn ->
        {:ok, _} =
          Registry.register(@registry, id, %{
            user_id: user_id,
            host_id: 1,
            host_name: "h",
            created_at: System.system_time(:millisecond),
            ready: true,
            last_detached_at: System.system_time(:millisecond)
          })

        send(parent, :registered)
        Process.sleep(:infinity)
      end)

    receive do
      :registered -> :ok
    after
      1000 -> flunk("fake session never registered")
    end

    on_exit(fn -> Process.exit(pid, :kill) end)
    pid
  end

  # Start throwaway children until the supervisor refuses one, rather than starting exactly
  # `max_children`: the number is configured in application.ex, other tests may hold children of
  # their own, and a test that hardcodes 200 starts passing for the wrong reason the day it moves.
  defp fill_supervisor(supervisor) do
    spec = %{id: :filler, start: {Agent, :start_link, [fn -> :filler end]}, restart: :temporary}

    pids = start_fillers(supervisor, spec, [])
    on_exit(fn -> Enum.each(pids, &DynamicSupervisor.terminate_child(supervisor, &1)) end)
    pids
  end

  defp start_fillers(supervisor, spec, acc) do
    case DynamicSupervisor.start_child(supervisor, spec) do
      {:ok, pid} -> start_fillers(supervisor, spec, [pid | acc])
      {:error, :max_children} -> acc
    end
  end

  # A real, throwaway local daemon rather than a bogus conn_opts map: `create/4` runs
  # `ConnectOpts.build/2` (and so `Credential.resolve/2`) synchronously as part of building
  # the client's connect args, before the handshake itself — a conn_opts shape that module
  # was never meant to see would be its own bug and not the one this test is pinning.
  defp fake_sshd do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_session_manager_test_#{unique()}")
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
        shell: fn _u, _p -> spawn(fn -> Process.sleep(:infinity) end) end
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {:ssh.daemon_info(daemon) |> elem(1) |> Keyword.fetch!(:port), daemon}
  end

  defp unique, do: System.unique_integer([:positive])
end
