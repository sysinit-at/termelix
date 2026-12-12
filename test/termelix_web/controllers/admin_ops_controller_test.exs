defmodule TermelixWeb.AdminOpsControllerTest do
  @moduledoc """
  The admin runtime readout and the single-session kill.

  The routes are wired by the orchestrator, so these tests assemble the pipeline they will run
  under by hand — `TermelixWeb.Plugs.RequireAdmin` with the `:admin_access` message, then the
  action — rather than dispatching through the router. That is also what makes the refusal test
  meaningful: it exercises the actual gate, not a stand-in.

  Every fixture registers itself in a Registry from a process that answers nothing (a bare
  `Process.sleep(:infinity)`), which is both the cheapest fake and the exact failure this
  endpoint has to survive: a reader that secretly calls into a session fails here instead of
  passing and hanging in production.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Audit}
  alias TermelixWeb.AdminOpsController
  alias TermelixWeb.Plugs.RequireAdmin

  setup do
    {:ok, admin, true} = Accounts.register_user("ops-admin", "correct horse battery staple")
    {:ok, user, false} = Accounts.register_user("ops-user", "another good long passphrase")

    %{admin: admin, user: user}
  end

  describe "GET /admin/ops/runtime" do
    test "reports the node, its VM figures and the four things it holds open", %{admin: admin} do
      session = inert_session("sess-1", "user-a", 7)
      inert_session("sess-2", "user-b", 9, last_detached_at: 1_700_000_000_000, ready: false)
      inert_tunnel("user-a", "tunnel-one", 7, :connected)
      inert_conn(<<1, 2, 3>>, "user-a")
      inert_watcher("user-a", 7)

      body = runtime(admin) |> json_response(200)

      assert body["node"] == to_string(node())

      assert %{
               "processCount" => processes,
               "processLimit" => limit,
               "runQueue" => run_queue,
               "memory" => %{"totalBytes" => total, "binaryBytes" => binary}
             } = body["vm"]

      assert is_integer(processes) and processes > 0
      assert limit >= processes
      assert is_integer(run_queue)
      assert total > 0 and is_integer(binary)

      assert body["counts"]["terminalSessions"] >= 2
      assert body["counts"]["tunnels"] >= 1
      assert body["counts"]["sshConnections"] >= 1
      assert body["counts"]["tmuxWatchers"] >= 1

      row = session_row(body, "sess-1")

      assert row["userId"] == "user-a"
      assert row["hostId"] == 7
      assert row["ready"] == true
      assert row["attached"] == true
      assert row["lastDetachedAt"] == nil
      assert row["pid"] == inspect(session)
      assert row["memoryBytes"] > 0
      assert row["messageQueueLen"] == 0
      assert is_integer(row["reductions"])

      detached = session_row(body, "sess-2")
      assert detached["attached"] == false
      assert detached["lastDetachedAt"] == 1_700_000_000_000
      assert detached["ready"] == false

      assert [tunnel] = Enum.filter(body["tunnels"], &(&1["userId"] == "user-a"))
      assert tunnel["status"] == "connected"
      assert tunnel["connected"] == true
      assert tunnel["hostId"] == 7
      assert tunnel["memoryBytes"] > 0

      assert [conn] = Enum.filter(body["sshConnections"], &(&1["ownerId"] == "user-a"))
      assert conn["memoryBytes"] > 0
    end

    test "headroom is the configured cap minus the live children", %{admin: admin} do
      body = runtime(admin) |> json_response(200)

      # The caps come from the supervisors themselves (application.ex), so this asserts the
      # arithmetic and the reachability of the limit, not a number copied into the controller.
      for key <- ~w(terminalSessions tunnels sshConnections tmuxWatchers) do
        row = body["supervisors"][key]

        assert row["stalled"] == false, "#{key} supervisor did not answer inside the deadline"
        assert is_integer(row["active"]) and row["active"] >= 0
        assert is_integer(row["maxChildren"]) and row["maxChildren"] > 0
        assert row["headroom"] == row["maxChildren"] - row["active"]
      end
    end

    test "no user-authored label, credential or pool key reaches the body", %{admin: admin} do
      inert_session("sess-secret", "user-a", 7, host_name: "prod-db-hostname-label")
      inert_tunnel("user-a", "jump-to-payroll", 7, :failed, reason: "auth failed for root")
      inert_conn("pool-key-standing-in-for-the-digest", "user-a")

      raw = runtime(admin).resp_body

      refute raw =~ "prod-db-hostname-label"
      refute raw =~ "jump-to-payroll"
      refute raw =~ "auth failed for root"
      refute raw =~ "pool-key-standing-in-for-the-digest"

      # Nothing shaped like a secret has a place in this payload at all.
      for field <- ~w(password privateKey private_key keyPassword hostName name reason) do
        refute raw =~ field
      end
    end

    test "a session that answers nothing is listed rather than stalling the request", %{
      admin: admin
    } do
      wedged = inert_session("sess-wedged", "user-a", 7)

      # The fixture really is unresponsive: a call into it times out. Anything that reached the
      # session instead of its Registry value would hang this endpoint the same way.
      assert catch_exit(GenServer.call(wedged, :info, 100))

      task = Task.async(fn -> runtime(admin) end)

      assert {:ok, conn} = Task.yield(task, 2_000) || Task.shutdown(task, :brutal_kill),
             "the readout hung on an unresponsive session"

      assert session_row(json_response(conn, 200), "sess-wedged")["userId"] == "user-a"
    end

    test "a non-admin is refused with the :admin_access body", %{user: user} do
      assert %{"error" => "Admin access required"} =
               user |> gate() |> json_response(403)
    end
  end

  describe "DELETE /admin/ops/sessions/:id" do
    test "stops that session, leaves the others, and writes an audit row", %{admin: admin} do
      target = responsive_session("sess-kill", "user-a", 7)
      bystander = inert_session("sess-keep", "user-b", 9)

      ref = Process.monitor(target)

      assert %{"message" => "Session stopped", "id" => "sess-kill"} =
               admin |> kill("sess-kill") |> json_response(200)

      assert_receive {:DOWN, ^ref, :process, ^target, _reason}, 5_000
      assert Registry.lookup(Termelix.Terminal.Registry, "sess-kill") == []
      assert [{^bystander, _}] = Registry.lookup(Termelix.Terminal.Registry, "sess-keep")

      %{logs: [row]} =
        Audit.list_page(%{filters: %{action: "kill_terminal_session"}, limit: 10, offset: 0})

      assert row.username == "ops-admin"
      assert row.resourceType == "terminal_session"
      assert row.resourceId == "sess-kill"
      # Whose session it was — the fact that makes the row worth keeping — as ids only.
      assert row.details =~ ~s("ownerId":"user-a")
      refute row.details =~ "hostName"
    end

    test "an unknown id is a 404 and audits nothing", %{admin: admin} do
      assert %{"error" => "Session not found"} =
               admin |> kill("no-such-session") |> json_response(404)

      assert %{logs: []} =
               Audit.list_page(%{
                 filters: %{action: "kill_terminal_session"},
                 limit: 10,
                 offset: 0
               })
    end

    test "a non-admin cannot kill anyone's session", %{user: user} do
      pid = inert_session("sess-survives", "user-a", 7)

      assert %{"error" => "Admin access required"} =
               user |> gate() |> json_response(403)

      assert Process.alive?(pid)
    end
  end

  # --- pipeline --------------------------------------------------------------

  # The `:admin_access` half of `pipe_through [:api, :authenticated, :admin_access]`;
  # `Authenticate` is what puts `:current_user` there, and is not what is under test.
  defp gate(user) do
    build_conn()
    |> assign(:current_user, user)
    |> RequireAdmin.call(RequireAdmin.init(message: "Admin access required"))
  end

  defp runtime(user), do: user |> gate() |> AdminOpsController.runtime(%{})

  defp kill(user, id), do: user |> gate() |> AdminOpsController.kill_session(%{"id" => id})

  defp session_row(body, id), do: Enum.find(body["terminalSessions"], &(&1["id"] == id))

  # --- fixtures --------------------------------------------------------------

  defp inert_session(id, user_id, host_id, opts \\ []) do
    register(Termelix.Terminal.Registry, id, %{
      user_id: user_id,
      host_id: host_id,
      host_name: Keyword.get(opts, :host_name, "h"),
      created_at: System.system_time(:millisecond),
      ready: Keyword.get(opts, :ready, true),
      last_detached_at: Keyword.get(opts, :last_detached_at)
    })
  end

  defp inert_tunnel(user_id, name, host_id, status, opts \\ []) do
    rendered =
      %{connected: status == :connected, status: Atom.to_string(status)}
      |> then(fn s ->
        case Keyword.get(opts, :reason) do
          nil -> s
          reason -> Map.put(s, :reason, reason)
        end
      end)

    register(Termelix.Tunnels.Registry, {user_id, name}, %{
      user_id: user_id,
      host_id: host_id,
      status: rendered
    })
  end

  defp inert_conn(key, owner_id),
    do: register(Termelix.SSH.ConnRegistry, key, %{owner_id: owner_id})

  defp inert_watcher(user_id, host_id),
    do: register(Termelix.Tmux.WatcherRegistry, {user_id, host_id}, %{user_id: user_id})

  # A live owner that handles nothing: enough for every reader that works off the Registry
  # value, and a trap for any reader that does not.
  defp register(registry, key, value) do
    parent = self()

    pid =
      spawn(fn ->
        {:ok, _} = Registry.register(registry, key, value)
        send(parent, {:registered, self()})
        Process.sleep(:infinity)
      end)

    assert_receive {:registered, ^pid}, 2_000
    on_exit(fn -> if Process.alive?(pid), do: Process.exit(pid, :kill) end)
    pid
  end

  # The kill path needs an owner that terminates the way a real session does — `Session.stop/1`
  # kills what does not stop in 5s, and a test that waited that out would be measuring the
  # fallback instead of the stop.
  defp responsive_session(id, user_id, host_id) do
    {:ok, pid} =
      Agent.start(fn ->
        {:ok, _} =
          Registry.register(Termelix.Terminal.Registry, id, %{
            user_id: user_id,
            host_id: host_id,
            host_name: "h",
            created_at: System.system_time(:millisecond),
            ready: true,
            last_detached_at: nil
          })

        :registered
      end)

    on_exit(fn -> if Process.alive?(pid), do: Process.exit(pid, :kill) end)
    pid
  end
end
