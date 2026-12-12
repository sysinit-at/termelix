defmodule TermelixWeb.AdminOpsController do
  @moduledoc """
  Live introspection of what this node is holding open, and the one operator action that needs
  it: stopping a single terminal session.

  ## Why it exists at all

  The release ships with distribution off (`RELEASE_DISTRIBUTION=none`, rel/env.sh.eex), so
  `bin/termelix remote` and `rpc` do not reach the running node — deliberately, because the
  cookie is baked into the image. `bin/termelix eval` still works but boots a SEPARATE VM, so
  `Termelix.Console` answers from the database and says so in its own moduledoc: it can never
  report a session, a tunnel or a pooled connection, because from where it stands there are
  none. Between the two, "RSS is at 400 MB, which session is holding it, how close am I to the
  caps" was unanswerable without restarting the very thing being investigated — and a restart
  destroys every `restart: :temporary` session and tunnel, i.e. the state you wanted to look at.
  The BEAM knows all of it; nothing exposed it.

  ## Every read is lock-free, and that is the point

  An operator reaches this endpoint for exactly one reason: something is already wedged. So it
  never sends a message to a session, a tunnel or a pooled connection. It reads the Registry
  values those processes maintain for readers (`Termelix.Terminal.SessionManager`'s moduledoc
  explains why they carry state at all) and `Process.info/2`, which the runtime answers from a
  signal the target handles even while it is blocked inside `:ssh` or a `GenServer.call`. One
  hung session must not be able to take the readout that would have identified it.

  The only processes it talks to are the DynamicSupervisors it reports headroom for, because a
  child count and the `max_children` cap exist nowhere else — and both reads block:
  `DynamicSupervisor.count_children/1` calls with `:infinity`, and a DynamicSupervisor is
  unavailable for as long as a child's `init/1` runs (AGENTS.md: "a blocked init wedges the whole
  DynamicSupervisor"). Those probes therefore run off-process with a deadline and degrade to
  `stalled: true` — a supervisor that will not answer is a finding, not a reason to hang the
  request.

  Reported: terminal sessions, tunnels, pooled SSH connections and tmux watchers
  (`@dynamic_supervisors`). **Not** reported, though they are in the tree with `max_children` of
  their own: `Termelix.Tmux.ControlSupervisor` and `Termelix.Metrics.ReachabilitySupervisor`.
  Both hold interest-driven children nobody opens by hand, which is why they were not added
  here — but it means this readout showing headroom everywhere is not the same as the node
  having it.

  ## What it must never carry

  This lists every user's processes to whoever is admin, so it is identifiers, counts,
  timestamps, pids and byte counts, and nothing else. Three omissions are deliberate:

    * **Host and tunnel names.** Both Registry values carry the user-chosen label; neither is
      reported. `host_id` identifies the row for an admin who can already look the host up
      through the admin surfaces, and free text authored by another user has no business
      widening this readout into a way to read their inventory.
    * **The `Termelix.SSH.ConnRegistry` key**, not even truncated. It is
      `sha256(term_to_binary({host, port, username, password, private_key, key_password,
      owner_id}))` (`Termelix.SSH.Pool.key_for/1`) — every input except the secret is knowable,
      so publishing the digest publishes an offline oracle that confirms a guessed password.
    * **Tunnel `reason` strings**, which are failure text from the far side rather than an
      identifier, and `Termelix.Terminal.Session`'s buffer, which holds shell output and with it
      whatever the user typed at a password prompt. Byte counts are as close as this gets.
  """
  use Phoenix.Controller, formats: [:json]

  import Plug.Conn, only: [get_req_header: 2]
  import TermelixWeb.ControllerHelpers, only: [error: 3, client_ip: 1]

  alias Termelix.Audit
  alias Termelix.Terminal.Session

  @terminal_registry Termelix.Terminal.Registry
  @tunnel_registry Termelix.Tunnels.Registry
  @conn_registry Termelix.SSH.ConnRegistry
  @watcher_registry Termelix.Tmux.WatcherRegistry

  # Reported key => the DynamicSupervisor whose headroom it describes. The `max_children` caps
  # themselves live in application.ex and are read back from the supervisors at runtime rather
  # than copied here — see `supervisor_limit/1`.
  @dynamic_supervisors [
    terminalSessions: Termelix.Terminal.SessionSupervisor,
    tunnels: Termelix.Tunnels.TunnelSupervisor,
    sshConnections: Termelix.SSH.ConnSupervisor,
    tmuxWatchers: Termelix.Tmux.WatcherSupervisor
  ]

  # Per-supervisor probe deadline. Generous enough that a busy-but-healthy supervisor answers,
  # short enough that every probe timing out at once cannot turn this into a request an operator
  # gives up on.
  @probe_timeout_ms 250

  # GET /admin/ops/runtime  (admin only, :admin_access pipeline)
  def runtime(conn, _params) do
    json(conn, %{
      node: to_string(node()),
      vm: vm(),
      # Registry counts are ETS reads and cost nothing, so they are reported even where the
      # per-row list is (tmux watchers: the slice a subscriber's interest starts, identified by
      # {user, host} — a count is the whole question anyone asks about them).
      counts: %{
        terminalSessions: Registry.count(@terminal_registry),
        tunnels: Registry.count(@tunnel_registry),
        sshConnections: Registry.count(@conn_registry),
        tmuxWatchers: Registry.count(@watcher_registry)
      },
      terminalSessions: terminal_sessions(),
      tunnels: tunnels(),
      sshConnections: ssh_connections(),
      supervisors: supervisors()
    })
  end

  @doc """
  `DELETE /admin/ops/sessions/:id` — stop one terminal session, whoever owns it.

  Deliberately not ownership-checked: `Termelix.Terminal.SessionManager.destroy/2` exists for a
  user closing their own tab, and an operator whose node is being held up by somebody else's
  runaway session needs the opposite. That is why the action is audited, and why the route is
  admin-gated in the router rather than here.
  """
  def kill_session(conn, %{"id" => id}) do
    case Registry.lookup(@terminal_registry, id) do
      # `Session.stop/1` is bounded and always ends with the process gone (it kills a session
      # that will not stop in 5s) — the property this action needs, since the sessions worth
      # killing from here are exactly the ones that are stuck.
      [{pid, value}] ->
        Session.stop(pid)
        audit_kill(conn, id, value)
        json(conn, %{message: "Session stopped", id: id})

      [] ->
        error(conn, 404, "Session not found")
    end
  end

  # --- terminal sessions -----------------------------------------------------

  defp terminal_sessions do
    @terminal_registry
    |> Registry.select([{{:"$1", :"$2", :"$3"}, [], [{{:"$1", :"$2", :"$3"}}]}])
    |> Enum.map(fn {id, pid, value} ->
      %{
        id: id,
        userId: value.user_id,
        hostId: value.host_id,
        createdAt: value.created_at,
        # Set by `{:ssh_ready}` through `Registry.update_value/3`: a session is listed from the
        # moment it is created, so an unready row is one still in (or failing) its handshake.
        ready: value.ready,
        # `last_detached_at` is nil while a socket is attached AND in the short window between
        # create and the first attach — the value carries no third state, and inventing one
        # would need a call into the session, which is exactly what this endpoint may not do.
        attached: is_nil(value.last_detached_at),
        lastDetachedAt: value.last_detached_at
      }
      |> Map.merge(process_stats(pid))
    end)
  end

  # --- tunnels ---------------------------------------------------------------

  # `Termelix.Tunnels` reads the same values, but every reader it exposes is scoped to one user
  # (its Registry key is `{user_id, name}`) and this is the node-wide view. The select is the
  # same lock-free read, widened; nothing is asked of the tunnel processes.
  defp tunnels do
    @tunnel_registry
    |> Registry.select([{{{:"$1", :_}, :"$2", :"$3"}, [], [{{:"$1", :"$2", :"$3"}}]}])
    |> Enum.map(fn {user_id, pid, value} ->
      %{
        userId: user_id,
        hostId: value.host_id,
        # Only the two fields of the rendered status that are state rather than prose. The pid
        # is what identifies the row here, since the name is the user's own text.
        status: value.status.status,
        connected: value.status.connected
      }
      |> Map.merge(process_stats(pid))
    end)
  end

  # --- pooled SSH connections ------------------------------------------------

  defp ssh_connections do
    @conn_registry
    |> Registry.select([{{:_, :"$1", :"$2"}, [], [{{:"$1", :"$2"}}]}])
    |> Enum.map(fn {pid, value} ->
      Map.merge(%{ownerId: Map.get(value, :owner_id)}, process_stats(pid))
    end)
  end

  # --- process + VM figures --------------------------------------------------

  # `Process.info/2`, never a call: the runtime answers it for a process that is blocked in a
  # receive, which every session this endpoint exists to explain is. `nil` when the process died
  # between the Registry read and here — a race that is normal and must read as "gone", not 500.
  defp process_stats(pid) do
    case Process.info(pid, [:memory, :message_queue_len, :reductions]) do
      [memory: memory, message_queue_len: queue_len, reductions: reductions] ->
        %{
          pid: inspect(pid),
          memoryBytes: memory,
          messageQueueLen: queue_len,
          reductions: reductions
        }

      nil ->
        %{pid: inspect(pid), memoryBytes: nil, messageQueueLen: nil, reductions: nil}
    end
  end

  defp vm do
    memory = :erlang.memory()

    %{
      processCount: :erlang.system_info(:process_count),
      processLimit: :erlang.system_info(:process_limit),
      schedulers: :erlang.system_info(:schedulers_online),
      runQueue: :erlang.statistics(:total_run_queue_lengths),
      uptimeMs: elem(:erlang.statistics(:wall_clock), 0),
      memory: %{
        totalBytes: memory[:total],
        processesBytes: memory[:processes],
        # The number that closes the loop on a per-session `memoryBytes` that looks too small:
        # scrollback is refcounted binaries, which live off-heap and are counted here and
        # nowhere else (`Termelix.Terminal.Session` says the same about `max_heap_size`).
        binaryBytes: memory[:binary],
        etsBytes: memory[:ets],
        atomBytes: memory[:atom]
      }
    }
  end

  # --- supervisor headroom ---------------------------------------------------

  defp supervisors do
    Map.new(@dynamic_supervisors, fn {key, name} -> {key, supervisor_row(name)} end)
  end

  defp supervisor_row(name) do
    case probe(fn -> {active_children(name), supervisor_limit(name)} end) do
      {active, limit} ->
        %{active: active, maxChildren: limit, headroom: headroom(active, limit), stalled: false}

      nil ->
        %{active: nil, maxChildren: nil, headroom: nil, stalled: true}
    end
  end

  defp active_children(name) do
    %{active: active} = DynamicSupervisor.count_children(name)
    active
  end

  # `max_children` is enforced by the supervisor and exposed by no public function, so it is
  # read out of its state rather than restated here — a second copy of the numbers in
  # application.ex would drift silently and overstate (or understate) the headroom an operator
  # is deciding on. `Map.get/2` on purpose: the struct is internal, and a shape change in a
  # future OTP/Elixir must degrade to "unknown" rather than 500 the whole readout. `:infinity`
  # is normalised to nil, so `maxChildren` is a number or absent and never a mixed-type field.
  defp supervisor_limit(name) do
    case Map.get(:sys.get_state(name, @probe_timeout_ms), :max_children) do
      limit when is_integer(limit) -> limit
      _infinity_or_unknown -> nil
    end
  end

  defp headroom(active, limit) when is_integer(active) and is_integer(limit), do: limit - active
  defp headroom(_active, _limit), do: nil

  # Bounded, off-process supervisor probe. Both reads block on the supervisor, and a
  # DynamicSupervisor stops answering for as long as one child's `init/1` runs — so the endpoint
  # whose job is to explain a stuck node must not be stoppable by one. `async_nolink` because a
  # probe that exits (a supervisor that is not running at all) must be a `null` row, not a 500.
  defp probe(fun) do
    task = Task.Supervisor.async_nolink(Termelix.TaskSupervisor, fun)

    case Task.yield(task, @probe_timeout_ms) || Task.shutdown(task, :brutal_kill) do
      {:ok, value} -> value
      _timeout_or_exit -> nil
    end
  end

  # --- audit -----------------------------------------------------------------

  defp audit_kill(conn, session_id, value) do
    Audit.log(conn.assigns.current_user, "kill_terminal_session", "terminal_session", %{
      resource_id: session_id,
      ip_address: client_ip(conn),
      user_agent: user_agent(conn),
      # Whose session was stopped, and to which host — the two facts that make the row
      # reconstructible later. Ids, as everywhere else here.
      details: Jason.encode!(%{ownerId: value.user_id, hostId: value.host_id})
    })
  end

  defp user_agent(conn) do
    case get_req_header(conn, "user-agent") do
      [value | _] -> value
      [] -> ""
    end
  end
end
