defmodule Termelix.Tmux.Watcher do
  @moduledoc """
  One process per watched host, polling its tmux state so nobody else has to.

  ## Why this exists

  The monitor polls from the *browser*: every open tab issues its own SSH exec on its own timer,
  so two tabs on one host meant two connections doing identical work, and closing the tab meant
  the fleet stopped being observed at all. That is the wrong place for the loop. An agent that
  dispatches a command and walks away needs the state to keep being collected after every human
  has closed every tab — otherwise "tell me when it finishes" cannot be built at all.

  So the server owns the loop, one watcher per host regardless of how many viewers there are,
  and viewers subscribe to `Phoenix.PubSub` instead of driving SSH.

  ## Started by interest, stopped by its absence

  A watcher is not started for every host that exists — that would open an SSH connection to
  every machine the operator has ever saved, forever, whether or not anyone cares. It is started
  on demand (`ensure_started/2`) and stops itself after `@idle_shutdown_ms` with no subscribers
  and no agent waiting on it. Interest is refreshed by `touch/2`.

  ## The adaptive interval

  Polling a host every 2 s forever is rude to the host and expensive for us; polling every 30 s
  makes `awaiting_input` arrive too late to be useful. So the interval follows what the host is
  actually doing:

    * something changed on the last tick, or a pane is `:awaiting_input` -> **2 s**
    * something changed within the last minute -> **5 s**
    * quiet -> **30 s**
    * failing -> exponential backoff to 5 min, because a host that is down does not become
      reachable faster by being asked more often.

  ## Pushed change, sampled state

  The interval ladder is a mitigation for polling, not a cure: a pane that appears one second
  after a quiet tick is found up to 30 seconds later. `Termelix.Tmux.ControlMode` (opt-in)
  holds one persistent control-mode channel per host and pushes STRUCTURAL change — a session
  created, a window or pane appearing or going away (`%sessions-changed`,
  `%unlinked-window-add`, `%unlinked-window-close`, `%session-window-changed`,
  `%window-pane-changed`; renames deliberately excluded, see that module) — which arrives here
  as `{:tmux_structure_changed, host_id}` and collapses straight into an immediate tick.

  It does not replace the poll and cannot: the activity classifier needs a `ps` CPU sample and
  a `capture-pane` screen hash, and tmux pushes neither. So `:awaiting_input` on an EXISTING
  pane is still found by sampling, at the sampling interval. The channel makes the monitor
  react to the shape of the host changing, not to what a pane is doing.

  ## Skip-and-log, not crash-and-restart

  Two conditions make a host permanently unwatchable rather than temporarily unreachable: the
  owner's DEK cannot be unwrapped (so the credentials are ciphertext — see
  `Termelix.Hosts.fetch_for_connect/2`), and the host is gone. Both would otherwise raise on
  every tick and burn the supervisor's restart intensity until it gave up on siblings too. The
  watcher publishes the reason and stops cleanly — a diagnosis the operator can see, instead of
  a crash loop they have to read logs to understand.
  """

  use GenServer, restart: :transient

  require Logger

  alias Termelix.Hosts
  alias Termelix.Tmux
  alias Termelix.Tmux.Activity
  alias Termelix.Tmux.ControlMode
  alias Termelix.Tmux.HookState

  @registry Termelix.Tmux.WatcherRegistry
  @supervisor Termelix.Tmux.WatcherSupervisor

  @active_interval_ms 2_000
  @recent_interval_ms 5_000
  @idle_interval_ms 30_000
  @max_backoff_ms 300_000

  # How long a change counts as "recent" for the middle interval.
  @recent_window_ms 60_000

  # No subscriber and no waiter for this long and the watcher stops. Long enough to survive a
  # page reload, short enough that a closed tab does not leave an SSH poll running for an hour.
  # Overridable (`:tmux_watcher_idle_shutdown_ms`) so a test can shrink it rather than run this
  # for real — see `Orchestrator`'s periodic touch, which exists to keep a long `wait` under it.
  @idle_shutdown_ms 120_000

  @type key :: {String.t(), integer()}

  # The last observation of every watcher, so `snapshot/2` can answer while the watcher is
  # inside a slow SSH poll. Rows are `{key, watcher_pid, snapshot}`, written only by the watcher
  # that owns the key; a read serves a row only for the pid the Registry names now.
  @table :termelix_tmux_snapshots

  # --- table (owned by Termelix.EtsOwner) -------------------------------------

  @doc "Create the snapshot table if absent; idempotent (see `Termelix.EtsOwner`)."
  @spec ensure_table() :: :ok
  def ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        :ets.new(
          @table,
          [:named_table, :public, :set, {:read_concurrency, true}] ++
            Termelix.EtsOwner.heir_opt()
        )

        :ok

      _tid ->
        :ok
    end
  rescue
    ArgumentError -> :ok
  end

  @doc """
  Drop the rows of watchers that are gone. A watcher deletes its own row when it stops, but
  not when it is killed, and a row holds screen tails. Driven every 60 s by `Termelix.EtsOwner`;
  the argument only matches the other tenants' signature.
  """
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(_now_ms \\ 0) do
    ensure_table()

    @table
    |> :ets.select([{{:"$1", :"$2", :_}, [], [{{:"$1", :"$2"}}]}])
    |> Enum.reject(fn {_key, pid} -> Process.alive?(pid) end)
    |> Enum.map(fn {key, pid} -> :ets.match_delete(@table, {key, pid, :_}) end)
    |> length()
  end

  # --- api --------------------------------------------------------------------

  @doc """
  Start a watcher for `host_id` owned by `user_id`, or return the running one. Idempotent, and
  safe to call on every subscribe.
  """
  @spec ensure_started(String.t(), integer()) :: {:ok, pid()} | {:error, term()}
  def ensure_started(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil ->
        case DynamicSupervisor.start_child(@supervisor, {__MODULE__, {user_id, host_id}}) do
          {:ok, pid} -> {:ok, pid}
          {:error, {:already_started, pid}} -> {:ok, pid}
          {:error, reason} -> {:error, reason}
        end

      pid ->
        {:ok, pid}
    end
  end

  @doc "The running watcher for this (user, host), or nil."
  @spec whereis(String.t(), integer()) :: pid() | nil
  def whereis(user_id, host_id) do
    case Registry.lookup(@registry, {user_id, host_id}) do
      [{pid, _}] -> pid
      _ -> nil
    end
  end

  @doc """
  Observe now instead of at the next scheduled tick.

  For a caller that has just CHANGED something and needs to know what happened — `wait/4`
  after a `dispatch`. Without it the caller either accepts a snapshot taken before its own
  action (which is how a `wait` returns the result of the previous command) or blocks for up to
  a full idle interval to find out about something that already happened.

  A cast, and idempotent in effect: the worst case is one extra observation.
  """
  @spec poll_now(String.t(), integer()) :: :ok
  def poll_now(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :poll_now)
    end
  end

  @doc """
  A hook reported new ground truth for `pane_id`; reclassify that pane and publish on change —
  WITHOUT any SSH.

  The fresh state is already in `Termelix.Tmux.HookState` (the caller wrote it before calling
  this), so re-running the pane's classification against the CACHED snapshot picks it up. A hook
  is more authoritative than any overview we could take in response, and re-polling per event
  would be a round trip on the hottest path in the system — so this deliberately does not tick.

  `:ok` even when no watcher is running: the caller `ensure_started/2`s first, and a missing
  watcher means nobody is subscribed, so there is nothing to republish to. The `entry` is
  accepted for API symmetry but not read — the handler re-reads `HookState`, which is at least as
  fresh and never behind a race.
  """
  @spec hook_event(String.t(), integer(), String.t(), term()) :: :ok
  def hook_event(user_id, host_id, pane_id, _entry) do
    case whereis(user_id, host_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, {:hook_event, pane_id})
    end
  end

  @doc """
  Record interest, keeping the watcher alive. Cheap enough to call on every poll or SSE tick.
  """
  @spec touch(String.t(), integer()) :: :ok
  def touch(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :touch)
    end
  end

  @doc """
  The last observation, without touching SSH. `{:ok, snapshot}` where `snapshot` carries an
  `age_ms` so a caller can decide whether it is fresh enough, or `:miss` before the first tick.

  `age_ms` is not decoration. A cached value with no age is indistinguishable from a live one,
  and a caller that cannot tell will eventually show a five-minute-old screen as current.
  """
  @spec snapshot(String.t(), integer()) :: {:ok, map()} | :miss
  def snapshot(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil ->
        :miss

      pid ->
        case cached(pid, {user_id, host_id}) do
          # The table, so a read never waits behind a tick's SSH exec. A read is interest, as
          # the call below has always counted it.
          {:ok, snapshot} ->
            GenServer.cast(pid, :touch)
            {:ok, with_age(snapshot)}

          # Nothing observed yet: the call waits for the first tick, which `init/1` runs before
          # any message. Callers that start a watcher and read at once depend on that.
          :none ->
            GenServer.call(pid, :snapshot, 5_000)
        end
    end
  catch
    :exit, _ -> :miss
  end

  @doc """
  Like `snapshot/2`, but answered by the watcher after every message already sent to it. A
  caller that has just sent `poll_now/2` gets that poll's observation.

  `Orchestrator.wait/4` needs this: the watcher publishes only on change, so the poll a wait
  asks for may publish nothing, and the table can still hold the observation from before the
  wait. The price is the old one: the read waits behind a tick in flight, for up to 5 s.
  """
  @spec snapshot_after_poll(String.t(), integer()) :: {:ok, map()} | :miss
  def snapshot_after_poll(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil -> :miss
      pid -> GenServer.call(pid, :snapshot, 5_000)
    end
  catch
    :exit, _ -> :miss
  end

  # `Registry` unregisters a dead watcher only when it handles that process's `:DOWN`, so
  # `whereis/2` can still name a watcher that was just killed (revocation does that). Its row
  # holds screen tails, so the liveness check is not optional.
  defp cached(pid, key) do
    case :ets.lookup(@table, key) do
      [{^key, ^pid, snapshot}] -> if Process.alive?(pid), do: {:ok, snapshot}, else: :none
      _ -> :none
    end
  rescue
    # The table is briefly absent while `Termelix.EtsOwner` restarts.
    ArgumentError -> :none
  end

  defp with_age(snapshot), do: Map.put(snapshot, :age_ms, now() - snapshot.observed_at)

  @doc "PubSub topic for one host's updates: `{:tmux_state, host_id, snapshot}`."
  @spec topic(String.t(), integer()) :: String.t()
  def topic(user_id, host_id), do: "tmux:#{user_id}:#{host_id}"

  @doc "PubSub topic for every host of one user — what the control channel subscribes to."
  @spec user_topic(String.t()) :: String.t()
  def user_topic(user_id), do: "tmux:#{user_id}"

  @doc """
  Stop every watcher belonging to `user_id`, returning how many were stopped.

  Revocation's fourth surface, and the one most likely to be forgotten because a watcher is
  not something a user opened — it is something the server started on their behalf. It holds
  their credentials and dials their host on a timer, and it does NOT expire while any pane is
  `awaiting_input` (by design: a pane waiting for an answer is exactly what must not be
  dropped). So a revoked user's watcher would have gone on polling their machine, with their
  key, indefinitely.
  """
  @spec stop_user_watchers(String.t()) :: non_neg_integer()
  def stop_user_watchers(user_id) do
    pids =
      Registry.select(@registry, [
        {{:_, :"$1", :"$2"}, [{:==, {:map_get, :user_id, :"$2"}, user_id}], [:"$1"]}
      ])

    # Concurrently, as `SessionManager.stop_user_sessions/1` and `Pool.close_user_conns/1` do. A
    # watcher inside a slow SSH poll answers a stop only after the poll, so each stop can take
    # its whole timeout. One at a time that was N timeouts, and `Revocation.revoke_user/2`
    # deactivates the user's API keys only after this returns.
    if pids != [] do
      pids
      |> Task.async_stream(&stop_or_kill/1,
        max_concurrency: length(pids),
        timeout: stop_timeout() + 1_000,
        on_timeout: :kill_task
      )
      |> Stream.run()
    end

    # A killed watcher skips `terminate/2`, and its row holds screen tails. Do not leave them for
    # the sweep on the one path whose purpose is to remove a user's state now.
    delete_user_snapshots(user_id)

    length(pids)
  end

  defp delete_user_snapshots(user_id) do
    :ets.match_delete(@table, {{user_id, :_}, :_, :_})
  rescue
    ArgumentError -> true
  end

  defp stop_or_kill(pid) do
    GenServer.stop(pid, :normal, stop_timeout())
  catch
    :exit, {:noproc, _} -> :ok
    :exit, _ -> Process.exit(pid, :kill)
  end

  # Overridable so a test of stuck watchers runs in milliseconds, not in 5 s per watcher.
  defp stop_timeout, do: Application.get_env(:termelix, :tmux_watcher_stop_timeout_ms, 5_000)

  @doc "Stop the watcher for this (user, host). Idempotent."
  @spec stop(String.t(), integer()) :: :ok
  def stop(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 5_000)
    end
  catch
    :exit, _ -> :ok
  end

  @doc false
  def start_link({user_id, host_id}) do
    GenServer.start_link(__MODULE__, {user_id, host_id},
      name: {:via, Registry, {@registry, {user_id, host_id}, %{user_id: user_id}}}
    )
  end

  # --- server -----------------------------------------------------------------

  @impl true
  def init({user_id, host_id}) do
    # Nothing blocking here: `init/1` runs inside the supervisor, and an SSH dial in it would
    # serialize every other watcher's startup behind this host's connect timeout.
    {:ok,
     %{
       user_id: user_id,
       host_id: host_id,
       snapshot: nil,
       states: %{},
       # Last published agent lifecycle phase per pane (from a hook, via `Termelix.Tmux.HookState`).
       # Tracked alongside `states` so an agent transition — `:working -> :ready`,
       # `-> :awaiting_approval` — is detectable and publishable even though `:state` did not move.
       agent_phases: %{},
       # Last tick's screen per pane — the second sample `Activity.classify/1`'s
       # `hash_stable?` needs, and the only piece of the observation that cannot come from a
       # single poll.
       tails: %{},
       last_change_at: nil,
       last_touched_at: now(),
       failures: 0,
       timer: nil,
       control_monitor: nil
     }, {:continue, :first_tick}}
  end

  @impl true
  def handle_continue(:first_tick, state) do
    # Monitored, not linked: a control channel that cannot start (tmux too old, feature off,
    # host unreachable) must cost this watcher nothing, and one that dies later must degrade
    # it to plain polling rather than take it down.
    control =
      case ControlMode.ensure_started(state.user_id, state.host_id, self()) do
        {:ok, pid} -> Process.monitor(pid)
        {:error, _reason} -> nil
      end

    {:noreply, tick(%{state | control_monitor: control})}
  end

  @impl true
  def handle_call(:snapshot, _from, state) do
    reply =
      case state.snapshot do
        nil -> :miss
        snapshot -> {:ok, with_age(snapshot)}
      end

    {:reply, reply, %{state | last_touched_at: now()}}
  end

  @impl true
  def handle_cast(:touch, state), do: {:noreply, %{state | last_touched_at: now()}}

  def handle_cast(:poll_now, state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    {:noreply, tick(%{state | timer: nil, last_touched_at: now()})}
  end

  # A hook wrote fresh ground truth for one pane. Reclassify JUST that pane against the cached
  # snapshot and publish on change — no SSH. A hook is also unambiguous interest, so it refreshes
  # the idle timer. With no baseline yet there is nothing to merge into, so fall back to a poll to
  # establish one (the hook is already in ETS and will be picked up by that tick's classify).
  def handle_cast({:hook_event, pane_id}, state) do
    state = %{state | last_touched_at: now()}

    case state.snapshot do
      nil ->
        if state.timer, do: Process.cancel_timer(state.timer)
        {:noreply, tick(%{state | timer: nil})}

      _snapshot ->
        {:noreply, apply_hook_pane(state, pane_id)}
    end
  end

  @impl true
  def handle_info(:tick, state) do
    if idle_too_long?(state) do
      Logger.debug("tmux watcher for host #{state.host_id} stopping: no interest")
      {:stop, :normal, state}
    else
      {:noreply, tick(state)}
    end
  end

  # The control channel saw the host's shape change. Observe now rather than at the next
  # scheduled tick — this is the whole point of holding that channel, and it also refreshes
  # interest, because a host actively being reshaped is a host somebody cares about.
  def handle_info({:tmux_structure_changed, host_id}, %{host_id: host_id} = state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    state = %{state | timer: nil, last_touched_at: now()}

    # Floored at the fastest interval the ladder would ever choose on its own. A push is a
    # reason to observe SOONER, never a reason to observe faster than this watcher is willing
    # to poll: one tmux action emits a burst of notifications, and a host being actively worked
    # on emits them continuously, so an unfloored push turns the channel that was supposed to
    # save SSH execs into one that multiplies them.
    case @active_interval_ms - age_of_last_observation(state) do
      remaining when remaining > 0 ->
        {:noreply, %{state | timer: Process.send_after(self(), :tick, remaining)}}

      _due ->
        {:noreply, tick(state)}
    end
  end

  # The control channel died. Degrade to plain polling — which is exactly what a watcher on a
  # host without control mode has always done — and do not try to restart it here: a host that
  # cannot hold the channel would otherwise be reconnected on every tick.
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{control_monitor: ref} = state) do
    Logger.debug("tmux control channel for host #{state.host_id} ended; polling only")
    {:noreply, %{state | control_monitor: nil}}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    forget_snapshot(state)
    # The channel exists for this watcher; without this it would outlive the thing it feeds and
    # keep a monitor session open on the host for nobody.
    ControlMode.stop(state.user_id, state.host_id)
    :ok
  end

  # --- the loop ---------------------------------------------------------------

  defp tick(state) do
    case Hosts.fetch_for_connect(state.host_id, state.user_id) do
      {:ok, host} ->
        state |> observe(host) |> schedule()

      # Permanently unwatchable, both of them. Publishing the reason and stopping beats raising
      # every tick against the supervisor's restart intensity — and beats silence, which is what
      # an operator gets today when a watcher dies for a reason nobody surfaced.
      {:error, reason} ->
        publish(state, %{
          available: false,
          unwatchable: reason,
          sessions: [],
          observed_at: now()
        })

        Logger.info("tmux watcher for host #{state.host_id} stopping: #{reason}")
        # `Process.exit(self(), :normal)` skips `terminate/2`, so the row goes here.
        forget_snapshot(state)
        Process.exit(self(), :normal)
        state
    end
  end

  defp observe(state, host) do
    case Tmux.overview(host, state.user_id) do
      {:ok, overview} ->
        snapshot =
          overview
          |> classify_panes(state.tails, state.user_id, state.host_id)
          |> Map.put(:host_id, state.host_id)
          |> Map.put(:observed_at, now())

        state
        |> Map.put(:failures, 0)
        |> record(snapshot)

      {:error, reason} ->
        Logger.debug("tmux watcher for host #{state.host_id}: #{inspect(reason)}")
        %{state | failures: state.failures + 1}
    end
  end

  # Attach an activity verdict to every pane. The overview already carries the pane's command
  # and its CPU sample; `Activity` turns those into the question a caller actually has. `user_id`
  # and `host_id` are threaded through so the per-pane classify can look up the hook ground truth
  # keyed on `{user_id, host_id, pane_id}`.
  defp classify_panes(%{sessions: sessions} = overview, previous_tails, user_id, host_id)
       when is_list(sessions) do
    %{
      overview
      | sessions: Enum.map(sessions, &classify_session(&1, previous_tails, user_id, host_id))
    }
  end

  defp classify_session(session, previous_tails, user_id, host_id) do
    windows =
      Enum.map(
        Map.get(session, :windows, []),
        &classify_window(&1, previous_tails, user_id, host_id)
      )

    %{session | windows: windows}
  end

  defp classify_window(window, previous_tails, user_id, host_id) do
    panes =
      Enum.map(Map.get(window, :panes, []), &classify_pane(&1, previous_tails, user_id, host_id))

    %{window | panes: panes}
  end

  # The key names here are the ones `Termelix.Tmux.enrich_pane/3` actually produces. Getting
  # them wrong does not fail loudly — `Map.get/2` returns nil and `Activity.classify/1` is
  # total by design — it just silently degrades every verdict to "no evidence", which is the
  # worst possible failure for a classifier and is invisible from the outside.
  defp classify_pane(pane, previous_tails, user_id, host_id) do
    tail = Map.get(pane, :screenTail)

    # Ground truth, when the agent's hooks have supplied it and it is still fresh. `get/4` returns
    # `:miss` for a stale entry, so a dead agent falls back to the heuristic automatically — the
    # freshness lives here, never in the (clockless) classifier. Fetched once.
    hook = hook_observation(user_id, host_id, Map.get(pane, :id))

    verdict =
      Activity.classify(%{
        argv: Map.get(pane, :topCommand) || Map.get(pane, :command),
        # `:cpuPercent`, not `:cpu`.
        cpu_delta: Map.get(pane, :cpuPercent),
        screen_tail: tail,
        # The second sample `Activity` asks for: whether the screen is the same as it was last
        # tick. That is what separates "blocked on I/O" from "about to print something", and it
        # is only knowable across two observations — which is why the watcher computes it and
        # the classifier does not.
        hash_stable?: stable?(previous_tails, Map.get(pane, :id), tail),
        hook: hook
      })

    pane
    |> Map.put(:activity, verdict.state)
    |> Map.put(:activityEvidence, verdict.evidence)
    |> Map.put(:agentPhase, verdict.agent_phase)
    |> Map.put(:agentTool, hook && hook.tool)
  end

  defp hook_observation(user_id, host_id, pane_id) do
    case HookState.get(user_id, host_id, pane_id) do
      {:ok, entry} -> %{phase: entry.phase, tool: entry.tool}
      :miss -> nil
    end
  end

  defp stable?(_previous, nil, _tail), do: nil
  defp stable?(_previous, _pane_id, nil), do: nil

  defp stable?(previous, pane_id, tail) do
    case Map.fetch(previous, pane_id) do
      {:ok, ^tail} -> true
      {:ok, _different} -> false
      # Never seen before: not evidence of stability, and saying "true" would report a pane as
      # settled the first time it is ever observed.
      :error -> nil
    end
  end

  # Publish only when something actually changed. A watcher that broadcasts an identical
  # snapshot every 2 s makes every subscriber re-render for nothing, and buries the transitions
  # that matter in the ones that do not.
  defp record(state, snapshot) do
    # Cross-sample promotion BEFORE anything else reads the states, and the snapshot is
    # rewritten to match — `Orchestrator.wait/4` reads the pane's `:activity` out of the
    # snapshot, so a promotion that only touched the states map would be invisible to it.
    promoted = promote_finished(state.states, pane_states(snapshot))
    snapshot = apply_states(snapshot, promoted)
    states = promoted
    agent_phases = pane_agent_phases(snapshot)

    # A hook can move the agent phase (`:working -> :ready`) without moving `:state` at all — that
    # is the whole point of `:ready` mapping to `:working`. So the change guard compares BOTH, or a
    # turn-ended event would be silently dropped as "nothing changed".
    changed? = states != state.states or agent_phases != state.agent_phases

    transitions = transitions(state.states, states)
    agent_transitions = agent_transitions(state.agent_phases, agent_phases, snapshot)

    # Mirror BEFORE publishing. A subscriber may answer a message with `snapshot/2` (the inbox
    # consumer reads pane context on `:tmux_transition`), and it must get this observation, not
    # the one before. The old call could not overtake the callback that published; a table read
    # can.
    mirror_snapshot(state, snapshot)

    if changed? or state.snapshot == nil do
      publish(state, snapshot)
      Enum.each(transitions, &publish_transition(state, &1))
      Enum.each(agent_transitions, &publish_agent_transition(state, &1))
    end

    %{
      state
      | snapshot: snapshot,
        states: states,
        agent_phases: agent_phases,
        tails: pane_tails(snapshot),
        last_change_at: if(changed?, do: now(), else: state.last_change_at)
    }
  end

  # `record/2` is the only place `state.snapshot` changes, so the table follows it exactly.
  defp mirror_snapshot(state, snapshot) do
    :ets.insert(@table, {{state.user_id, state.host_id}, self(), snapshot})
  rescue
    ArgumentError ->
      ensure_table()
      :ets.insert(@table, {{state.user_id, state.host_id}, self(), snapshot})
  end

  # Only this watcher's own row: a successor may already have written one under the same key.
  defp forget_snapshot(state) do
    :ets.match_delete(@table, {{state.user_id, state.host_id}, self(), :_})
  rescue
    ArgumentError -> true
  end

  # Reclassify a single pane against the CACHED snapshot (no SSH) and run it through the same
  # `record/2` machinery, so the hook merge produces exactly the transitions and publishes a poll
  # would — only without the round trip. `record/2` recomputes promotion, states, agent phases and
  # both transition kinds from the rewritten snapshot, and publishes only on change.
  defp apply_hook_pane(state, pane_id) do
    snapshot =
      reclassify_pane(state.snapshot, pane_id, state.tails, state.user_id, state.host_id)

    record(state, snapshot)
  end

  defp reclassify_pane(%{sessions: sessions} = snapshot, pane_id, tails, user_id, host_id)
       when is_list(sessions) do
    %{
      snapshot
      | sessions:
          Enum.map(sessions, fn session ->
            %{
              session
              | windows:
                  Enum.map(Map.get(session, :windows, []), fn window ->
                    %{
                      window
                      | panes:
                          Enum.map(Map.get(window, :panes, []), fn pane ->
                            if Map.get(pane, :id) == pane_id,
                              do: classify_pane(pane, tails, user_id, host_id),
                              else: pane
                          end)
                    }
                  end)
            }
          end)
    }
  end

  defp reclassify_pane(snapshot, _pane_id, _tails, _user_id, _host_id), do: snapshot

  # Keyed on `:id` — the field `Termelix.Tmux.parse_panes/1` writes. It was `:paneId`, which
  # only exists on the METRICS map, so every pane hashed to the same `nil` key: N panes
  # collapsed into one entry, the last one won, and a pane arriving at `awaiting_input` was
  # silently dropped whenever any other pane sorted after it. The watcher looked like it was
  # working — it published snapshots on every change — while emitting transitions for a pane
  # that does not exist.
  defp pane_states(snapshot), do: pane_map(snapshot, :activity)

  # Only panes a hook actually spoke for. A pane with no fresh hook has `:agentPhase` nil, and
  # including those would make the map churn against `%{}` on the first tick for nothing — this
  # keeps the agent-phase change guard quiet unless a hook is genuinely in play.
  defp pane_agent_phases(snapshot) do
    for {id, phase} <- pane_map(snapshot, :agentPhase), not is_nil(phase), into: %{} do
      {id, phase}
    end
  end

  @doc """
  Promote `:idle` to `:finished` for a pane that was `:running` or `:working` on the previous
  observation.

  `Activity.classify/1` is pure and sees ONE sample, so a pane sitting at a shell prompt is
  `:idle` whether the operator has been reading email for an hour or a build just exited a
  second ago. Those are the same picture and different events — and the second one is the whole
  answer to "tell me when it finishes".

  Without this, `:finished` was **unreachable**: the watcher never supplies a
  `last_exit_status`, which is the only other route to it, so `wait(until: [:finished])` — part
  of the DEFAULT — ran to its timeout on every command that completed normally. Worse than a
  wrong answer: `notable?(:running, :idle)` is false, so nothing was published either, and a
  human watching the monitor saw the pane go quiet with no event at all.

  Only from `:running`/`:working`. Promoting from `:awaiting_input` would report a prompt
  someone answered as a completed command, and promoting from `nil` would fire on the first
  observation of every idle pane on the host.
  """
  @spec promote_finished(%{optional(String.t()) => atom()}, %{optional(String.t()) => atom()}) ::
          %{optional(String.t()) => atom()}
  def promote_finished(previous, current) do
    Map.new(current, fn {pane_id, state} ->
      case {Map.get(previous, pane_id), state} do
        {was, :idle} when was in [:running, :working] -> {pane_id, :finished}
        _ -> {pane_id, state}
      end
    end)
  end

  # Rewrite each pane's `:activity` from the promoted map, so the snapshot a subscriber (and
  # `wait`) reads agrees with the transition that was published about it.
  defp apply_states(%{sessions: sessions} = snapshot, states) when is_list(sessions) do
    %{
      snapshot
      | sessions:
          Enum.map(sessions, fn session ->
            %{
              session
              | windows:
                  Enum.map(Map.get(session, :windows, []), fn window ->
                    %{
                      window
                      | panes:
                          Enum.map(Map.get(window, :panes, []), fn pane ->
                            case Map.fetch(states, Map.get(pane, :id)) do
                              {:ok, activity} -> Map.put(pane, :activity, activity)
                              :error -> pane
                            end
                          end)
                    }
                  end)
            }
          end)
    }
  end

  defp apply_states(snapshot, _states), do: snapshot

  defp pane_tails(snapshot), do: pane_map(snapshot, :screenTail)

  defp pane_map(snapshot, field) do
    for session <- Map.get(snapshot, :sessions, []),
        window <- Map.get(session, :windows, []),
        pane <- Map.get(window, :panes, []),
        id = Map.get(pane, :id),
        is_binary(id),
        into: %{} do
      {id, Map.get(pane, field)}
    end
  end

  # Only the transitions worth telling a human about — `Activity.notable?/2` decides, so the
  # rule lives with the classification rather than being reinvented per consumer.
  defp transitions(previous, current) do
    # `from` is computed in the BODY, not as a comprehension clause. Written as
    # `from = Map.get(previous, pane_id),` it is a FILTER, whose truthiness is the assigned
    # value — so a pane seen for the first time (`from == nil`) was silently dropped. That is
    # precisely the case that matters most: a pane already sitting at a prompt when the watcher
    # starts, which is what happens on every restart and every newly watched host.
    # `Activity.notable?(nil, :awaiting_input)` is true for exactly this reason.
    current
    |> Enum.map(fn {pane_id, to} -> {pane_id, Map.get(previous, pane_id), to} end)
    |> Enum.filter(fn {_pane_id, from, to} -> Activity.notable?(from, to) end)
    |> Enum.map(fn {pane_id, from, to} -> %{pane_id: pane_id, from: from, to: to} end)
  end

  # Agent-phase transitions, on their OWN message. `:state` transitions and agent-phase
  # transitions answer different questions — "did the pane's activity change" vs "did the agent's
  # turn change" — and `:ready` deliberately does not move `:state`, so it would produce no
  # `:tmux_transition` at all. A consumer that wants the deliver-on-idle "ready" signal subscribes
  # to this; one that does not is unaffected. Emitted only when the phase actually crossed a
  # boundary, so a chatty agent cannot flood the channel.
  defp agent_transitions(previous, current, snapshot) do
    tools = pane_map(snapshot, :agentTool)

    (Map.keys(previous) ++ Map.keys(current))
    |> Enum.uniq()
    |> Enum.map(fn pane_id ->
      {pane_id, Map.get(previous, pane_id), Map.get(current, pane_id)}
    end)
    |> Enum.filter(fn {_pane_id, from, to} -> from != to end)
    |> Enum.map(fn {pane_id, from, to} ->
      %{pane_id: pane_id, from: from, to: to, tool: Map.get(tools, pane_id)}
    end)
  end

  defp publish(state, snapshot) do
    message = {:tmux_state, state.host_id, snapshot}
    Phoenix.PubSub.broadcast(Termelix.PubSub, topic(state.user_id, state.host_id), message)
    Phoenix.PubSub.broadcast(Termelix.PubSub, user_topic(state.user_id), message)
  end

  defp publish_agent_transition(state, transition) do
    message = {:tmux_agent_transition, state.host_id, transition}
    Phoenix.PubSub.broadcast(Termelix.PubSub, topic(state.user_id, state.host_id), message)
    Phoenix.PubSub.broadcast(Termelix.PubSub, user_topic(state.user_id), message)

    :telemetry.execute([:termelix, :tmux, :agent_transition], %{count: 1}, %{
      host_id: state.host_id,
      user_id: state.user_id,
      from: transition.from,
      to: transition.to
    })
  end

  defp publish_transition(state, transition) do
    message = {:tmux_transition, state.host_id, transition}
    Phoenix.PubSub.broadcast(Termelix.PubSub, topic(state.user_id, state.host_id), message)
    Phoenix.PubSub.broadcast(Termelix.PubSub, user_topic(state.user_id), message)

    :telemetry.execute([:termelix, :tmux, :transition], %{count: 1}, %{
      host_id: state.host_id,
      user_id: state.user_id,
      from: transition.from,
      to: transition.to
    })
  end

  # --- scheduling -------------------------------------------------------------

  defp schedule(state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    %{state | timer: Process.send_after(self(), :tick, interval_ms(state))}
  end

  @doc false
  @spec interval_ms(map()) :: pos_integer()
  def interval_ms(%{failures: failures}) when failures > 0 do
    # A host that is down does not become reachable faster by being asked more often.
    min(@idle_interval_ms * Bitwise.bsl(1, min(failures, 8)), @max_backoff_ms)
  end

  def interval_ms(state) do
    cond do
      awaiting_input?(state) -> @active_interval_ms
      changed_within?(state, @active_interval_ms * 2) -> @active_interval_ms
      changed_within?(state, @recent_window_ms) -> @recent_interval_ms
      true -> @idle_interval_ms
    end
  end

  # A pane waiting for an answer is polled fast: the whole value of the verdict is that somebody
  # finds out quickly, and the answer arriving turns it back into ordinary work.
  defp awaiting_input?(%{states: states}),
    do: Enum.any?(states, fn {_pane, activity} -> activity == :awaiting_input end)

  defp changed_within?(%{last_change_at: nil}, _window), do: false
  defp changed_within?(%{last_change_at: at}, window), do: now() - at <= window

  # Milliseconds since the last successful observation; the full interval when there is none
  # yet, so a push before the first tick is served immediately.
  defp age_of_last_observation(%{snapshot: %{observed_at: at}}), do: now() - at
  defp age_of_last_observation(_state), do: @active_interval_ms

  defp idle_too_long?(state) do
    now() - state.last_touched_at > idle_shutdown_ms() and
      not Enum.any?(state.states, fn {_pane, activity} -> activity == :awaiting_input end)
  end

  defp idle_shutdown_ms,
    do: Application.get_env(:termelix, :tmux_watcher_idle_shutdown_ms, @idle_shutdown_ms)

  defp now, do: System.monotonic_time(:millisecond)
end
