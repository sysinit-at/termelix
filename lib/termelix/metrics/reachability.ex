defmodule Termelix.Metrics.Reachability do
  @moduledoc """
  One prober per user, TCP-probing their hosts so nobody else has to.

  ## Why this exists

  This is the same argument `Termelix.Tmux.Watcher` makes, applied to the one surface that
  never adopted it. Host online/offline — the indicator in the sidebar, the state users
  glance at most — was probed from the *browser*: `GET /status` ran a live
  `Metrics.ping_all/1` fan-out on every request, so every open tab TCP-probed the entire
  fleet on its own timer, two tabs meant two full sweeps, and closing the last tab meant the
  fleet stopped being observed at all.

  That last part is what makes it more than a load argument. An alert rule of type
  `host_offline` cannot be built on observation that only happens while someone is watching:
  the whole point of the rule is to tell you about a host when you are *not* looking.

  So the server owns the loop, one prober per user regardless of how many viewers there are,
  and viewers subscribe to `Phoenix.PubSub` instead of driving TCP.

  ## Two kinds of interest, and why durable interest is not optional

    * `:viewer` — a browser holding the `/events` stream. Refreshed by `touch/1`, and the
      prober stops `@idle_shutdown_ms` after the last one goes away.
    * `:durable` — this user has at least one enabled `host_offline` / `host_online` alert
      rule. A persisted rule *is* interest, and it does not lapse because everyone went home.
      A prober holding durable interest never idle-stops.

  Durable interest is what makes `Termelix.Alerts.StatusEvaluator` possible. It is also why
  probing deliberately does NOT need the user's DEK: `Termelix.Metrics.ping_all/1` reads
  hosts with `decrypt: false` because an address and a port are not secrets, so a prober
  runs with no user present — at 3am, which is when it matters.

  ## The interval follows the evidence

    * a host changed state on the last tick -> **10 s** for a short confirmation window,
      because the interesting question right after a transition is whether it sticks
    * otherwise -> **30 s**

  There is no failure backoff, because there is no failure mode: `ping_all/1` answers
  `:offline` for a host it cannot reach, which is an observation, not an error.

  ## Reads never message this process

  The last observation is mirrored into a `:public` ETS table owned by `Termelix.EtsOwner`,
  so `GET /status` is a table read. A prober blocked in a five-second TCP connect must not be
  able to stall the endpoint whose whole job is to say what it last saw — the same discipline
  `Termelix.Tunnels` applies by keeping tunnel status in the Registry value.
  """

  use GenServer, restart: :transient

  require Logger

  alias Termelix.Hosts
  alias Termelix.Metrics

  @registry Termelix.Metrics.ReachabilityRegistry
  @supervisor Termelix.Metrics.ReachabilitySupervisor

  @table :termelix_reachability

  @steady_interval_ms 30_000
  @confirm_interval_ms 10_000

  # Floor under `poll_now/1`. The SPA fires `/refresh` after every host mutation and that is
  # welcome — a host just added should not wait 30 s to be probed — but the verb is reachable
  # in a loop by any authenticated client, and each tick is a TCP sweep of that user's whole
  # fleet. Without a floor, "one probe per interval regardless of viewer count" holds only for
  # clients that ask politely. A request that arrives inside the floor is not dropped, it is
  # brought forward to the earliest moment the floor allows, so the caller still gets a fresh
  # observation and a loop collapses into one sweep per floor.
  @min_poll_interval_ms 2_000

  # How long a snapshot stays in the cache after its prober is gone. Long enough that a
  # reconnecting browser gets an answer instead of a cold miss, short enough that nobody is
  # shown a status from a previous era.
  @cache_ttl_ms 600_000

  @idle_shutdown_ms 120_000

  @type status :: :online | :offline
  @type interest :: :viewer | :durable

  # --- table (owned by Termelix.EtsOwner) -------------------------------------

  @doc "Create the snapshot cache if absent; idempotent (see `Termelix.EtsOwner`)."
  @spec ensure_table() :: :ok
  def ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        :ets.new(
          @table,
          [
            :named_table,
            :public,
            :set,
            {:read_concurrency, true},
            {:write_concurrency, true}
          ] ++ Termelix.EtsOwner.heir_opt()
        )

        :ok

      _tid ->
        :ok
    end
  rescue
    ArgumentError -> :ok
  end

  @doc "Drop snapshots older than the cache TTL. Driven every 60s by `Termelix.EtsOwner`."
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(now_ms \\ now()) do
    ensure_table()
    cutoff = now_ms - @cache_ttl_ms
    :ets.select_delete(@table, [{{:_, :_, :"$1"}, [{:<, :"$1", cutoff}], [true]}])
  end

  # --- api --------------------------------------------------------------------

  @doc """
  Start the prober for `user_id`, or return the running one, recording `interest`.

  Idempotent and safe on every subscribe. Calling it with `:durable` on a prober that was
  started by a viewer promotes it — interest only ever strengthens, so a browser closing
  cannot cancel an alert rule's claim on the loop.
  """
  @spec ensure_started(String.t(), interest()) :: {:ok, pid()} | {:error, term()}
  def ensure_started(user_id, interest \\ :viewer) do
    case whereis(user_id) do
      nil ->
        case DynamicSupervisor.start_child(@supervisor, {__MODULE__, {user_id, interest}}) do
          {:ok, pid} -> {:ok, pid}
          {:error, {:already_started, pid}} -> {:ok, register_interest(pid, interest)}
          {:error, reason} -> {:error, reason}
        end

      pid ->
        {:ok, register_interest(pid, interest)}
    end
  end

  defp register_interest(pid, :durable) do
    GenServer.cast(pid, :durable)
    pid
  end

  defp register_interest(pid, _viewer) do
    GenServer.cast(pid, :touch)
    pid
  end

  @doc """
  Demote `user_id`'s prober from durable back to viewer interest, so the idle-shutdown rule
  applies to it again. A no-op when no prober is running.

  The counterpart `ensure_started/2` never had: interest only ever *strengthens* there on
  purpose, so nothing before this released a durable claim once granted. `Termelix.Alerts.
  StatusEvaluator` calls this when a user's last enabled `host_offline`/`host_online` rule is
  gone — otherwise that user's prober holds a durable claim forever, one of
  `ReachabilitySupervisor`'s `max_children` slots spent on nobody.
  """
  @spec release_durable(String.t()) :: :ok
  def release_durable(user_id) do
    case whereis(user_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :release_durable)
    end
  end

  @doc "The running prober for this user, or nil."
  @spec whereis(String.t()) :: pid() | nil
  def whereis(user_id) do
    case Registry.lookup(@registry, user_id) do
      [{pid, _}] -> pid
      _ -> nil
    end
  end

  @doc "Record viewer interest, keeping the prober alive. Cheap enough for every SSE tick."
  @spec touch(String.t()) :: :ok
  def touch(user_id) do
    case whereis(user_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :touch)
    end
  end

  @doc "Probe now rather than at the next scheduled tick (after a host was added or edited)."
  @spec poll_now(String.t()) :: :ok
  def poll_now(user_id) do
    case whereis(user_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :poll_now)
    end
  end

  @doc """
  The last observation for `user_id`, read straight from ETS.

  `{:ok, %{host_id => status}, age_ms}` or `:miss`. The age is not decoration: a cached
  value with no age is indistinguishable from a live one, and a caller that cannot tell will
  eventually present a ten-minute-old sidebar as current.
  """
  @spec snapshot(String.t()) ::
          {:ok, %{optional(integer()) => status()}, non_neg_integer()} | :miss
  def snapshot(user_id) do
    ensure_table()

    case :ets.lookup(@table, user_id) do
      [{^user_id, statuses, observed_at}] -> {:ok, statuses, now() - observed_at}
      [] -> :miss
    end
  rescue
    ArgumentError -> :miss
  end

  @doc "PubSub topic carrying one user's reachability snapshots and transitions."
  @spec topic(String.t()) :: String.t()
  def topic(user_id), do: "reachability:#{user_id}"

  @doc """
  PubSub topic carrying EVERY user's transitions.

  Exists for `Termelix.Alerts.StatusEvaluator`, which is one process for the node and would
  otherwise have to subscribe per user and re-subscribe whenever a rule is added. A per-user
  stream is the authorization boundary for a browser; the evaluator is server-side and has no
  user to be scoped to.
  """
  @spec transitions_topic() :: String.t()
  def transitions_topic, do: "reachability:transitions"

  @doc """
  Stop the prober belonging to `user_id`, returning whether one was running.

  Revocation's sixth surface. A prober is not something a user opened — it is something the
  server started on their behalf, and it goes on connecting to their machines on a timer, so
  a revoked account whose prober kept running would keep touching hosts it no longer owns.
  """
  @spec stop(String.t()) :: boolean()
  def stop(user_id) do
    case whereis(user_id) do
      nil ->
        false

      pid ->
        GenServer.stop(pid, :normal, 5_000)
        :ets.delete(@table, user_id)
        true
    end
  catch
    # Already gone — the outcome we wanted, and NOT something that was running. Reporting
    # `true` here would make revocation's own count a lie, and it is the number an operator
    # reads to decide whether revocation did anything.
    :exit, {:noproc, _} ->
      :ets.delete(@table, user_id)
      false

    # Wedged inside a probe rather than absent: `GenServer.stop/3` timed out. The prober is on
    # its way out either way, so the cached snapshot must go with it — leaving it behind would
    # let `GET /status` keep answering from a stopped prober's observation for the cache TTL.
    :exit, _ ->
      :ets.delete(@table, user_id)
      true
  end

  @doc false
  def start_link({user_id, interest}) do
    GenServer.start_link(__MODULE__, {user_id, interest},
      name: {:via, Registry, {@registry, user_id, %{user_id: user_id}}}
    )
  end

  # --- server -----------------------------------------------------------------

  @impl true
  def init({user_id, interest}) do
    # Nothing blocking here: `init/1` runs inside the supervisor, and a fleet-wide TCP sweep
    # in it would serialize every other prober's startup behind this user's slowest host.
    {:ok,
     %{
       user_id: user_id,
       statuses: %{},
       observed_at: nil,
       durable?: interest == :durable,
       last_touched_at: now(),
       # Set for one tick after any transition, so the confirmation window is a property of
       # what was observed rather than a timer somebody has to remember to cancel.
       confirming?: false,
       timer: nil
     }, {:continue, :first_tick}}
  end

  @impl true
  def handle_continue(:first_tick, state), do: {:noreply, tick(state)}

  @impl true
  def handle_cast(:touch, state), do: {:noreply, %{state | last_touched_at: now()}}

  def handle_cast(:durable, state),
    do: {:noreply, %{state | durable?: true, last_touched_at: now()}}

  # Resets the idle clock rather than leaving it wherever it last stood: a prober can be
  # durable for a long time before its rule is dropped, and stopping it the instant it is
  # demoted (because `last_touched_at` is stale) would be indistinguishable from a bug —
  # release means "the idle rule applies again", not "stop now".
  def handle_cast(:release_durable, state),
    do: {:noreply, %{state | durable?: false, last_touched_at: now()}}

  def handle_cast(:poll_now, state) do
    state = %{cancel_tick(state) | last_touched_at: now()}

    case poll_delay(state) do
      0 -> {:noreply, tick(state)}
      delay -> {:noreply, %{state | timer: Process.send_after(self(), :tick, delay)}}
    end
  end

  @impl true
  def handle_info(:tick, state) do
    if idle_too_long?(state) do
      Logger.debug("reachability prober for #{state.user_id} stopping: no interest")
      {:stop, :normal, state}
    else
      {:noreply, tick(state)}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.timer, do: Process.cancel_timer(state.timer)

    # Unregister synchronously. Registry's own cleanup runs off the process's DOWN, so it is
    # asynchronous: without this, `whereis/1` keeps answering with a dead pid for a moment
    # after `stop/1` returns — long enough for a caller to "find" the prober it just stopped,
    # and for an immediate `ensure_started/2` to collide with the corpse. `Tunnels.Tunnel`
    # closes the same window for the same reason.
    Registry.unregister(@registry, state.user_id)
    :ok
  end

  # --- the loop ---------------------------------------------------------------

  defp tick(state) do
    state |> observe() |> schedule()
  end

  defp observe(state) do
    statuses = Metrics.ping_all(state.user_id)
    observed_at = now()
    transitions = transitions(state, statuses, observed_at)

    cache(state.user_id, statuses, observed_at)

    # Publish the snapshot on the first observation and whenever anything moved. A prober
    # broadcasting an identical map every 30 s makes every subscriber re-render for nothing
    # and buries the transitions that matter among the ones that do not.
    if state.observed_at == nil or transitions != [] do
      publish(state.user_id, {:reachability_snapshot, state.user_id, statuses, observed_at})
    end

    Enum.each(transitions, &publish_transition/1)

    # MERGE the observation into the baseline rather than replacing it.
    #
    # `Metrics.ping_all/1` drops a host whose probe task is killed at the timeout, so a slow
    # host is simply absent from the result — which is "we did not find out", not "gone".
    # Replacing the map wholesale erased that host's last known state, and `transitions/3`
    # needs a previous value to compare against: the host's NEXT change would then produce no
    # transition at all, so a `host_offline` rule would silently not fire for exactly the hosts
    # slow enough to time out. Carrying the value forward costs a stale entry for a host that
    # was deleted, until this prober stops.
    %{
      state
      | statuses: Map.merge(state.statuses, statuses),
        observed_at: observed_at,
        confirming?: transitions != []
    }
  rescue
    # Probing is best-effort observability. A host row that disappeared mid-sweep, or a
    # database blip, must cost one tick — not this prober and not the alert rules riding on it.
    error ->
      Logger.warning(
        "reachability probe for #{state.user_id} failed: #{Exception.message(error)}"
      )

      state
  catch
    # A `rescue` alone is half a guard: the Repo pool signals its most common failures — a
    # checkout timeout, a connection that went away mid-query — by EXITING the caller, which no
    # rescue clause sees. Without this, the very database blip the clause above is written for
    # would kill the prober and, with it, the durable interest an alert rule depends on.
    kind, reason ->
      Logger.warning("reachability probe for #{state.user_id} failed: #{inspect({kind, reason})}")
      state
  end

  # A transition needs a previous observation to be a transition at all. The first tick
  # establishes the baseline and fires nothing, or every prober start would announce every
  # offline host as if it had just gone down — and every restart would re-fire every alert.
  defp transitions(%{observed_at: nil}, _statuses, _at), do: []

  defp transitions(state, statuses, at) do
    names = host_names(state.user_id)

    for {host_id, to} <- statuses,
        (from = Map.get(state.statuses, host_id)) != nil,
        from != to do
      %{
        user_id: state.user_id,
        host_id: host_id,
        host_name: Map.get(names, host_id),
        from: from,
        to: to,
        at_ms: at
      }
    end
  end

  # Names are only needed when something actually moved, so they are fetched here rather than
  # carried in state — a list that would otherwise go stale against host renames.
  defp host_names(user_id) do
    user_id
    |> Hosts.list_for_user(decrypt: false)
    |> Map.new(fn host -> {host.id, host.name || "#{host.username}@#{host.ip}"} end)
  rescue
    _error -> %{}
  end

  defp cache(user_id, statuses, observed_at) do
    ensure_table()
    :ets.insert(@table, {user_id, statuses, observed_at})
  rescue
    ArgumentError -> :ok
  end

  defp publish(user_id, message),
    do: Phoenix.PubSub.broadcast(Termelix.PubSub, topic(user_id), message)

  defp publish_transition(transition) do
    message = {:reachability_transition, transition}
    publish(transition.user_id, message)
    Phoenix.PubSub.broadcast(Termelix.PubSub, transitions_topic(), message)
  end

  # How long an on-demand poll must wait. Zero when the last observation is already older than
  # the floor (the common case: a human editing a host), otherwise the remainder of it.
  defp poll_delay(%{observed_at: nil}), do: 0

  defp poll_delay(state) do
    max(@min_poll_interval_ms - (now() - state.observed_at), 0)
  end

  defp schedule(state) do
    interval = if state.confirming?, do: @confirm_interval_ms, else: @steady_interval_ms
    state = cancel_tick(state)
    %{state | timer: Process.send_after(self(), :tick, interval)}
  end

  # Cancel the pending tick AND drop one that already fired.
  #
  # `Process.cancel_timer/1` answers `false` for a timer whose message is already in the
  # mailbox, and simply overwriting `state.timer` would leave that message to be processed as a
  # second tick — which then schedules a third timer, so an on-demand poll racing an expiry
  # permanently doubles the probe rate. Flushing the fired message is what keeps exactly one
  # tick in flight.
  defp cancel_tick(%{timer: nil} = state), do: state

  defp cancel_tick(state) do
    if Process.cancel_timer(state.timer) == false do
      receive do
        :tick -> :ok
      after
        0 -> :ok
      end
    end

    %{state | timer: nil}
  end

  # Durable interest never lapses: an enabled alert rule is a standing request to keep
  # observing, and the account it belongs to is not sitting in front of a browser.
  defp idle_too_long?(%{durable?: true}), do: false

  defp idle_too_long?(state), do: now() - state.last_touched_at > @idle_shutdown_ms

  defp now, do: System.system_time(:millisecond)
end
