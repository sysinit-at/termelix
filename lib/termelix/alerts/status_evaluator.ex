defmodule Termelix.Alerts.StatusEvaluator do
  @moduledoc """
  The driver the alert engine never had.

  `Termelix.Alerts.Engine` was ported faithfully — the pure decision core, the breach and
  cooldown bookkeeping, the firing rows, the channel fan-out — and then nothing ever called
  it. Its only invocations were in its own test file. The engine expects a long-lived caller
  that threads state across ticks ("exactly as the Node singleton kept its breachStartMap"),
  and on the BEAM that caller is a process; the port stopped one step short of writing it. So
  alert rules were configured, saved, listed, and never fired.

  This is that process, for the half of the rule set that has something to observe.

  ## Why only the status triggers

  The metrics collector that would drive `cpu_threshold` / `memory_threshold` /
  `disk_threshold` was removed with the Host Metrics dashboard. Inventing a replacement to
  make those rules fire is a product decision, not a wiring one. `host_offline` /
  `host_online`, on the other hand, have a real driver: `Termelix.Metrics.Reachability`
  already decides that a host changed state, and already publishes it.

  ## One subscriber, not one per user

  It subscribes to the node-wide `Reachability.transitions_topic/0` rather than to each user's
  own topic. A per-user subscription is the authorization boundary for a *browser* stream;
  this process is server-side, belongs to no user, and would otherwise have to re-subscribe
  every time somebody saved a rule.

  ## Rules are what keep the probing alive

  A `host_offline` rule that only worked while someone had a browser open would be worthless,
  so this process claims DURABLE interest in a prober for every user holding an enabled status
  rule — on boot and on a slow re-check, because rules change without telling anyone. That
  claim is what stops the prober idling out at 3am.

  The claim is not one-directional: each rescan diffs the current status-rule user set against
  the one from the last rescan and releases (`Reachability.release_durable/1`) every user who
  dropped out, not just claims new ones. Without that, a durable claim, once granted, was never
  given back — `Termelix.Alerts` also calls `release_durable/1` directly the moment a status
  rule is deleted or disabled, so a user does not have to wait for the next rescan, but the
  diff here is the backstop for every other way a rule stops being a status rule (its host_id's
  host is deleted, its trigger type is edited away, ...).

  Cooldown state lives here, in memory, deliberately. It is not worth a table: after a restart
  the worst case is one duplicate notification for a host that is still down, and the
  alternative — persisting it — would let a stale row suppress a real alert.
  """

  use GenServer

  require Logger

  alias Termelix.Alerts
  alias Termelix.Alerts.Engine
  alias Termelix.Metrics.Reachability

  # Rules are edited through the API, which does not notify this process. A re-check is one
  # indexed query over a table with a handful of rows, so polling it is cheaper than the
  # invalidation plumbing that would avoid the poll.
  #
  # Disabled under test: this process outlives every individual test, so an unprompted query on
  # a timer lands in whichever test's sandbox connection happens to be checked out and
  # disconnects it. Tests drive `rescan/0` explicitly instead, which is the honest way to
  # exercise it anyway.
  @default_rescan_interval_ms if Mix.env() == :test, do: :disabled, else: 60_000

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Re-read which users hold status rules and claim probers for them. Mainly for tests."
  @spec rescan() :: :ok
  def rescan, do: GenServer.call(__MODULE__, :rescan)

  # --- server -----------------------------------------------------------------

  @impl true
  def init(_opts) do
    Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.transitions_topic())
    # The first scan reads the database, so it belongs after init/1 returns — the supervisor
    # must not be held behind a query, and every sibling after this one would wait with it.
    # `durable_users` is the set claimed as of the last scan, so the next one can tell who
    # dropped out rather than only ever adding.
    {:ok, %{engine: Engine.initial_state(), durable_users: MapSet.new()},
     {:continue, :claim_probers}}
  end

  @impl true
  def handle_continue(:claim_probers, state) do
    state = claim_probers(state)
    schedule_rescan()
    {:noreply, state}
  end

  @impl true
  def handle_call(:rescan, _from, state) do
    {:reply, :ok, claim_probers(state)}
  end

  @impl true
  def handle_info({:reachability_transition, transition}, state) do
    {:noreply, %{state | engine: evaluate(transition, state.engine)}}
  end

  def handle_info(:rescan, state) do
    state = claim_probers(state)
    schedule_rescan()
    {:noreply, state}
  end

  def handle_info(_message, state), do: {:noreply, state}

  # --- work -------------------------------------------------------------------

  # Alert evaluation must not be able to stop alert evaluation. A rule row with an unexpected
  # shape, or a database blip mid-transition, costs this one transition — not the process that
  # every other host's transition has to pass through.
  defp evaluate(transition, engine_state) do
    Engine.evaluate_status_transition(transition, engine_state)
  rescue
    error ->
      Logger.warning(
        "alert evaluation failed for host #{inspect(transition[:host_id])}: " <>
          Exception.message(error)
      )

      engine_state
  end

  # Deliberately not filtered against revocation, and the two cases differ:
  #
  #   * `:user_deleted` — the rules go with the row (FK), so the next scan does not see the
  #     account at all. `Termelix.Admin` sweeps revocation twice, before and after the delete,
  #     precisely to close the window in which something like this could re-create state from
  #     rows that still exist.
  #   * `:sessions_revoked` — "log out my other devices". The account remains, and an enabled
  #     alert rule is a standing instruction from its owner that logging out does not withdraw.
  #     A prober coming back for it is the intended behaviour, not a leak of one.
  #
  # Diffed against the last scan rather than just claiming everyone current: a user who drops
  # out of the status-rule set (their rule deleted, disabled, or its host gone via FK cascade)
  # must have their durable claim released, or their prober holds one of
  # `ReachabilitySupervisor`'s `max_children` slots forever.
  defp claim_probers(state) do
    current = Alerts.list_status_rule_user_ids() |> MapSet.new()
    added = MapSet.difference(current, state.durable_users)
    dropped = MapSet.difference(state.durable_users, current)

    Enum.each(added, &Reachability.ensure_started(&1, :durable))
    Enum.each(dropped, &Reachability.release_durable/1)

    %{state | durable_users: current}
  rescue
    error ->
      Logger.warning("could not claim reachability probers: #{Exception.message(error)}")
      state
  end

  defp schedule_rescan do
    case Application.get_env(:termelix, :alerts_rescan_interval_ms, @default_rescan_interval_ms) do
      ms when is_integer(ms) and ms > 0 -> Process.send_after(self(), :rescan, ms)
      _disabled -> nil
    end
  end
end
