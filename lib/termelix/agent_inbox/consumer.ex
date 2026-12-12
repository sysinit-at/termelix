defmodule Termelix.AgentInbox.Consumer do
  @moduledoc """
  One process per user, turning `:awaiting_input` transitions into durable inbox items.

  It subscribes to `Termelix.Tmux.Watcher.user_topic/1` — the single per-user stream every one
  of that user's host watchers publishes on — and on each `any -> :awaiting_input` transition it
  captures the pane, parses any menu, and creates (or supersedes) an item through
  `Termelix.AgentInbox`. It schedules ONE re-capture ~500ms later, because a dialog is often
  still painting when the transition fires (Codeman's capture-then-recapture), and enriches the
  item's prompt/options if the fuller read differs.

  ## Started by interest, kept alive by it

  Interest is what justifies a per-user loop existing at all. `EventController.stream` calls
  `ensure_started/1` alongside the reachability/watcher ensures, and the SSE heartbeat's
  `refresh_interest` touches it; an agent can also establish interest through the inbox API. A
  consumer with no viewer touch for `@idle_shutdown_ms` **and** no live items stops itself. It
  is kept alive while any item is live, so it can keep the underlying watcher warm (`touch`) —
  a pane awaiting an answer is exactly what must not be dropped.

  ## Backfill closes the start-up gap

  A consumer that starts AFTER a pane is already awaiting input would otherwise never see the
  (already-past) transition. On boot it reads each currently-watched host's snapshot and creates
  items for panes sitting in `:awaiting_input` — the watcher does not idle-stop while a pane is
  awaiting input, so that state is still there to be found.

  ## The durability boundary

  This does NOT make the inbox catch a 3am prompt with nobody watching: an item is created only
  if some interest kept the `(user, host)` watcher alive up to the transition. That boundary is
  documented in `Termelix.AgentInbox`; sustained durable interest is a deliberate follow-up.
  """
  use GenServer, restart: :transient

  require Logger

  alias Termelix.AgentInbox
  alias Termelix.Hosts
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Orchestrator
  alias Termelix.Tmux.Watcher

  @registry Termelix.AgentInbox.Registry
  @supervisor Termelix.AgentInbox.Supervisor

  @recapture_delay_ms 500
  @maintenance_ms 30_000
  @idle_shutdown_ms 120_000
  @capture_lines 200

  # --- api --------------------------------------------------------------------

  @doc "Start the consumer for `user_id`, or return the running one. Idempotent; refreshes interest."
  @spec ensure_started(String.t()) :: {:ok, pid()} | {:error, term()}
  def ensure_started(user_id) do
    case whereis(user_id) do
      nil ->
        case DynamicSupervisor.start_child(@supervisor, {__MODULE__, user_id}) do
          {:ok, pid} -> {:ok, pid}
          {:error, {:already_started, pid}} -> {:ok, touch_pid(pid)}
          {:error, reason} -> {:error, reason}
        end

      pid ->
        {:ok, touch_pid(pid)}
    end
  end

  @doc "The running consumer for this user, or nil."
  @spec whereis(String.t()) :: pid() | nil
  def whereis(user_id) do
    case Registry.lookup(@registry, user_id) do
      [{pid, _}] -> pid
      _ -> nil
    end
  end

  @doc "Record interest, keeping the consumer alive. Cheap enough for every SSE heartbeat."
  @spec touch(String.t()) :: :ok
  def touch(user_id) do
    case whereis(user_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :touch)
    end
  end

  @doc """
  Stop the consumer for `user_id`, returning whether one was running.

  Revocation's inbox surface. The consumer holds nothing decrypted long-term, but it dials the
  user's hosts to capture prompts and keeps their watchers warm, so a revoked account's consumer
  must not keep running.
  """
  @spec stop(String.t()) :: boolean()
  def stop(user_id) do
    case whereis(user_id) do
      nil -> false
      pid -> GenServer.stop(pid, :normal, 5_000) == :ok
    end
  catch
    :exit, {:noproc, _} -> false
    :exit, _ -> true
  end

  @doc false
  def start_link(user_id) do
    GenServer.start_link(__MODULE__, user_id,
      name: {:via, Registry, {@registry, user_id, %{user_id: user_id}}}
    )
  end

  # --- server -----------------------------------------------------------------

  @impl true
  def init(user_id) do
    Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(user_id))
    # Backfill reads snapshots and the DB, so it runs after init/1 returns — the supervisor must
    # not be held behind it.
    {:ok, %{user_id: user_id, last_touched_at: now(), timer: nil}, {:continue, :backfill}}
  end

  @impl true
  def handle_continue(:backfill, state) do
    backfill(state.user_id)
    {:noreply, schedule_maintenance(state)}
  end

  @impl true
  def handle_cast(:touch, state), do: {:noreply, %{state | last_touched_at: now()}}

  @impl true
  def handle_info({:tmux_transition, host_id, %{pane_id: pane_id, to: :awaiting_input}}, state) do
    # Ingestion owns hook panes. When a fresh `:awaiting_approval` hook entry exists for this
    # pane, `Termelix.AgentHooks` already created the item directly — from the tool's own prompt
    # and options, which is strictly better than a screen recapture. Creating a second here would
    # be a duplicate racing that one. Non-hook panes are unchanged: the heuristic transition is
    # still the sole creator for them.
    unless hook_owned?(state.user_id, host_id, pane_id) do
      observe(state.user_id, host_id, pane_id)
    end

    {:noreply, state}
  end

  # Every other transition, and the accompanying snapshot, are not our business.
  def handle_info({:tmux_transition, _host_id, _transition}, state), do: {:noreply, state}
  def handle_info({:tmux_state, _host_id, _snapshot}, state), do: {:noreply, state}

  def handle_info({:recapture, item_id, host_id, pane_id}, state) do
    recapture(state.user_id, item_id, host_id, pane_id)
    {:noreply, state}
  end

  def handle_info(:maintenance, state) do
    # A database blip must cost one maintenance tick, not the consumer — otherwise the interest
    # it holds (watcher touches, the SSE push path) dies with the query.
    live_hosts = maintenance(state.user_id)

    if idle_too_long?(state) and live_hosts == [] do
      Logger.debug("agent inbox consumer for #{state.user_id} stopping: no interest")
      {:stop, :normal, state}
    else
      {:noreply, schedule_maintenance(state)}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    Registry.unregister(@registry, state.user_id)
    :ok
  end

  # --- work -------------------------------------------------------------------

  # A fresh `:awaiting_approval` hook entry means ingestion is the item's creator; skip the
  # heuristic path for this pane. A stale or absent entry (`:miss`), or a hook in any other phase,
  # leaves the heuristic in charge.
  defp hook_owned?(user_id, host_id, pane_id) do
    case HookState.get(user_id, host_id, pane_id) do
      {:ok, %{phase: :awaiting_approval}} -> true
      _ -> false
    end
  end

  # Create-or-supersede an item for a pane that just entered awaiting_input, then schedule one
  # re-capture to catch a dialog that was still painting.
  defp observe(user_id, host_id, pane_id) do
    context = pane_context(user_id, host_id, pane_id)
    {prompt, options} = capture_prompt(user_id, host_id, pane_id, context)

    attrs = %{
      session_name: context[:session],
      window: context[:window],
      prompt_text: prompt,
      options: options
    }

    case AgentInbox.observe_awaiting(user_id, host_id, pane_id, attrs) do
      {:ok, item, created} when created in [:created, :superseded] ->
        Process.send_after(self(), {:recapture, item.id, host_id, pane_id}, @recapture_delay_ms)

      _unchanged ->
        :ok
    end
  rescue
    error ->
      Logger.warning(
        "agent inbox observe failed for #{host_id}/#{pane_id}: #{Exception.message(error)}"
      )

      :ok
  end

  defp recapture(user_id, item_id, host_id, pane_id) do
    case capture_prompt(user_id, host_id, pane_id, nil) do
      {nil, _options} -> :ok
      {prompt, options} -> AgentInbox.enrich(user_id, item_id, prompt, options)
    end
  rescue
    _error -> :ok
  end

  defp maintenance(user_id) do
    AgentInbox.expire_stale(user_id)
    live_hosts = AgentInbox.live_host_ids(user_id)
    Enum.each(live_hosts, &keep_watcher_alive(user_id, &1))
    live_hosts
  rescue
    error ->
      Logger.warning("agent inbox maintenance failed for #{user_id}: #{Exception.message(error)}")

      # Unknown — do not idle-stop on a blip; treat as "still has work" so the consumer survives.
      [:unknown]
  catch
    _kind, _reason -> [:unknown]
  end

  # On boot, catch panes already awaiting input on hosts that are currently watched.
  defp backfill(user_id) do
    user_id
    |> watched_hosts()
    |> Enum.each(fn host_id ->
      case Watcher.snapshot(user_id, host_id) do
        {:ok, snapshot} -> backfill_host(user_id, host_id, snapshot)
        :miss -> :ok
      end
    end)
  rescue
    error ->
      Logger.warning("agent inbox backfill failed for #{user_id}: #{Exception.message(error)}")
      :ok
  end

  defp backfill_host(user_id, host_id, snapshot) do
    for session <- Map.get(snapshot, :sessions, []),
        window <- Map.get(session, :windows, []),
        pane <- Map.get(window, :panes, []),
        Map.get(pane, :activity) == :awaiting_input,
        pane_id = Map.get(pane, :id),
        is_binary(pane_id) do
      tail = Map.get(pane, :screenTail)

      attrs = %{
        session_name: Map.get(session, :name),
        window: Map.get(window, :name),
        prompt_text: AgentInbox.clean_prompt(tail),
        options: AgentInbox.parse_options(tail || "")
      }

      case AgentInbox.observe_awaiting(user_id, host_id, pane_id, attrs) do
        {:ok, item, created} when created in [:created, :superseded] ->
          Process.send_after(self(), {:recapture, item.id, host_id, pane_id}, @recapture_delay_ms)

        _ ->
          :ok
      end
    end
  end

  defp watched_hosts(user_id) do
    user_id
    |> Hosts.list_for_user(decrypt: false)
    |> Enum.filter(&(&1.enableTmuxMonitor == true and &1.enableSsh != false))
    |> Enum.map(& &1.id)
    |> Enum.filter(&(Watcher.whereis(user_id, &1) != nil))
  rescue
    _error -> []
  end

  # The pane's session/window/screen tail from the watcher's cache — cheap, no SSH.
  defp pane_context(user_id, host_id, pane_id) do
    case Watcher.snapshot(user_id, host_id) do
      {:ok, snapshot} -> find_pane_context(snapshot, pane_id)
      :miss -> nil
    end
  end

  defp find_pane_context(snapshot, pane_id) do
    Enum.find_value(Map.get(snapshot, :sessions, []), fn session ->
      Enum.find_value(Map.get(session, :windows, []), fn window ->
        Enum.find_value(Map.get(window, :panes, []), fn pane ->
          if Map.get(pane, :id) == pane_id do
            %{
              session: Map.get(session, :name),
              window: Map.get(window, :name),
              screen_tail: Map.get(pane, :screenTail)
            }
          end
        end)
      end)
    end)
  end

  # A full SSH capture for the prompt + options, falling back to whatever the snapshot tail held
  # when the host cannot be reached — the item still gets created, just with thinner text.
  defp capture_prompt(user_id, host_id, pane_id, context) do
    case Hosts.fetch_for_connect(host_id, user_id) do
      {:ok, host} ->
        case Orchestrator.capture(host, pane_id, lines: @capture_lines) do
          {:ok, %{text: text}} -> {AgentInbox.clean_prompt(text), AgentInbox.parse_options(text)}
          {:error, _reason} -> from_context(context)
        end

      {:error, _reason} ->
        from_context(context)
    end
  end

  defp from_context(nil), do: {nil, []}

  defp from_context(%{screen_tail: tail}),
    do: {AgentInbox.clean_prompt(tail), AgentInbox.parse_options(tail || "")}

  defp keep_watcher_alive(user_id, host_id) do
    Watcher.ensure_started(user_id, host_id)
    Watcher.touch(user_id, host_id)
  end

  defp schedule_maintenance(state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    %{state | timer: Process.send_after(self(), :maintenance, @maintenance_ms)}
  end

  defp idle_too_long?(state), do: now() - state.last_touched_at > @idle_shutdown_ms

  defp touch_pid(pid) do
    GenServer.cast(pid, :touch)
    pid
  end

  defp now, do: System.monotonic_time(:millisecond)
end
