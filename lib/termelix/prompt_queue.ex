defmodule Termelix.PromptQueue do
  @moduledoc """
  Deliver-on-idle: queue a single-line prompt for a busy pane and deliver it the moment the pane
  is genuinely ready for its next instruction.

  ## Why the trigger is a hook signal, not a heuristic

  A first build of this was discarded because it had no correct flush trigger. In
  `Termelix.Tmux.Activity` an agent CLI resting at its composer classifies as `:working` (a
  non-shell foreground process burning no CPU), never `:idle`/`:finished`; `Watcher.notable?/2`
  never publishes `-> :idle`; and `:awaiting_input` is a *detected blocking prompt* (`[y/N]`,
  sudo) — not "ready for the next turn". So flushing on idle never fired for an agent, and
  flushing on `:awaiting_input` would have typed a queued prompt straight into a `[y/N]` dialog.

  Hook-based agent state (feature 1A) supplies the honest signal. The watcher now publishes
  `{:tmux_agent_transition, host_id, %{pane_id, from, to, tool}}` where `to == :ready` means the
  agent's turn ENDED — ground truth from the CLI's own Stop hook. THAT is the flush trigger for an
  agent pane. A SHELL pane gets the same treatment on `{:tmux_transition, to: :finished}` — a
  foreground command completed, the prompt is back — so the one queue serves both.

  ## The rules that make it safe

    * **Bounded** at `@max_per_target` per `(host, pane)`: a full queue refuses `:queue_full`
      LOUDLY — never drop-oldest, which would silently swallow a prompt a caller was told was
      accepted.
    * **Bounded per user** at `@max_per_user` over all panes together (`:user_queue_full`). The
      per-pane bound alone is no bound: with `allow_any_pane` a caller names a new pane each
      time, and an unknown pane never gets the transition that flushes it, so its items stay for
      the whole TTL. `Termelix.Agent` caps the text of one prompt, so the two bounds together cap
      what one user's queue holds in memory.
    * **TTL'd** at `@ttl_ms`: a periodic sweep drops items older than the window and AUDITS each as
      `prompt_expired`, so an undeliverable prompt does not sit forever and does not vanish
      silently.
    * **Re-authorized at flush.** A grant revoked while a prompt was queued must NOT deliver, so
      the flush re-reads the key (`Termelix.ApiKeys.reauthorize/1`) and delivers through
      `Termelix.Agent.dispatch/5`, which re-runs scope + host + ownership + budget and audits. The
      stored key struct's `isActive`/expiry are stale by construction; only a fresh read is trusted.
    * **Single-line only** (enforced by `Termelix.Agent.enqueue_prompt/5`): there is no
      paste-buffer framing here, so a multi-line send would submit once per newline. Multi-line is
      refused, not truncated.
    * **Pane-type gated**: only a hook-managed pane, an agent pane, or a shell pane is accepted by
      default (`allow_any_pane: true` overrides). We deliver only on a ready/finished transition,
      which is safe, but still refuse a pane we cannot reason about.

  ## Lifecycle

  One process per user (Registry + DynamicSupervisor, `restart: :transient`), on the same
  interest model as `Termelix.AgentInbox.Consumer`. It subscribes to `Watcher.user_topic/1` for
  the transitions, keeps the watchers of hosts it holds items for warm (`touch`), and idle-stops
  only once it holds no items and has not been touched for its window. Revocation stops it
  (`stop_user_queues/1`).
  """
  use GenServer, restart: :transient

  require Logger

  alias Termelix.Agent
  alias Termelix.ApiKeys
  alias Termelix.Audit
  alias Termelix.Tmux
  alias Termelix.Tmux.Watcher

  @registry Termelix.PromptQueue.Registry
  @supervisor Termelix.PromptQueue.Supervisor

  # Bounded per target, FIFO, never drop-oldest.
  @max_per_target 16
  # All panes of one user together.
  @max_per_user 64
  # A transient (SSH / rate-limit) delivery failure re-queues at the head this many times.
  @max_retries 3
  # An item nobody could deliver does not live forever.
  @ttl_ms 5 * 60_000
  # Sweep + watcher-touch cadence.
  @tick_ms 30_000
  # No items and no touch for this long and the process stops.
  @idle_shutdown_ms 120_000
  # The redacted listing's preview length — never the full text.
  @preview_length 60
  # Enqueue may read a fresh snapshot (poll_now retry) and, on deliver-now, dispatch over SSH.
  @enqueue_timeout 20_000

  # `cancel/3` and its deadline. A flush dispatches over SSH inside this process, so a call can
  # wait behind it; past this a caller gets `{:error, :queue_busy}` (503) instead of an exit.
  @default_call_timeout 10_000

  # The redacted listing per (user, host), so `list/2` never waits behind a flush. Rows are
  # `{{user_id, host_id}, queue_pid, [listed_item]}` and carry no prompt text beyond the preview.
  @table :termelix_prompt_queue_listing

  @type target :: {integer(), String.t()}

  # --- table (owned by Termelix.EtsOwner) -------------------------------------

  @doc "Create the listing table if absent; idempotent (see `Termelix.EtsOwner`)."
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
  Drop the rows of queues that are gone (a killed queue skips `terminate/2`). Driven every 60 s
  by `Termelix.EtsOwner`; the argument only matches the other tenants' signature.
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

  @doc "Start the queue for `user_id`, or return the running one. Idempotent; refreshes interest."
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

  @doc "The running queue for this user, or nil."
  @spec whereis(String.t()) :: pid() | nil
  def whereis(user_id) do
    case Registry.lookup(@registry, user_id) do
      [{pid, _}] -> pid
      _ -> nil
    end
  end

  @doc "Record interest, keeping the queue alive."
  @spec touch(String.t()) :: :ok
  def touch(user_id) do
    case whereis(user_id) do
      nil -> :ok
      pid -> GenServer.cast(pid, :touch)
    end
  end

  @doc """
  Append `attrs` to the `(host_id, pane)` FIFO, or deliver it immediately if the pane is already
  ready.

  `attrs` carries `:key_id`, `:key` (the struct, kept in memory), `:host_id`, `:pane`, `:text` and
  `:opts` (`:allow_any_pane`, `:client_ip`, `:user_agent`). Returns `{:ok, %{queued: n}}`,
  `{:ok, %{delivered: true}}`, or a typed refusal (`:queue_full`, `:not_an_agent_pane`, and any
  terminal delivery reason for a deliver-now attempt).
  """
  @spec enqueue(String.t(), map()) :: {:ok, map()} | {:error, term()}
  def enqueue(user_id, attrs) do
    case ensure_started(user_id) do
      {:ok, pid} -> GenServer.call(pid, {:enqueue, attrs}, @enqueue_timeout)
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  The caller's queued prompts on `host_id` — a redacted view, never the full text.

  Read from the listing table, so it answers while the queue is inside a slow SSH delivery (it
  was a call with the default 5 s timeout, which exited and crashed the request). An item whose
  delivery is in flight is still listed until the delivery returns. A read counts as interest.
  """
  @spec list(String.t(), integer()) :: [map()]
  def list(user_id, host_id) do
    case whereis(user_id) do
      nil ->
        []

      pid ->
        GenServer.cast(pid, :touch)
        at = now()
        Enum.map(listing(pid, {user_id, host_id}), &redact(&1, at))
    end
  end

  defp listing(pid, key) do
    case :ets.lookup(@table, key) do
      [{^key, ^pid, items}] -> if Process.alive?(pid), do: items, else: []
      _ -> []
    end
  rescue
    ArgumentError -> []
  end

  @doc """
  Cancel a queued prompt the user owns on `host_id`.

  `{:error, :queue_busy}` when the queue is inside a delivery for longer than the call timeout
  (`:prompt_queue_call_timeout_ms`, default 10 s). The request carries its deadline, and a
  cancel the queue reads after it changes nothing, so "busy" always means "not cancelled".
  """
  @spec cancel(String.t(), integer(), String.t()) ::
          {:ok, map()} | {:error, :queued_item_not_found | :queue_busy}
  def cancel(user_id, host_id, item_id) do
    case whereis(user_id) do
      nil ->
        {:error, :queued_item_not_found}

      pid ->
        timeout = call_timeout()
        GenServer.call(pid, {:cancel, host_id, item_id, now() + timeout}, timeout)
    end
  catch
    :exit, {:timeout, _} -> {:error, :queue_busy}
    :exit, _ -> {:error, :queued_item_not_found}
  end

  defp call_timeout,
    do: Application.get_env(:termelix, :prompt_queue_call_timeout_ms, @default_call_timeout)

  @doc """
  Drop every queued item older than the TTL as of `now`, auditing each. Injectable `now` so a test
  can drive expiry without sleeping. Returns how many were expired.
  """
  @spec sweep(String.t(), integer()) :: non_neg_integer()
  def sweep(user_id, now \\ now()) do
    case whereis(user_id) do
      nil -> 0
      pid -> GenServer.call(pid, {:sweep, now})
    end
  end

  @doc """
  Stop the queue for `user_id`, returning `1` if one was running and `0` otherwise.

  Revocation's surface: the queue keeps the user's watchers warm and holds their key structs, so a
  revoked account's queue must not keep running (any items it holds would be dropped at flush by
  the re-authorization anyway, but the process itself must go).
  """
  @spec stop_user_queues(String.t()) :: non_neg_integer()
  def stop_user_queues(user_id) do
    if stop(user_id), do: 1, else: 0
  end

  @doc "Stop the queue for `user_id`, returning whether one was running."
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
    # A predecessor that was killed left its rows; `list/2` would not serve them (pid check),
    # but they hold previews.
    delete_rows(user_id)
    {:ok, schedule_tick(%{user_id: user_id, queues: %{}, last_touched_at: now(), timer: nil})}
  end

  @impl true
  def handle_cast(:touch, state), do: {:noreply, %{state | last_touched_at: now()}}

  @impl true
  def handle_call({:enqueue, attrs}, _from, state) do
    # Ensure a watcher exists (so a ready/finished transition will arrive) and keep it warm.
    keep_watcher_alive(state.user_id, attrs.host_id)
    state = %{state | last_touched_at: now()}

    target = {attrs.host_id, attrs.pane}
    pane_map = lookup_pane(state.user_id, attrs.host_id, attrs.pane)
    q = Map.get(state.queues, target, :queue.new())

    case enqueue_decision(pane_map, :queue.len(q), attrs.opts, held(state)) do
      {:ok, :deliver_now} ->
        deliver_now(state, target, q, build_item(attrs))

      {:ok, :queue} ->
        q = :queue.in(build_item(attrs), q)
        {:reply, {:ok, %{queued: :queue.len(q)}}, put_queue(state, target, q)}

      {:error, reason} ->
        # `:queue_full` is loud, never drop-oldest: a caller told its prompt was queued must not
        # have it silently discarded, and FIFO fairness means the OLDEST wins the slot.
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:cancel, host_id, item_id, deadline}, _from, state) do
    cond do
      # The caller has already been told "busy"; acting now would cancel behind its back.
      now() > deadline ->
        {:reply, {:error, :queue_busy}, state}

      true ->
        case remove_item(state, host_id, item_id) do
          {:ok, state} -> {:reply, {:ok, %{cancelled: true, itemId: item_id}}, state}
          :not_found -> {:reply, {:error, :queued_item_not_found}, state}
        end
    end
  end

  def handle_call({:sweep, now}, _from, state) do
    {count, state} = do_sweep(state, now)
    {:reply, count, state}
  end

  @impl true
  # The AGENT path: the agent's turn ended (hook ground truth). Flush the head of that pane's queue.
  def handle_info(
        {:tmux_agent_transition, host_id, %{pane_id: pane_id, to: :ready}},
        state
      ) do
    {:noreply, flush_head(state, {host_id, pane_id})}
  end

  # The SHELL path: a foreground command completed and the prompt is back.
  def handle_info({:tmux_transition, host_id, %{pane_id: pane_id, to: :finished}}, state) do
    {:noreply, flush_head(state, {host_id, pane_id})}
  end

  # Every other transition is NOT a flush trigger. `:working`/`:awaiting_approval` are the agent
  # still busy or blocked on a dialog; `:awaiting_input` is a `[y/N]` prompt — delivering into any
  # of those is the exact bug the first build was discarded for.
  def handle_info({:tmux_agent_transition, _host_id, _transition}, state), do: {:noreply, state}
  def handle_info({:tmux_transition, _host_id, _transition}, state), do: {:noreply, state}
  def handle_info({:tmux_state, _host_id, _snapshot}, state), do: {:noreply, state}

  def handle_info(:tick, state) do
    {_expired, state} = do_sweep(state, now())

    # Keep the watcher of every host we still hold items for warm, or it idle-stops and the
    # delivering transition never arrives.
    state |> live_host_ids() |> Enum.each(&keep_watcher_alive(state.user_id, &1))

    if idle_and_empty?(state) do
      Logger.debug("prompt queue for #{state.user_id} stopping: no items, no interest")
      {:stop, :normal, state}
    else
      {:noreply, schedule_tick(state)}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    delete_rows(state.user_id)
    Registry.unregister(@registry, state.user_id)
    :ok
  end

  # --- enqueue ----------------------------------------------------------------

  @doc """
  What `enqueue/2` does with a prompt for a pane, as a pure decision: refuse it, deliver it now,
  or queue it. `pane_map` is the pane's classified map from the watcher cache (nil when unknown)
  and `queued` is how many prompts already wait for that pane.

  `held` is how many prompts wait for this user over all panes; it defaults to `queued`.

  The enqueue path and the agent dry run (`Termelix.Agent`) both call this, so a dry run reports
  the same decision a real enqueue would make on the same cache.
  """
  @spec enqueue_decision(map() | nil, non_neg_integer(), keyword(), non_neg_integer() | nil) ::
          {:ok, :deliver_now | :queue}
          | {:error, :not_an_agent_pane | :queue_full | :user_queue_full}
  def enqueue_decision(pane_map, queued, opts, held \\ nil) do
    with :ok <- gate(pane_map, opts) do
      cond do
        queued >= @max_per_target -> {:error, :queue_full}
        # Before deliver-now: a delivery that fails for a moment is queued too.
        (held || queued) >= @max_per_user -> {:error, :user_queue_full}
        # The pane is already ready: deliver now rather than wait for a transition that may not
        # come (the readiness we would flush on has already happened).
        queued == 0 and ready_now?(pane_map) -> {:ok, :deliver_now}
        true -> {:ok, :queue}
      end
    end
  end

  @doc """
  How many prompts wait for `user_id` over all hosts and panes. Read from the listing table, like
  `list/2`, so it never waits behind a flush.
  """
  @spec held(String.t()) :: non_neg_integer()
  def held(user_id) when is_binary(user_id) do
    case whereis(user_id) do
      nil ->
        0

      pid ->
        @table
        |> :ets.match({{user_id, :_}, pid, :"$1"})
        |> Enum.reduce(0, fn [items], total -> total + length(items) end)
    end
  rescue
    ArgumentError -> 0
  end

  def held(%{queues: queues}),
    do: Enum.reduce(queues, 0, fn {_target, q}, total -> total + :queue.len(q) end)

  @doc """
  The pane's classified map from the watcher's cache: `{:found, map}`, `:absent` (the snapshot
  does not list it), or `:miss` (no snapshot). Read-only: it never starts or polls a watcher.
  """
  @spec cached_pane(String.t(), integer(), String.t()) :: {:found, map()} | :absent | :miss
  def cached_pane(user_id, host_id, pane), do: snapshot_pane(user_id, host_id, pane)

  # A deliver-now that transiently fails is still queued, so a later transition retries it; a
  # terminal failure is surfaced to the caller (the enqueue is the call it is waiting on).
  defp deliver_now(state, target, q, item) do
    case dispatch_item(item) do
      :delivered ->
        {:reply, {:ok, %{delivered: true}}, state}

      :retry ->
        {:reply, {:ok, %{queued: 1}}, put_queue(state, target, :queue.in(item, q))}

      {:dropped, reason} ->
        audit_drop(item, reason)
        {:reply, {:error, reason}, state}
    end
  end

  # `nil` pane_map means "no snapshot / pane not found", refused conservatively unless the caller
  # opted out of the gate. A known pane must be hook-managed, an agent, or a shell.
  defp gate(pane_map, opts) do
    cond do
      Keyword.get(opts, :allow_any_pane, false) -> :ok
      is_nil(pane_map) -> {:error, :not_an_agent_pane}
      agent_pane?(pane_map) or shell_pane?(pane_map) -> :ok
      true -> {:error, :not_an_agent_pane}
    end
  end

  defp ready_now?(nil), do: false

  defp ready_now?(pane_map) do
    cond do
      Map.get(pane_map, :agentPhase) == :ready -> true
      shell_pane?(pane_map) and Map.get(pane_map, :activity) == :finished -> true
      true -> false
    end
  end

  defp agent_pane?(pane_map) do
    not is_nil(Map.get(pane_map, :agentPhase)) or
      Tmux.agent_command?(base_name(Map.get(pane_map, :command))) or
      Tmux.agent_command?(base_name(Map.get(pane_map, :topCommand)))
  end

  defp shell_pane?(pane_map), do: Tmux.shell_command?(base_name(Map.get(pane_map, :command)))

  defp base_name(nil), do: ""

  defp base_name(cmd) when is_binary(cmd) do
    cmd
    |> String.trim()
    |> String.split("/")
    |> List.last()
    |> to_string()
    |> String.trim_leading("-")
  end

  defp base_name(_other), do: ""

  # --- flush ------------------------------------------------------------------

  # One item at a time — the HEAD of the pane's queue. The next transition flushes the next.
  defp flush_head(state, target) do
    case Map.get(state.queues, target) do
      nil ->
        state

      q ->
        case :queue.out(q) do
          {:empty, _} ->
            put_queue(state, target, q)

          {{:value, item}, rest} ->
            case dispatch_item(item) do
              :delivered ->
                put_queue(state, target, rest)

              {:dropped, reason} ->
                audit_drop(item, reason)
                put_queue(state, target, rest)

              :retry ->
                retried = %{item | retries: item.retries + 1}

                if retried.retries > @max_retries do
                  # Retries exhausted: a persistently undeliverable prompt is dropped LOUDLY.
                  audit_drop(retried, :undeliverable)
                  put_queue(state, target, rest)
                else
                  # Re-queue at the HEAD so FIFO order holds across a transient failure.
                  put_queue(state, target, :queue.in_r(retried, rest))
                end
            end
        end
    end
  end

  # The whole safety property in one function: re-read the key (a grant revoked while queued must
  # NOT deliver), then dispatch through the audited, rate-limited path. `:delivered`, `:retry` for a
  # transient failure (SSH blip, momentary budget cap), `{:dropped, reason}` for a terminal one.
  @spec dispatch_item(map()) :: :delivered | :retry | {:dropped, term()}
  defp dispatch_item(item) do
    case ApiKeys.reauthorize(item.key_id) do
      {:error, reason} ->
        # :revoked | :expired | :not_found — the fresh read is the point.
        {:dropped, reason}

      {:ok, fresh_key} ->
        case Agent.dispatch(fresh_key, item.host_id, item.pane, item.text, item.opts) do
          {:ok, _result} ->
            :delivered

          # Transient: the host blipped, or the per-host budget is momentarily capped. Re-queueing
          # a queued prompt beats discarding it for a fault that clears on its own.
          {:error, {:ssh, _reason}} ->
            :retry

          {:error, :rate_limited} ->
            :retry

          # Terminal: :forbidden, :locked, an unsupported control byte, ownership lost.
          {:error, reason} ->
            {:dropped, reason}
        end
    end
  end

  # --- ttl sweep --------------------------------------------------------------

  defp do_sweep(state, now) do
    {queues, count} =
      Enum.reduce(state.queues, {%{}, 0}, fn {target, q}, {acc, dropped} ->
        {kept, expired} =
          q
          |> :queue.to_list()
          |> Enum.split_with(fn item -> now - item.enqueued_at <= @ttl_ms end)

        Enum.each(expired, &audit_expire/1)

        acc = if kept == [], do: acc, else: Map.put(acc, target, :queue.from_list(kept))
        {acc, dropped + length(expired)}
      end)

    state = %{state | queues: queues}
    mirror_all(state)
    {count, state}
  end

  # --- queue bookkeeping ------------------------------------------------------

  defp put_queue(state, {host_id, _pane} = target, q) do
    state =
      if :queue.is_empty(q) do
        %{state | queues: Map.delete(state.queues, target)}
      else
        %{state | queues: Map.put(state.queues, target, q)}
      end

    mirror_host(state, host_id)
    state
  end

  # --- the listing table ------------------------------------------------------

  # Every change to `queues` goes through `put_queue/3` or the sweep, so the table follows them.
  # The order is the one the old in-process listing used.
  defp mirror_host(state, host_id) do
    items =
      for {{h, _pane}, q} <- state.queues, h == host_id, item <- :queue.to_list(q) do
        listed_item(item)
      end

    write_row({state.user_id, host_id}, items)
  end

  # One retry after creating the table (it is briefly absent while `EtsOwner` restarts). A
  # listing that cannot be written is not worth crashing the queue for.
  defp write_row(key, items) do
    do_write_row(key, items)
  rescue
    ArgumentError ->
      ensure_table()

      try do
        do_write_row(key, items)
      rescue
        ArgumentError -> true
      end
  end

  defp do_write_row(key, []), do: :ets.match_delete(@table, {key, self(), :_})
  defp do_write_row(key, items), do: :ets.insert(@table, {key, self(), items})

  defp mirror_all(state) do
    listed = state.queues |> Map.keys() |> Enum.map(fn {h, _pane} -> h end) |> MapSet.new()

    stale =
      @table
      |> :ets.match({{state.user_id, :"$1"}, self(), :_})
      |> List.flatten()
      |> Enum.reject(&MapSet.member?(listed, &1))

    Enum.each(stale, &:ets.match_delete(@table, {{state.user_id, &1}, self(), :_}))
    Enum.each(listed, &mirror_host(state, &1))
  rescue
    ArgumentError -> :ok
  end

  defp delete_rows(user_id) do
    :ets.match_delete(@table, {{user_id, :_}, :_, :_})
  rescue
    ArgumentError -> true
  end

  # What the table holds per item: the redacted fields only, never the text.
  defp listed_item(item) do
    %{
      id: item.id,
      paneId: item.pane,
      enqueued_at: item.enqueued_at,
      textLength: String.length(item.text),
      preview: String.slice(item.text, 0, @preview_length)
    }
  end

  defp remove_item(state, host_id, item_id) do
    Enum.reduce_while(state.queues, :not_found, fn {{h, _pane} = target, q}, _acc ->
      if h == host_id and Enum.any?(:queue.to_list(q), &(&1.id == item_id)) do
        kept = Enum.reject(:queue.to_list(q), &(&1.id == item_id))
        {:halt, {:ok, put_queue(state, target, :queue.from_list(kept))}}
      else
        {:cont, :not_found}
      end
    end)
  end

  defp live_host_ids(state) do
    state.queues |> Map.keys() |> Enum.map(fn {host_id, _pane} -> host_id end) |> Enum.uniq()
  end

  defp build_item(attrs) do
    %{
      id: Termelix.Id.generate(),
      key_id: attrs.key_id,
      key: attrs.key,
      host_id: attrs.host_id,
      pane: attrs.pane,
      text: attrs.text,
      enqueued_at: now(),
      retries: 0,
      opts: attrs.opts
    }
  end

  defp redact(listed, at) do
    %{
      id: listed.id,
      paneId: listed.paneId,
      ageMs: at - listed.enqueued_at,
      textLength: listed.textLength,
      preview: listed.preview
    }
  end

  # --- snapshot lookup --------------------------------------------------------

  # The pane's classified map from the watcher's cache, or nil. A `:miss` (no snapshot yet) is
  # retried ONCE after a `poll_now`: the watcher processes that tick before it answers the second
  # `snapshot` call (FIFO mailbox), so the retry reflects it with no sleep. A snapshot that simply
  # does not list the pane is definitive — no retry.
  defp lookup_pane(user_id, host_id, pane) do
    case snapshot_pane(user_id, host_id, pane) do
      {:found, pane_map} ->
        pane_map

      :absent ->
        nil

      :miss ->
        Watcher.poll_now(user_id, host_id)

        case snapshot_pane(user_id, host_id, pane) do
          {:found, pane_map} -> pane_map
          _ -> nil
        end
    end
  end

  defp snapshot_pane(user_id, host_id, pane) do
    case Watcher.snapshot(user_id, host_id) do
      {:ok, snapshot} ->
        case find_pane(snapshot, pane) do
          nil -> :absent
          pane_map -> {:found, pane_map}
        end

      :miss ->
        :miss
    end
  end

  defp find_pane(snapshot, pane) do
    Enum.find_value(Map.get(snapshot, :sessions, []), fn session ->
      Enum.find_value(Map.get(session, :windows, []), fn window ->
        Enum.find_value(Map.get(window, :panes, []), fn p ->
          if Map.get(p, :id) == pane, do: p
        end)
      end)
    end)
  end

  # --- audit ------------------------------------------------------------------

  defp audit_drop(item, reason), do: audit(item, "prompt_dropped", reason)
  defp audit_expire(item), do: audit(item, "prompt_expired", :ttl)

  # The reason and the LENGTH, never the text: a queued prompt may carry anything, and the audit
  # trail records that one was dropped/expired and why, not what it said.
  defp audit(item, action, reason) do
    Audit.log(%{id: item.key.userId, username: "key:" <> item.key.keyPrefix}, action, "host", %{
      resource_id: to_string(item.host_id),
      resource_name: item.pane,
      details:
        Jason.encode!(%{
          reason: reason_string(reason),
          apiKey: item.key.keyPrefix,
          textLength: String.length(item.text)
        }),
      ip_address: item.opts[:client_ip],
      user_agent: item.opts[:user_agent] || "prompt-queue"
    })
  end

  # Jason cannot encode a tuple, and dispatch reasons like `{:unsupported_key, _}` are tuples.
  defp reason_string(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp reason_string({tag, _}) when is_atom(tag), do: Atom.to_string(tag)
  defp reason_string(other), do: inspect(other)

  # --- lifecycle helpers ------------------------------------------------------

  defp keep_watcher_alive(user_id, host_id) do
    Watcher.ensure_started(user_id, host_id)
    Watcher.touch(user_id, host_id)
  end

  defp schedule_tick(state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    %{state | timer: Process.send_after(self(), :tick, @tick_ms)}
  end

  defp idle_and_empty?(state) do
    map_size(state.queues) == 0 and now() - state.last_touched_at > @idle_shutdown_ms
  end

  defp touch_pid(pid) do
    GenServer.cast(pid, :touch)
    pid
  end

  defp now, do: System.monotonic_time(:millisecond)
end
