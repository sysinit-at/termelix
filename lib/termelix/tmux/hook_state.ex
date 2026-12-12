defmodule Termelix.Tmux.HookState do
  @moduledoc """
  The ground-truth store: what the agent CLI's OWN hooks last told us a pane is doing.

  `Termelix.Tmux.Activity` classifies a pane from the outside — `ps`, a CPU delta, a screen
  hash — and cannot tell an agent mid-task from one done-and-waiting: both are a foreground
  process burning no CPU, i.e. `:working`. The agent's hooks know the difference, because they
  fire ON the lifecycle transitions. This table is where that knowledge lives between events, so
  the classifier can prefer it over the heuristic.

  Keyed `{user_id, host_id, pane_id}`. Each row is stored as `{key, received_at, entry}` — a
  3-tuple with `received_at` hoisted to a top-level column so the sweep can match it in a guard
  without decoding the entry map (the same shape `Termelix.RateLimiter` uses).

  ## Freshness, not truth-with-an-expiry

  `get/3` returns `:miss` for an entry older than `@ttl_ms` (~20 min). This is NOT "the phase
  expired" — a phase persists between events by design; an agent that entered `:working` and is
  still working sends nothing until its next tool call. The TTL means only "we have heard
  nothing for a long time, so distrust this and fall back to the heuristic". A silently dead
  agent (Esc mid-tool, killed CLI, dropped SSH) is exactly this case, and the stale-working
  sweeper (`Termelix.Tmux.HookState.Sweeper`) turns it into a transition rather than leaving a
  pane frozen at `:working` forever.

  Owned for the node's lifetime by `Termelix.EtsOwner` (created in its `init/1`), with an
  idempotent `ensure_table/0` fallback and `Termelix.EtsOwner`-as-heir so a request process that
  wins the create race hands the table over instead of taking it to the grave. All reads are
  lock-free.
  """

  @table :termelix_tmux_hook_state

  # Heard nothing for this long -> distrust the entry. Long enough that an agent parked mid-task
  # (a `:working` between two tool calls, an `:awaiting_approval` a human has not answered) is
  # still believed; short enough that a dead agent stops masking the heuristic within one coffee.
  @ttl_ms 20 * 60 * 1000

  @typedoc "One pane's last-known agent lifecycle state."
  @type entry :: %{
          phase: :working | :awaiting_approval | :ready | :crashed,
          tool: String.t() | nil,
          prompt: String.t() | nil,
          options: [%{n: pos_integer(), label: String.t()}],
          session_id: String.t() | nil,
          interrupted: boolean(),
          seq: integer() | nil,
          received_at: integer()
        }

  @type key :: {String.t(), integer(), String.t()}

  @doc "The freshness window in milliseconds — what `get/3` distrusts an entry older than."
  @spec ttl_ms() :: pos_integer()
  def ttl_ms, do: @ttl_ms

  @doc "Store `entry` for `(user_id, host_id, pane_id)`, overwriting any previous one."
  @spec put(String.t(), integer(), String.t(), entry()) :: :ok
  def put(user_id, host_id, pane_id, entry) do
    ensure_table()
    :ets.insert(@table, {{user_id, host_id, pane_id}, entry.received_at, entry})
    :ok
  rescue
    _error -> :ok
  end

  @doc """
  The last-known entry for a pane, or `:miss` when there is none or it is older than `@ttl_ms`.

  `now_ms` defaults to the monotonic clock and is injectable so a test can age an entry without
  sleeping.
  """
  @spec get(String.t(), integer(), String.t(), integer()) :: {:ok, entry()} | :miss
  def get(user_id, host_id, pane_id, now_ms \\ now()) do
    ensure_table()

    case :ets.lookup(@table, {user_id, host_id, pane_id}) do
      [{_key, received_at, entry}] ->
        if now_ms - received_at > @ttl_ms, do: :miss, else: {:ok, entry}

      _ ->
        :miss
    end
  rescue
    _error -> :miss
  end

  @doc "Forget one pane's entry. Idempotent."
  @spec delete(String.t(), integer(), String.t()) :: :ok
  def delete(user_id, host_id, pane_id) do
    ensure_table()
    :ets.delete(@table, {user_id, host_id, pane_id})
    :ok
  rescue
    _error -> :ok
  end

  @doc "Forget every entry belonging to `user_id`, returning how many were removed (revocation)."
  @spec delete_user(String.t()) :: non_neg_integer()
  def delete_user(user_id) do
    ensure_table()
    :ets.select_delete(@table, [{{{user_id, :"$1", :"$2"}, :"$3", :"$4"}, [], [true]}])
  rescue
    _error -> 0
  end

  @doc """
  The keys of entries stuck in a non-terminal phase (`:working` / `:awaiting_approval`) longer
  than `horizon_ms`. What the stale-working sweeper acts on. `:ready` and `:crashed` are terminal
  and left alone — they are the answers, not the silences.
  """
  @spec stuck(integer(), integer()) :: [key()]
  def stuck(now_ms \\ now(), horizon_ms \\ @ttl_ms) do
    ensure_table()

    @table
    |> :ets.tab2list()
    |> Enum.filter(fn {_key, received_at, entry} ->
      entry.phase in [:working, :awaiting_approval] and now_ms - received_at > horizon_ms
    end)
    |> Enum.map(fn {key, _received_at, _entry} -> key end)
  rescue
    _error -> []
  end

  @doc """
  Delete every entry older than `@ttl_ms` as of `now_ms`, returning the count. Driven every 60s
  by `Termelix.EtsOwner` — pure memory reclamation, since `get/3` already ignores stale rows.
  """
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(now_ms \\ now()) do
    ensure_table()
    spec = [{{:_, :"$1", :_}, [{:>, {:-, now_ms, :"$1"}, @ttl_ms}], [true]}]
    :ets.select_delete(@table, spec)
  rescue
    _error -> 0
  end

  @doc "Create the ETS table if it does not exist yet. Idempotent."
  @spec ensure_table() :: :ok
  def ensure_table do
    :ets.new(
      @table,
      [:named_table, :public, :set, {:read_concurrency, true}] ++ Termelix.EtsOwner.heir_opt()
    )

    :ok
  rescue
    ArgumentError -> :ok
  end

  defp now, do: System.monotonic_time(:millisecond)
end
