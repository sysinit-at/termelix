defmodule Termelix.AgentHooks.Tokens.Usage do
  @moduledoc """
  Buffers `agent_hook_tokens.last_seen_at` and flushes it periodically.

  A hook token is authenticated on EVERY lifecycle event — `PreToolUse`, `PostToolUse`, `Stop`,
  a `Notification` per approval — so an agent working a task fires a steady stream. SQLite has a
  single writer and this app runs in `:immediate` transaction mode, so an `UPDATE` per event
  would serialise against every other write in the system to maintain a field whose only job is
  "when did we last hear from this pane", which nobody needs to sub-minute precision.

  So the timestamp is recorded in ETS and written once per interval per token, no matter how
  many events arrived. The cost of a crash is the last interval's worth of timestamps — a
  strictly better trade than a write per event forever. This is the same pattern as
  `Termelix.ApiKeys.Usage`.
  """
  use GenServer

  require Logger

  import Ecto.Query, only: [from: 2]

  alias Termelix.Repo
  alias Termelix.Schema.AgentHookToken

  @table :termelix_agent_hook_token_usage
  @flush_interval_ms 30_000

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Note that `token_id` was seen just now. Constant time, no database access."
  @spec touch(String.t()) :: :ok
  def touch(token_id) do
    ensure_table()
    :ets.insert(@table, {token_id, DateTime.utc_now() |> DateTime.to_iso8601()})
    :ok
  rescue
    _error -> :ok
  end

  @doc """
  Write every buffered timestamp and clear the buffer, returning how many rows were updated.

  Public so a test does not have to wait out the interval, and so a shutdown can flush.
  """
  @spec flush() :: non_neg_integer()
  def flush do
    ensure_table()

    # Take the whole buffer and clear it BEFORE writing: an event landing during the flush then
    # records a newer timestamp the next flush picks up, rather than being overwritten in flight.
    pending = :ets.tab2list(@table)
    :ets.delete_all_objects(@table)

    Enum.each(pending, fn {token_id, at} ->
      Repo.update_all(from(t in AgentHookToken, where: t.id == ^token_id), set: [lastSeenAt: at])
    end)

    length(pending)
  rescue
    error ->
      Logger.warning("agent hook token usage flush failed: #{Exception.message(error)}")
      0
  end

  @doc false
  @spec ensure_table() :: :ok
  def ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        :ets.new(
          @table,
          [:named_table, :public, :set, {:write_concurrency, true}] ++
            Termelix.EtsOwner.heir_opt()
        )

        :ok

      _tid ->
        :ok
    end
  rescue
    ArgumentError -> :ok
  end

  @impl true
  def init(_opts) do
    ensure_table()
    Process.flag(:trap_exit, true)
    {:ok, schedule()}
  end

  @impl true
  def handle_info(:flush, _state) do
    flush()
    {:noreply, schedule()}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, _state) do
    # A clean shutdown is the one time the buffer can be written for free.
    flush()
    :ok
  end

  defp schedule, do: %{timer: Process.send_after(self(), :flush, @flush_interval_ms)}
end
