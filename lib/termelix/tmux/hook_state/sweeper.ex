defmodule Termelix.Tmux.HookState.Sweeper do
  @moduledoc """
  The ONE decider for silently-dead agents.

  A hook phase persists between events, which is what makes it useful — but it means a pane can
  be left frozen at `:working` or `:awaiting_approval` if the agent dies without a `SessionEnd`:
  the user pressed Esc mid-tool, the CLI was killed, the SSH link dropped. No hook fires, so
  `Termelix.Tmux.HookState` keeps reporting the last phase and the classifier keeps preferring it
  over the heuristic.

  This process is the backstop. On an interval it finds entries stuck non-terminal past the
  freshness horizon, deletes each, and nudges the watcher to reclassify the pane — which now
  falls back to the heuristic because the store returns `:miss`. That reclassification, published
  through the watcher's normal change-detection, is the synthetic transition an operator sees
  when an agent quietly stopped existing.

  One decider on a shared interval, deliberately — NOT a per-consumer timeout. A timeout per
  inbox item or per watcher would each have to agree on the horizon and each be a place the
  cleanup could be forgotten; a single sweeper is one horizon and one code path. The clock is
  injectable so a test can jump past the horizon without waiting it out.
  """
  use GenServer

  require Logger

  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Watcher

  @sweep_interval_ms 60_000

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Delete every stuck entry and emit its synthetic transition, returning how many were swept.

  Public and clock-injectable so the horizon behaviour is testable directly, without the
  interval.
  """
  @spec sweep(integer()) :: non_neg_integer()
  def sweep(now_ms \\ System.monotonic_time(:millisecond)) do
    stuck = HookState.stuck(now_ms)

    Enum.each(stuck, fn {user_id, host_id, pane_id} ->
      HookState.delete(user_id, host_id, pane_id)
      # The entry is gone from ETS, so the reclassification the watcher runs now sees `:miss` and
      # falls back to the heuristic. That change, published on the watcher's normal stream, is the
      # transition. No SSH, no arg needed beyond the pane.
      Watcher.hook_event(user_id, host_id, pane_id, nil)
    end)

    length(stuck)
  rescue
    error ->
      Logger.warning("hook state sweeper failed: #{Exception.message(error)}")
      0
  end

  @impl true
  def init(_opts) do
    {:ok, schedule()}
  end

  @impl true
  def handle_info(:sweep, _state) do
    sweep()
    {:noreply, schedule()}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp schedule, do: %{timer: Process.send_after(self(), :sweep, @sweep_interval_ms)}
end
