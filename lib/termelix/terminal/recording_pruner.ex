defmodule Termelix.Terminal.RecordingPruner do
  @moduledoc """
  Deletes recordings past the retention window — the row and the file, in that order.

  The retention setting has existed since the port and has never done anything. A retention
  policy that only appears in a settings screen is worse than none: it tells an operator their
  transcripts are being aged out while the volume fills with encrypted terminal history that
  nobody deleted and nobody can read without the DEK.

  Row first, then file. The reverse leaves a row pointing at nothing, which the listing shows
  and a download 404s on; this way the worst case is an orphaned file that the next sweep
  cannot see — the same failure the `guacamole` columns are a monument to, so it also logs
  loudly enough to be noticed.

  Files outside `DATA_DIR/recordings` are never unlinked, whatever a row says. `recordingPath`
  is data, and data that decides which paths get deleted has to be constrained by something
  other than trust in whoever wrote it.
  """
  use GenServer

  require Logger

  import Ecto.Query, only: [from: 2]

  alias Termelix.Repo
  alias Termelix.Schema.SessionRecording

  # Hourly. Retention is measured in days, so a sweep an hour late is indistinguishable from
  # one on time, and hourly keeps the work per pass small.
  @interval_ms 60 * 60 * 1000
  @default_retention_days 30
  # The first sweep is scheduled rather than run inline from init/handle_continue — see
  # `handle_continue/2` — so this is deliberately short: long enough that a transient blip
  # (the exact case `safely_sweep/0`'s `catch` clause exists for) has cleared by the time it
  # fires, short enough that "recordings are pruned" is still effectively immediate.
  @first_sweep_delay_ms 100

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Sweep now, returning how many recordings were removed.

  Public so the behaviour is testable without waiting an hour, and so an operator can force a
  pass after changing the setting.
  """
  @spec sweep(keyword()) :: non_neg_integer()
  def sweep(opts \\ []) do
    days = Keyword.get_lazy(opts, :retention_days, &retention_days/0)
    root = Keyword.get_lazy(opts, :data_dir, &data_dir/0)
    cutoff = DateTime.utc_now() |> DateTime.add(-days * 86_400, :second) |> DateTime.to_iso8601()

    expired = query_expired(cutoff)

    if expired != [] do
      # One statement for every expired row, not one DELETE per row: a retention sweep on a
      # backlog (a setting just tightened, or a first run against months of history) used to
      # cost one round-trip per row for no reason a single `where ... in` doesn't already
      # cover. The file unlink stays per-row — each has its own path and its own accepted
      # failure mode (`unlink/2`'s warning-and-continue).
      ids = Enum.map(expired, & &1.id)
      Repo.delete_all(from r in SessionRecording, where: r.id in ^ids)
      Enum.each(expired, &unlink(&1.path, root))

      Logger.info("recording pruner: removed #{length(expired)} recording(s) older than #{days}d")
    end

    length(expired)
  end

  # Overridable in tests (`Application.put_env(:termelix, :recording_pruner_query_fun, fun)`)
  # so a Repo failure — including an EXIT, which no `rescue` clause in `safely_sweep/0` can
  # see — can be forced without needing a real pool timeout.
  defp query_expired(cutoff) do
    Application.get_env(:termelix, :recording_pruner_query_fun, &default_query/1).(cutoff)
  end

  defp default_query(cutoff) do
    Repo.all(
      from r in SessionRecording,
        where: not is_nil(r.startedAt) and r.startedAt < ^cutoff,
        select: %{id: r.id, path: r.recordingPath}
    )
  end

  @impl true
  def init(_opts), do: {:ok, %{}, {:continue, :first_sweep}}

  @impl true
  def handle_continue(:first_sweep, state) do
    # Not run inline: a sweep touches the database, and a supervisor child that queries during
    # its own startup blocks every sibling behind it. Scheduled rather than immediate for a
    # second reason — `safely_sweep/0` catching an EXIT keeps a single bad tick from crashing
    # this process, but re-entering `:first_sweep` immediately on every RESTART (a crash this
    # catch does not cover, or one from before this fix) turned transient SQLite contention
    # into a tight loop against the supervisor's restart budget. A short delay before the
    # first attempt — the same path every later tick already takes — breaks that loop without
    # meaningfully delaying pruning.
    Process.send_after(self(), :sweep, @first_sweep_delay_ms)
    {:noreply, state}
  end

  @impl true
  def handle_info(:sweep, state), do: {:noreply, tick(state)}
  def handle_info(_message, state), do: {:noreply, state}

  defp tick(state) do
    safely_sweep()
    Process.send_after(self(), :sweep, @interval_ms)
    state
  end

  # A pruner that crashes takes its restart budget with it and eventually stops sweeping
  # entirely — the failure mode being loud but useless. Log and try again next hour.
  defp safely_sweep do
    sweep()
  rescue
    error -> Logger.warning("recording pruner: sweep failed: #{Exception.message(error)}")
  catch
    # A `rescue` alone is half a guard: the Repo pool signals its most common failures — a
    # checkout timeout, a connection that went away mid-query — by EXITING the caller, which
    # no rescue clause sees (see `Termelix.Metrics.Reachability`'s probe loop for the same
    # gap). Without this, the exact transient blip retention is meant to tolerate would take
    # this process down instead.
    kind, reason ->
      Logger.warning("recording pruner: sweep failed: #{inspect({kind, reason})}")
  end

  defp unlink(nil, _root), do: :ok

  defp unlink(path, root) do
    # `recordingPath` is data. Constrained by the expanded prefix rather than by trust: a row
    # is not permitted to nominate `/etc/passwd` for deletion, whatever put it there.
    #
    # `rm_rf` covers both shapes a `recordingPath` takes — a single `.cast` file (asciicast) and
    # a directory of two files (the NDJSON container) — and treats a missing path as success.
    expanded = Path.expand(path)
    allowed = Path.expand(Path.join(root, "recordings"))

    if String.starts_with?(expanded, allowed <> "/") do
      case File.rm_rf(expanded) do
        {:ok, _removed} -> :ok
        {:error, reason, file} -> Logger.warning("recording pruner: #{file}: #{inspect(reason)}")
      end
    else
      Logger.warning("recording pruner: refusing to unlink #{expanded} (outside #{allowed})")
    end
  end

  defp retention_days do
    case to_int(Termelix.Settings.get_value("session_recording_retention_days")) do
      days when is_integer(days) and days >= 1 and days <= 3650 -> days
      _ -> @default_retention_days
    end
  rescue
    _error -> @default_retention_days
  end

  defp data_dir,
    do: Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "data"

  defp to_int(value) when is_integer(value), do: value

  defp to_int(value) when is_binary(value) do
    case Integer.parse(value) do
      {int, _} -> int
      :error -> nil
    end
  end

  defp to_int(_value), do: nil
end
