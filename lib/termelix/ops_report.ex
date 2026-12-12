defmodule Termelix.OpsReport do
  @moduledoc """
  One log line a minute saying what this node is holding open.

  `TermelixWeb.Telemetry` computes the runtime gauges every 10 s and, in prod, hands them to
  `reporters = []` — ConsoleReporter is dev-only, and nothing else is attached. So the numbers
  that say whether the box is leaking sessions, connections or watchers are calculated and
  dropped on the floor, on the only installation where anyone would want them. The operator's
  actual surface on the app server is `docker logs` (docs/INFRA.md §3), so that is where this
  puts them.

  ## Why a line and not a reporter

  A `Telemetry.Metrics` reporter emits per event: the Repo metrics alone fire on every SQL
  statement, which the Telemetry moduledoc already calls a firehose. Log noise is the failure
  mode here — an operator who has to scroll past the report stops reading it, and then it is
  worse than nothing. Hence exactly one `key=value` line per interval, greppable
  (`docker logs termelix | grep ops_report`) and short enough to read whole:

      ops_report sessions=3 attached=2 detached=1 ssh_conns=4 tunnels=1 tmux_watchers=2 …

  ## Counting

  Every count is a read of an ETS-backed registry (`Registry.count/1`,
  `Registry.count_select/2`) or of the VM's own statistics — never a call into the counted
  process. A `GenServer.call` per session would put a periodic report on the same queue as an
  SSH handshake, and one session stuck mid-connect would then stall the report (and, with a
  timeout, crash it) for reasons that have nothing to do with the report.

  Anything that is momentarily absent — a registry during boot ordering, an ETS table between
  supervisor restarts — reports `:unavailable` (`n/a` in the line) rather than `0`. Zero is a
  claim about the node; the difference matters at 3 a.m., and `Termelix.Console` makes the
  same distinction for the same reason.

  ## Configuration

      config :termelix, ops_report_interval_ms: 60_000   # or 0 / :disabled to switch off

  Disabled means no timer is ever armed, not a tick that does nothing. Test is disabled by
  default (compile time, as `TermelixWeb.Telemetry` does for its ConsoleReporter): a line a
  minute in `mix test` output is precisely the noise this module exists to avoid.
  """
  use GenServer

  require Logger

  # A minute. The gauges move on the timescale a human notices ("sessions have been climbing
  # all afternoon"); at 10 s — the poller's period — a day of logs is 8640 lines nobody reads.
  @default_interval_ms if Mix.env() == :test, do: :disabled, else: 60_000

  # Where each count comes from. Parameterised on `snapshot/1` only so the degradation path is
  # testable: inside a running node every one of these exists, so "the registry is not there"
  # can only be exercised by pointing at a name that is not.
  @sources [
    terminal: Termelix.Terminal.Registry,
    ssh_conns: Termelix.SSH.ConnRegistry,
    tunnels: Termelix.Tunnels.Registry,
    tmux_watchers: Termelix.Tmux.WatcherRegistry,
    # Owned by `Termelix.EtsOwner` for the node's lifetime, written by
    # `TermelixWeb.EventController`'s per-user stream claim. The name is repeated rather than
    # read from the controller because a public accessor there would exist for this alone.
    sse_table: :termelix_event_streams
  ]

  @doc false
  # `:name` is overridable (and may be nil) so a test can run an instance alongside the one the
  # application supervisor already started — a second registration under the same name is
  # `{:error, {:already_started, _}}`, which is not a failure worth teaching every caller about.
  def start_link(opts \\ []) do
    {name, opts} = Keyword.pop(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @doc """
  What the node is holding, as a map. Same data as the log line, so the tests assert on values
  rather than parsing one, and anything else that wants the figures can read them here.
  `TermelixWeb.AdminOpsController` is not a caller: it answers a different question (per-process
  detail and supervisor headroom, live) and counts independently.

  Missing counters are `:unavailable`, never `0`.
  """
  @spec snapshot() :: map()
  def snapshot, do: snapshot(@sources)

  @doc false
  @spec snapshot(keyword()) :: map()
  def snapshot(sources) do
    total = safely(fn -> Registry.count(sources[:terminal]) end)
    detached = safely(fn -> count_detached(sources[:terminal]) end)

    %{
      terminal_sessions: total,
      # A session's registry value carries `last_detached_at` (nil while attached) precisely so
      # readers do not have to ask the process — see `Termelix.Terminal.SessionManager`. Nil
      # also covers the sub-second window between `start_link` and the first attach, which this
      # therefore counts as attached; that is close enough for a per-minute gauge.
      terminal_sessions_attached: subtract(total, detached),
      terminal_sessions_detached: detached,
      ssh_conns: safely(fn -> Registry.count(sources[:ssh_conns]) end),
      tunnels: safely(fn -> Registry.count(sources[:tunnels]) end),
      tmux_watchers: safely(fn -> Registry.count(sources[:tmux_watchers]) end),
      sse_streams: safely(fn -> count_streams(sources[:sse_table]) end),
      processes: :erlang.system_info(:process_count),
      memory_mb: div(:erlang.memory(:total), 1024 * 1024),
      # The maximum, not the sum: one saturated scheduler is a stalled terminal for whoever is
      # on it, and a total divided across 10 schedulers hides that.
      run_queue_max: max_run_queue()
    }
  end

  @doc """
  Emit the line now and return the snapshot behind it.

  Public so the behaviour is testable without waiting a minute, and so an operator can force
  one after a change instead of watching the clock.
  """
  @spec report() :: map()
  def report do
    snapshot = snapshot()
    Logger.info(format(snapshot))
    snapshot
  end

  @doc false
  @spec format(map()) :: String.t()
  def format(snapshot) do
    # Field order is fixed and hand-written rather than derived from the map: this line is read
    # by eye across many minutes of logs, and columns that move because a key sorted
    # differently defeat the whole point.
    fields = [
      {"sessions", snapshot.terminal_sessions},
      {"attached", snapshot.terminal_sessions_attached},
      {"detached", snapshot.terminal_sessions_detached},
      {"ssh_conns", snapshot.ssh_conns},
      {"tunnels", snapshot.tunnels},
      {"tmux_watchers", snapshot.tmux_watchers},
      {"sse_streams", snapshot.sse_streams},
      {"procs", snapshot.processes},
      {"mem_mb", snapshot.memory_mb},
      {"run_queue_max", snapshot.run_queue_max}
    ]

    "ops_report " <> Enum.map_join(fields, " ", fn {key, value} -> "#{key}=#{value(value)}" end)
  end

  @impl true
  def init(opts) do
    # First line one interval in, not at boot: at boot every count is zero and the line would
    # only restate that the node started, which the release logs already say.
    interval_ms = Keyword.get_lazy(opts, :interval_ms, &configured_interval/0)
    {:ok, %{interval_ms: interval_ms, timer: schedule(interval_ms)}}
  end

  @impl true
  def handle_info(:report, state) do
    safely_report()
    {:noreply, %{state | timer: schedule(state.interval_ms)}}
  end

  def handle_info(_message, state), do: {:noreply, state}

  # Disabled arms no timer at all rather than ticking into a no-op, so a switched-off report
  # costs a sleeping process and nothing else. Rescheduling goes through the same clause, which
  # is also what keeps a stray `:report` — a message from a test, or one left in the mailbox by
  # a config change — from arming a timer the configuration says should not exist.
  defp schedule(interval_ms) when is_integer(interval_ms),
    do: Process.send_after(self(), :report, interval_ms)

  defp schedule(_disabled), do: nil

  # A reporting process that dies takes its restart budget with it and eventually stops
  # reporting, and it would do so over a count — this module must never be the reason the node
  # loses a supervisor. `safely/1` already covers the counters; this covers the rest (a Logger
  # backend refusing the line, say), so the next tick still happens.
  defp safely_report do
    report()
  catch
    kind, reason ->
      Logger.warning("ops_report: skipped a report: #{Exception.format(kind, reason)}")
  end

  defp configured_interval do
    case Application.get_env(:termelix, :ops_report_interval_ms, @default_interval_ms) do
      ms when is_integer(ms) and ms > 0 -> ms
      # 0, `:disabled`, nil, or a typo. Anything that is not a usable interval switches the
      # report off rather than defaulting back on: a misconfigured value that keeps logging is
      # the harder failure to notice.
      _other -> :disabled
    end
  end

  # Detached sessions carry a `last_detached_at` timestamp; the guard runs inside the registry
  # so no session row is copied into this process. A value map without the key (a session
  # registered by an older build mid-deploy) fails the guard and is counted as attached, which
  # is the safe direction — the match spec never raises on it.
  defp count_detached(registry) do
    Registry.count_select(registry, [
      {{:_, :_, :"$1"}, [{:"/=", {:map_get, :last_detached_at, :"$1"}, nil}], [true]}
    ])
  end

  # One row per user that has ever opened a stream, holding the live count (rows stay at zero
  # after the last stream closes), so this stays a handful of integers however busy the node is.
  defp count_streams(table) do
    table
    |> :ets.select([{{:_, :"$1"}, [], [:"$1"]}])
    |> Enum.sum()
  end

  defp max_run_queue do
    case :erlang.statistics(:run_queue_lengths) do
      [] -> 0
      lengths -> Enum.max(lengths)
    end
  end

  defp subtract(total, part) when is_integer(total) and is_integer(part), do: total - part
  defp subtract(_total, _part), do: :unavailable

  defp value(:unavailable), do: "n/a"
  defp value(value), do: value

  # Errors, exits and throws alike: a count is never worth more than the report it is part of.
  defp safely(fun) do
    fun.()
  catch
    _kind, _reason -> :unavailable
  end
end
