defmodule Termelix.OpsReportTest do
  @moduledoc """
  The operator-facing contract of the per-minute report: the numbers are real, a counter that
  is not there degrades instead of raising (or, worse, reporting a confident zero), the tick
  writes exactly ONE line, and the disabled setting arms no timer at all.

  `async: false` because two of these move global state — the Logger level (test config prints
  warnings and above, and the report is an `:info`) and the real registries the node counts.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Termelix.OpsReport

  setup do
    previous = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: previous) end)
    :ok
  end

  # Registries of our own, so the counts asserted below are exact rather than "whatever the node
  # happens to be holding". `snapshot/1` exists for this and for the missing-source case.
  defp isolated_sources(context) do
    suffix = context.test |> to_string() |> String.replace(~r/\W/, "_")

    sources =
      for key <- [:terminal, :ssh_conns, :tunnels, :tmux_watchers] do
        name = Module.concat(__MODULE__, "#{key}_#{suffix}")
        start_supervised!({Registry, keys: :unique, name: name}, id: name)
        {key, name}
      end

    table = :"ops_report_streams_#{suffix}"
    :ets.new(table, [:named_table, :public, :set])

    Keyword.put(sources, :sse_table, table)
  end

  describe "snapshot/0" do
    test "reports every counter the operator asked for, as numbers" do
      snapshot = OpsReport.snapshot()

      for key <- [
            :terminal_sessions,
            :terminal_sessions_attached,
            :terminal_sessions_detached,
            :ssh_conns,
            :tunnels,
            :tmux_watchers,
            :sse_streams,
            :processes,
            :memory_mb,
            :run_queue_max
          ] do
        assert is_integer(snapshot[key]), "#{key} was #{inspect(snapshot[key])}"
        assert snapshot[key] >= 0
      end
    end

    test "the VM figures are the VM's own, not a guess" do
      snapshot = OpsReport.snapshot()

      # A test node runs hundreds of processes and holds tens of megabytes; a report that says
      # otherwise is reading the wrong thing.
      assert snapshot.processes > 1
      assert snapshot.memory_mb > 0
    end

    test "counts the live terminal registry, so a new session shows up" do
      before = OpsReport.snapshot().terminal_sessions

      {:ok, _} =
        Registry.register(Termelix.Terminal.Registry, "ops-report-live", %{
          last_detached_at: nil
        })

      assert OpsReport.snapshot().terminal_sessions == before + 1
    end
  end

  describe "snapshot/1" do
    setup context do
      %{sources: isolated_sources(context)}
    end

    test "counts each source separately", %{sources: sources} do
      {:ok, _} = Registry.register(sources[:tunnels], "tunnel-a", %{})
      {:ok, _} = Registry.register(sources[:ssh_conns], "conn-a", %{})
      {:ok, _} = Registry.register(sources[:ssh_conns], "conn-b", %{})
      :ets.insert(sources[:sse_table], [{"user-a", 2}, {"user-b", 3}])

      snapshot = OpsReport.snapshot(sources)

      assert snapshot.tunnels == 1
      assert snapshot.ssh_conns == 2
      assert snapshot.tmux_watchers == 0
      assert snapshot.sse_streams == 5
    end

    test "splits sessions by the registry value, not by asking them", %{sources: sources} do
      {:ok, _} = Registry.register(sources[:terminal], "attached", %{last_detached_at: nil})

      {:ok, _} =
        Registry.register(sources[:terminal], "detached", %{last_detached_at: 1_700_000_000})

      snapshot = OpsReport.snapshot(sources)

      assert snapshot.terminal_sessions == 2
      assert snapshot.terminal_sessions_attached == 1
      assert snapshot.terminal_sessions_detached == 1
    end

    test "a session value without the key counts as attached, never as an error", %{
      sources: sources
    } do
      # What a session registered by an older build looks like mid-deploy. The match spec guard
      # must fail on it rather than raise and take the whole count with it.
      {:ok, _} = Registry.register(sources[:terminal], "legacy", %{user_id: "u1"})

      snapshot = OpsReport.snapshot(sources)

      assert snapshot.terminal_sessions == 1
      assert snapshot.terminal_sessions_attached == 1
      assert snapshot.terminal_sessions_detached == 0
    end
  end

  describe "degradation" do
    test "an absent registry or table reports :unavailable instead of raising" do
      sources = [
        terminal: __MODULE__.NoSuchRegistry,
        ssh_conns: __MODULE__.NoSuchRegistry,
        tunnels: __MODULE__.NoSuchRegistry,
        tmux_watchers: __MODULE__.NoSuchRegistry,
        sse_table: :ops_report_no_such_table
      ]

      snapshot = OpsReport.snapshot(sources)

      assert snapshot.terminal_sessions == :unavailable
      assert snapshot.terminal_sessions_attached == :unavailable
      assert snapshot.terminal_sessions_detached == :unavailable
      assert snapshot.ssh_conns == :unavailable
      assert snapshot.tunnels == :unavailable
      assert snapshot.tmux_watchers == :unavailable
      assert snapshot.sse_streams == :unavailable

      # Zero is a claim about the node; `n/a` says the counter could not be read. The VM figures
      # are still there, which is the point of degrading rather than skipping the report.
      line = OpsReport.format(snapshot)
      assert line =~ "sessions=n/a"
      assert line =~ "sse_streams=n/a"
      assert line =~ ~r/procs=\d+/
    end
  end

  describe "the tick" do
    test "logs exactly one line, and it carries every field" do
      pid = start_supervised!({OpsReport, name: nil, interval_ms: :disabled})

      log =
        capture_log(fn ->
          send(pid, :report)
          # The report is written before the next message is handled, so this is enough to know
          # the line has been emitted — no sleeping on a timer.
          _ = :sys.get_state(pid)
        end)

      assert [line] = String.split(String.trim(log), "\n")
      assert line =~ "ops_report"

      for field <- ~w(sessions attached detached ssh_conns tunnels tmux_watchers
                      sse_streams procs mem_mb run_queue_max) do
        assert line =~ "#{field}="
      end
    end

    test "keeps reporting: a tick arms the next one" do
      pid = start_supervised!({OpsReport, name: nil, interval_ms: 60_000})

      capture_log(fn ->
        send(pid, :report)
        _ = :sys.get_state(pid)
      end)

      assert %{timer: timer} = :sys.get_state(pid)
      assert is_integer(Process.read_timer(timer))
    end

    test "a stray message neither crashes it nor arms a timer" do
      # Nothing sends this process anything, so an unexpected message means something in the
      # node is confused — and a reporting process is the last thing that should die of it.
      pid = start_supervised!({OpsReport, name: nil, interval_ms: :disabled})
      ref = Process.monitor(pid)

      send(pid, :something_else)

      assert %{timer: nil} = :sys.get_state(pid)
      refute_received {:DOWN, ^ref, :process, ^pid, _reason}
    end
  end

  describe "the interval setting" do
    test "0 and :disabled arm no timer at all" do
      for setting <- [0, :disabled, nil, "60000"] do
        Application.put_env(:termelix, :ops_report_interval_ms, setting)
        on_exit(fn -> Application.delete_env(:termelix, :ops_report_interval_ms) end)

        pid = start_supervised!({OpsReport, name: nil}, id: {:ops_report, setting})
        assert %{interval_ms: :disabled, timer: nil} = :sys.get_state(pid)
        stop_supervised!({:ops_report, setting})
      end
    end

    test "a positive interval is taken from app env" do
      Application.put_env(:termelix, :ops_report_interval_ms, 45_000)
      on_exit(fn -> Application.delete_env(:termelix, :ops_report_interval_ms) end)

      pid = start_supervised!({OpsReport, name: nil})

      assert %{interval_ms: 45_000, timer: timer} = :sys.get_state(pid)
      assert Process.read_timer(timer) <= 45_000
    end

    test "disabled means no line is ever written" do
      Application.put_env(:termelix, :ops_report_interval_ms, :disabled)
      on_exit(fn -> Application.delete_env(:termelix, :ops_report_interval_ms) end)

      log =
        capture_log(fn ->
          pid = start_supervised!({OpsReport, name: nil})
          _ = :sys.get_state(pid)
        end)

      refute log =~ "ops_report"
    end
  end
end
