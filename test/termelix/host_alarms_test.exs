defmodule Termelix.HostAlarmsTest do
  @moduledoc """
  Disk-full is the failure this module exists to make loud, so the tests are about the two
  ways it can stay quiet: an alarm for the data volume that produces nothing, and a flood of
  alarms for overlay layers that buries the one that matters.

  Every test drives a **private** `:gen_event` manager rather than the node-global
  `:alarm_handler`. The protocol is identical (`{:set_alarm, {id, description}}` /
  `{:clear_alarm, id}`) and the manager name is the only difference, so nothing is lost —
  while the suite neither depends on SASL running nor receives the real `disksup` alarms this
  machine's own mounts would raise. The one test that needs SASL's alarm-list semantics loads
  its handler module into that private manager; see `sasl_alarm_handler/0`.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Termelix.HostAlarms

  setup do
    # config/test.exs runs the logger at :warning; the CLEAR path and the startup line log at
    # :info, and the primary level drops those before any capture handler sees them.
    previous_level = Logger.level()
    Logger.configure(level: :info)
    on_exit(fn -> Logger.configure(level: previous_level) end)

    manager = :"alarm_manager_#{unique()}"

    start_supervised!(%{
      id: {:alarm_manager, manager},
      start: {:gen_event, :start_link, [{:local, manager}]}
    })

    attach_telemetry()

    %{manager: manager}
  end

  describe "alarms for the data volume" do
    @tag :tmp_dir
    test "a set alarm warns, reports and emits telemetry", ctx do
      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)

      # The mount `disksup` alarms on is the mount POINT, never the data directory itself, so
      # the match cannot be string equality. A parent directory is on the same device, which
      # is what makes it ours.
      mount = Path.dirname(ctx.tmp_dir)

      log = capture_log(fn -> set_alarm(ctx.manager, mount, pid) end)

      assert_received {:telemetry, %{count: 1},
                       %{kind: :disk_almost_full, state: :set, mount: ^mount}}

      assert log =~ "host alarm SET: disk_almost_full on #{mount}"
      assert log =~ "holds #{ctx.tmp_dir}"
    end

    @tag :tmp_dir
    test "clearing the same alarm logs at info and emits a clear event", ctx do
      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)
      mount = Path.dirname(ctx.tmp_dir)

      capture_log(fn -> set_alarm(ctx.manager, mount, pid) end)
      assert_received {:telemetry, _measurements, %{state: :set}}

      log = capture_log(fn -> clear_alarm(ctx.manager, mount, pid) end)

      assert_received {:telemetry, %{count: 1}, %{kind: :disk_almost_full, state: :clear}}
      assert log =~ "host alarm CLEAR: disk_almost_full on #{mount}"
      refute log =~ "host alarm SET"
    end
  end

  describe "filtering" do
    @tag :tmp_dir
    test "an alarm for another filesystem produces nothing", ctx do
      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)
      foreign = foreign_mount(ctx.tmp_dir)

      log = capture_log(fn -> set_alarm(ctx.manager, foreign, pid) end)

      refute_received {:telemetry, _measurements, _metadata}
      refute log =~ "host alarm SET"
    end

    @tag :tmp_dir
    test "an alarm for a mount point that cannot be stat'ed is not assumed to be ours", ctx do
      # What an overlay layer that has already gone away looks like from here. Falling back to
      # "report it anyway" would reproduce exactly the flood the device match prevents.
      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)

      log = capture_log(fn -> set_alarm(ctx.manager, "/gone-#{unique()}", pid) end)

      refute_received {:telemetry, _measurements, _metadata}
      refute log =~ "host alarm SET"
    end

    @tag :tmp_dir
    test "memory alarms are dropped, because memsup's numbers are the host's", ctx do
      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)

      log =
        capture_log(fn ->
          :gen_event.notify(ctx.manager, {:set_alarm, {:system_memory_high_watermark, []}})

          :gen_event.notify(
            ctx.manager,
            {:set_alarm, {{:process_memory_high_watermark, self()}, []}}
          )

          sync(ctx.manager, pid)
        end)

      refute_received {:telemetry, _measurements, _metadata}
      refute log =~ "host alarm"
    end

    test "a data dir that cannot be stat'ed reports every disk alarm, loudly", ctx do
      log =
        capture_log(fn ->
          pid = start_alarms(ctx.manager, data_dir: "/nonexistent-#{unique()}/data")
          set_alarm(ctx.manager, "/some/other/mount", pid)
        end)

      assert log =~ "cannot stat"
      assert log =~ "host alarm SET: disk_almost_full on /some/other/mount"
      assert_received {:telemetry, %{count: 1}, %{state: :set, mount: "/some/other/mount"}}
    end
  end

  describe "living with a shared, global alarm manager" do
    @tag :tmp_dir
    test "a handler installed before us survives our whole lifecycle", ctx do
      # Stands in for SASL's `:alarm_handler` — the handler a `swap_handler/3` takeover would
      # have evicted, leaving this module to reproduce it. Our own forwarding handler is used
      # as the stand-in because it also shows that delivery to it CONTINUES after we leave,
      # which is the half of "we add rather than swap" that a handler list cannot show.
      :ok = :gen_event.add_handler(ctx.manager, {HostAlarms.Handler, :prior}, self())

      pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)
      assert {HostAlarms.Handler, pid} in :gen_event.which_handlers(ctx.manager)
      assert {HostAlarms.Handler, :prior} in :gen_event.which_handlers(ctx.manager)

      capture_log(fn -> set_alarm(ctx.manager, Path.dirname(ctx.tmp_dir), pid) end)
      assert_received {:host_alarm, :set, {:disk_almost_full, _mount}}
      assert_received {:telemetry, _measurements, %{state: :set}}

      stop_supervised!(HostAlarms)

      # Ours removed in terminate/2, theirs untouched — and still being delivered to.
      assert :gen_event.which_handlers(ctx.manager) == [{HostAlarms.Handler, :prior}]

      :gen_event.notify(ctx.manager, {:set_alarm, {{:disk_almost_full, ~c"/late"}, []}})
      _ = :gen_event.which_handlers(ctx.manager)

      assert_received {:host_alarm, :set, {:disk_almost_full, ~c"/late"}}
      refute_received {:telemetry, _measurements, _metadata}
    end

    @tag :tmp_dir
    test "an alarm already set when we attach is reported anyway", ctx do
      # The volume that was full before the node booted. `disksup` raises such an alarm once,
      # a second before this module exists, and never again while it stays set.
      :ok = :gen_event.add_handler(ctx.manager, sasl_alarm_handler(), [])
      mount = Path.dirname(ctx.tmp_dir)

      capture_log(fn ->
        :gen_event.notify(
          ctx.manager,
          {:set_alarm, {{:disk_almost_full, to_charlist(mount)}, []}}
        )

        _ = :gen_event.which_handlers(ctx.manager)
      end)

      log =
        capture_log(fn ->
          pid = start_alarms(ctx.manager, data_dir: ctx.tmp_dir)
          _ = :sys.get_state(pid)
        end)

      assert_received {:telemetry, %{count: 1}, %{state: :set, mount: ^mount}}
      assert log =~ "host alarm SET: disk_almost_full on #{mount}"
    end

    @tag :tmp_dir
    test "losing the handler stops the process so the supervisor reattaches it", ctx do
      # Started outside `start_supervised!` on purpose: this asserts the exit itself, and an
      # ExUnit-supervised child would be restarted underneath the assertion.
      {:ok, pid} =
        HostAlarms.start_link(
          name: :"host_alarms_#{unique()}",
          manager: ctx.manager,
          data_dir: ctx.tmp_dir,
          configure_os_mon?: false
        )

      ref = Process.monitor(pid)

      capture_log(fn ->
        :gen_event.delete_handler(ctx.manager, {HostAlarms.Handler, pid}, :evicted)
        assert_receive {:DOWN, ^ref, :process, ^pid, :normal}
      end)

      assert :gen_event.which_handlers(ctx.manager) == []
    end

    @tag :tmp_dir
    test "an absent alarm manager degrades to a warning, not a crash", ctx do
      log =
        capture_log(fn ->
          pid = start_alarms(:"no_such_alarm_handler_#{unique()}", data_dir: ctx.tmp_dir)
          refute :sys.get_state(pid).attached?
        end)

      assert log =~ "could not attach"
      assert log =~ "will NOT be reported"
    end

    @tag :tmp_dir
    test "a manager that never answers add_sup_handler does not block start_link/1", ctx do
      # `:gen_event.add_sup_handler/3` is a `gen` call with an `:infinity` timeout — a stalled
      # shared alarm manager would wedge whatever runs it. A raw, unresponsive process stands
      # in for that stall without needing a real hung `:gen_event` manager.
      stub = spawn(fn -> Process.sleep(:infinity) end)
      on_exit(fn -> Process.exit(stub, :kill) end)

      # Run through a `Task` rather than calling `start_link/1` directly: if the fix regresses
      # and `attach/1` moves back into `init/1`, this proves it by timing out here instead of
      # hanging the whole test (and the suite) on a `GenServer.start_link/3` that never
      # returns.
      task =
        Task.async(fn ->
          HostAlarms.start_link(
            name: :"host_alarms_#{unique()}",
            manager: stub,
            data_dir: ctx.tmp_dir,
            configure_os_mon?: false
          )
        end)

      case Task.yield(task, 1_000) do
        {:ok, {:ok, pid}} ->
          on_exit(fn -> if Process.alive?(pid), do: Process.exit(pid, :kill) end)

        other ->
          Task.shutdown(task, :brutal_kill)
          flunk("start_link/1 did not return within 1s (got #{inspect(other)})")
      end
    end
  end

  @tag :tmp_dir
  test "configuring :os_mon survives it not running, and pins the 85% threshold", ctx do
    on_exit(fn ->
      Application.delete_env(:os_mon, :disk_almost_full_threshold)
      Application.delete_env(:os_mon, :disk_space_check_interval)
    end)

    log =
      capture_log(fn ->
        pid =
          start_supervised!(
            {HostAlarms,
             name: :"host_alarms_#{unique()}",
             manager: ctx.manager,
             data_dir: ctx.tmp_dir,
             configure_os_mon?: true}
          )

        assert :sys.get_state(pid).attached?
      end)

    assert Application.get_env(:os_mon, :disk_almost_full_threshold) == 0.85
    assert Application.get_env(:os_mon, :disk_space_check_interval) == 5
    # Whether :os_mon happens to be running in this VM decides which branch ran; both are
    # non-fatal, and that is the whole claim.
    refute log =~ "** (exit)"
  end

  # -- helpers ---------------------------------------------------------------------------

  defp start_alarms(manager, opts) do
    start_supervised!(
      {HostAlarms,
       Keyword.merge(
         [name: :"host_alarms_#{unique()}", manager: manager, configure_os_mon?: false],
         opts
       )}
    )
  end

  defp set_alarm(manager, mount, pid) do
    :gen_event.notify(manager, {:set_alarm, {{:disk_almost_full, to_charlist(mount)}, []}})
    sync(manager, pid)
  end

  defp clear_alarm(manager, mount, pid) do
    :gen_event.notify(manager, {:clear_alarm, {:disk_almost_full, to_charlist(mount)}})
    sync(manager, pid)
  end

  # `notify/2` is a cast into the manager, which then casts into the GenServer. One sync call
  # against each drains both hops, so `refute_received` means "did not happen" rather than
  # "has not happened yet".
  defp sync(manager, pid) do
    _ = :gen_event.which_handlers(manager)
    _ = :sys.get_state(pid)
    :ok
  end

  defp attach_telemetry do
    handler = "host-alarms-#{unique()}"
    test = self()

    :telemetry.attach(
      handler,
      [:termelix, :host, :alarm],
      fn _event, measurements, metadata, _config ->
        send(test, {:telemetry, measurements, metadata})
      end,
      nil
    )

    on_exit(fn -> :telemetry.detach(handler) end)
  end

  # A real second filesystem, because the point of the filter is that it distinguishes
  # devices rather than strings. Every environment this runs in has one: /dev is devfs on
  # macOS and devtmpfs in the debian image.
  defp foreign_mount(path) do
    device = device_id(path)
    candidates = ["/dev", "/proc", "/sys", "/run", "/System/Volumes/Data"]

    found =
      Enum.find(candidates, fn candidate ->
        case device_id(candidate) do
          nil -> false
          other -> other != device
        end
      end)

    assert found, "no filesystem other than #{path}'s among #{inspect(candidates)}"
    found
  end

  defp device_id(path) do
    case File.stat(path) do
      {:ok, stat} -> {stat.major_device, stat.minor_device}
      {:error, _reason} -> nil
    end
  end

  # SASL's real alarm handler — the one that answers `:get_alarms`, which is what the replay
  # reads. The suite never starts `:sasl`, and Elixir prunes the code path to the applications
  # this project depends on, so its ebin has to be put back before the module can be loaded.
  defp sasl_alarm_handler do
    [ebin] =
      Path.wildcard(Path.join([List.to_string(:code.root_dir()), "lib", "sasl-*", "ebin"]))

    Code.prepend_path(ebin)
    {:module, module} = Code.ensure_loaded(:alarm_handler)
    module
  end

  defp unique, do: System.unique_integer([:positive])
end
