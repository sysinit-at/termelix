defmodule Termelix.HostAlarms.Handler do
  @moduledoc """
  The `:gen_event` handler `Termelix.HostAlarms` installs on the `:alarm_handler` manager.
  It forwards and does nothing else.

  Handler callbacks run *inside* the alarm manager process — the one SASL's default handler
  and every alarm producer in the node share. Anything slow or crashy here (a `File.stat`, a
  Sentry HTTP call) stalls or removes alarm delivery for everyone, so the work happens in the
  owning GenServer and this module only relays the message.
  """
  @behaviour :gen_event

  @impl true
  def init(owner) when is_pid(owner), do: {:ok, owner}

  # `:alarm_handler.set_alarm/1` notifies `{:set_alarm, {alarm_id, description}}` and
  # `clear_alarm/1` notifies `{:clear_alarm, alarm_id}` — the bare id, without a description.
  @impl true
  def handle_event({:set_alarm, {alarm_id, _description}}, owner) do
    send(owner, {:host_alarm, :set, alarm_id})
    {:ok, owner}
  end

  def handle_event({:clear_alarm, alarm_id}, owner) do
    send(owner, {:host_alarm, :clear, alarm_id})
    {:ok, owner}
  end

  def handle_event(_other, owner), do: {:ok, owner}

  @impl true
  def handle_call(_request, owner), do: {:ok, :ok, owner}

  @impl true
  def handle_info(_message, owner), do: {:ok, owner}

  @impl true
  def terminate(_reason, _owner), do: :ok
end

defmodule Termelix.HostAlarms do
  @moduledoc """
  Watches the filesystem that holds `DATA_DIR` and turns OTP's disk alarms into a log line, a
  Sentry message and a `[:termelix, :host, :alarm]` telemetry event.

  Disk-full is this deployment's most probable silent death, and nothing observed it. One
  docker volume holds the SQLite database — whose writes all open `:immediate` transactions,
  so every one of them starts failing the moment the filesystem is full — the session
  recordings the Recorder appends to continuously, and `terminal_bindings`. There is no
  earlier symptom: the first thing an operator sees is every write erroring at once.

  `Termelix.SystemMonitor` is this module's sibling on the other axis: it owns
  `:erlang.system_monitor/2` and reports VM pathology (long GC, large heap, long schedule).
  That facility is untouched here.

  ## Taking over a global facility

  `:alarm_handler` is a node-global `:gen_event` manager that SASL starts and `:os_mon`'s
  `disksup`/`memsup` publish into. The two documented ways to observe it are
  `:gen_event.swap_handler/3`, which EVICTS SASL's default handler and makes this module
  responsible for reproducing everything it did, and adding a handler alongside it. We add:
  the default handler keeps its alarm list, so `:alarm_handler.get_alarms/0` and anything
  else reading it keeps working, and the only thing to restore on the way out is the removal
  of our own handler. `add_sup_handler/3` ties the handler to this process, so a crash here
  cannot leave a handler behind forwarding to a dead pid. Alarms that were already set when we
  attach are read back from that default handler and replayed once — see `replay_existing/1`
  for why a volume that boots full is otherwise never reported.

  ## Only the data volume

  `disksup` alarms on every filesystem it can see. Inside a container that is every overlay
  layer plus the bind-mounted `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf` — dozens
  of alarms, none of them about the volume the database is on. Alarms are matched against
  `DATA_DIR`'s **device**, not against mount-point strings; see `ours?/2`.

  ## Everything here is best-effort

  Observability must never be the reason the app is down. `:os_mon` absent, `:alarm_handler`
  absent, `DATA_DIR` unstattable — each degrades to a warning and a process that is still
  running.
  """
  use GenServer

  require Logger

  alias Termelix.HostAlarms.Handler

  # 85% leaves room to notice and act: SQLite's WAL, a `-wal` checkpoint and the recording
  # currently being written all need space *after* the alarm fires, and an operator needs
  # minutes, not seconds. In minutes, because that is the unit `disksup` counts in — the OTP
  # default of 30 minutes is three quarters of an hour of writing into a full volume.
  @disk_threshold 0.85
  # `disksup:set_check_interval/1` records the new value and leaves the timer already armed
  # alone, so it governs the check after the next one: the first re-check of a freshly started
  # node still lands on whatever `:os_mon` began with, up to its 30-minute default. That used to
  # mean a volume already over the threshold at boot went unreported for half an hour; it no
  # longer does, because `replay_existing/1` reports what was already set the moment we attach.
  # What the interval is worth is every check after the first.
  @check_interval_minutes 5

  @doc false
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @impl true
  def init(opts) do
    # Without trapping, a supervisor shutdown kills this process outright and `terminate/2`
    # never removes the handler — the same reason `Termelix.SystemMonitor` traps.
    Process.flag(:trap_exit, true)

    configure_os_mon(Keyword.get(opts, :configure_os_mon?, true))

    state = %{
      manager: Keyword.get(opts, :manager, :alarm_handler),
      handler: {Handler, self()},
      data_dir: Keyword.get_lazy(opts, :data_dir, &data_dir/0),
      # Mount point and device of the data volume, both nil until resolved; see `resolve/1`.
      mount: nil,
      device: nil,
      attached?: false
    }

    {:ok, resolve(state), {:continue, :attach}}
  end

  @impl true
  def handle_continue(:attach, state) do
    # Not in `init/1`: `add_sup_handler/3` is a synchronous `:gen_event` call into a manager
    # the whole node shares (an `:infinity` call — see `attach/1`), and a stalled manager
    # would otherwise wedge this child's own startup and, with it, every sibling behind it in
    # the supervisor's start sequence. Replay happens right after, in the same continuation,
    # keeping the ordering `replay_existing/1` documents (attach, then report what was
    # already set) without a second round-trip through the child's mailbox.
    state = attach(state)
    replay_existing(state)
    {:noreply, state}
  end

  @impl true
  def handle_info({:host_alarm, action, alarm_id}, state) do
    safely_report(action, alarm_id, state)
    {:noreply, state}
  end

  # `add_sup_handler/3` sends this when the manager stops or the handler is removed by anyone
  # but us. Stopping normally rather than staying half-alive: the supervisor restarts us, and
  # `init/1` either re-attaches (a manager that merely restarted) or degrades and keeps
  # running (a manager that is gone for good). One restart either way — never a crash loop.
  def handle_info({:gen_event_EXIT, handler, reason}, %{handler: handler} = state) do
    Logger.warning(
      "Termelix.HostAlarms lost its alarm handler (#{inspect(reason)}) — reattaching"
    )

    {:stop, :normal, %{state | attached?: false}}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    # Leave the manager as we found it: our handler gone, SASL's default one — which we never
    # touched — still holding the alarm list. `add_sup_handler/3` would also remove ours once
    # it noticed we died, but that is asynchronous and only covers the paths where we died.
    :gen_event.delete_handler(state.manager, state.handler, :shutdown)
    :ok
  rescue
    _error -> :ok
  catch
    :exit, _reason -> :ok
  end

  # -- attaching ------------------------------------------------------------------------

  defp attach(state) do
    case add_sup_handler(state) do
      :ok ->
        %{state | attached?: true}

      other ->
        Logger.warning(
          "Termelix.HostAlarms could not attach to #{inspect(state.manager)} " <>
            "(#{inspect(other)}) — a filling data volume will NOT be reported"
        )

        state
    end
  end

  # `:alarm_handler` only exists once SASL is running, which for us means `:os_mon` pulled it
  # in. Absent it, the call exits with `:noproc` rather than returning an error.
  defp add_sup_handler(state) do
    :gen_event.add_sup_handler(state.manager, state.handler, self())
  rescue
    error -> {:error, error}
  catch
    :exit, reason -> {:error, reason}
  end

  # `disksup` sets an alarm once and leaves it set — it is not re-raised on later checks while
  # it stays set. A volume that is ALREADY over the threshold when the node boots therefore
  # alarms in the second before this handler exists, and would never be reported: precisely the
  # case where an operator restarts the app hoping it helps. So the alarms SASL's default
  # handler is already holding are replayed as if they had just arrived. Reporting one twice
  # (an alarm racing this replay) is a far better outcome than the silence.
  defp replay_existing(%{attached?: false}), do: :ok

  defp replay_existing(state) do
    Enum.each(existing_alarms(state), fn
      {alarm_id, _description} -> safely_report(:set, alarm_id, state)
      _other -> :ok
    end)
  end

  # Answered by the default handler, under its own handler id. It is absent in exactly the
  # setups where nothing was recording alarms anyway, and `:gen_event.call/3` then returns
  # `{:error, :bad_module}` rather than a list.
  defp existing_alarms(state) do
    case :gen_event.call(state.manager, :alarm_handler, :get_alarms) do
      alarms when is_list(alarms) -> alarms
      _other -> []
    end
  rescue
    _error -> []
  catch
    :exit, _reason -> []
  end

  # -- reporting ------------------------------------------------------------------------

  # The reporting path is wrapped as a whole, not just where a failure is expected: an alarm
  # arrives exactly when the node is unhealthy, and a crash here would restart this process on
  # every alarm until the runtime supervisor gave up on the whole tree. Observability is never
  # allowed to be the reason the app is down.
  defp safely_report(action, alarm_id, state) do
    report(action, alarm_id, state)
  rescue
    error -> log_report_failure(alarm_id, error)
  catch
    kind, reason -> log_report_failure(alarm_id, {kind, reason})
  end

  defp log_report_failure(alarm_id, cause),
    do:
      Logger.warning(
        "Termelix.HostAlarms: reporting #{inspect(alarm_id)} failed: #{inspect(cause)}"
      )

  defp report(action, {:disk_almost_full, mount}, state) do
    mount = to_string(mount)

    if ours?(mount, state) do
      announce(action, mount, state)
    else
      Logger.debug("Termelix.HostAlarms: ignoring #{action} for #{mount} (not the data volume)")
    end
  end

  # Everything else, memsup's `:system_memory_high_watermark` and
  # `{:process_memory_high_watermark, pid}` above all. memsup reads the HOST's
  # `/proc/meminfo`, which in a container is the machine's memory and not the cgroup limit
  # this process is actually bounded by, so its watermark alarm is a statement about a
  # machine we do not run on. `configure_os_mon/1` silences it at the source; this clause is
  # the second line of defence if anything ever re-enables it. A memory alarm that lies is
  # worse than no memory alarm.
  defp report(_action, _alarm_id, _state), do: :ok

  defp announce(action, mount, state) do
    summary = "disk_almost_full on #{mount}"
    usage = usage_detail(mount)

    log(action, "#{summary}#{usage} — holds #{state.data_dir}")

    :telemetry.execute([:termelix, :host, :alarm], %{count: 1}, %{
      kind: :disk_almost_full,
      state: action,
      mount: mount
    })

    capture(action, summary, usage, mount, state)
  end

  defp log(:set, detail), do: Logger.warning("host alarm SET: #{detail}")
  defp log(:clear, detail), do: Logger.info("host alarm CLEAR: #{detail}")

  # Sentry is a no-op without a DSN and is additionally gated on the operator's opt-in
  # (`Termelix.ErrorReporting.before_send/1`), so this costs nothing when either is off.
  # Wrapped anyway: a filling volume is exactly when the reporting path is most likely to
  # fail, and it must not take the log line and the telemetry event down with it.
  #
  # The message deliberately excludes the percentage — it is the grouping key on Sentry's
  # side, and one issue per percent point is one issue per percent point of noise.
  defp capture(action, message, usage, mount, state) do
    Sentry.capture_message(message,
      level: if(action == :set, do: :warning, else: :info),
      fingerprint: ["host-alarm", "disk_almost_full", mount],
      extra: %{
        alarm: "disk_almost_full",
        action: to_string(action),
        mount: mount,
        data_dir: state.data_dir,
        usage: String.trim(usage)
      }
    )

    :ok
  rescue
    error -> Logger.debug("Termelix.HostAlarms: Sentry capture failed: #{inspect(error)}")
  catch
    kind, reason ->
      Logger.debug("Termelix.HostAlarms: Sentry capture failed: #{inspect({kind, reason})}")
  end

  # -- which filesystem is ours -----------------------------------------------------------

  # Matching `disksup`'s mount-point strings is a trap: it reports whatever `df` printed,
  # which may be a different spelling of the same filesystem (`/var` vs `/private/var`), and
  # `"/"` is a prefix of every path so a naive prefix test makes every alarm ours. Compare
  # the filesystem instead — an alarm belongs to us when the alarmed mount point sits on the
  # same device as `DATA_DIR`. Bind mounts of one filesystem share a device and therefore
  # match, which is correct: they fill together.
  defp ours?(_mount, %{device: nil}), do: true

  defp ours?(mount, state) do
    case device_id(mount) do
      # A mount point we cannot stat is usually one that has already gone away; fall back to
      # the string we resolved at startup rather than assuming it is ours.
      nil -> mount == state.mount
      device -> device == state.device
    end
  end

  defp resolve(state) do
    case device_id(state.data_dir) do
      nil ->
        # Reporting every disk alarm is noisy; reporting none is the silent death this module
        # exists to prevent. Noise wins, and says so.
        Logger.warning(
          "Termelix.HostAlarms cannot stat #{state.data_dir} — every disk alarm will be " <>
            "reported, including ones for unrelated filesystems"
        )

        state

      device ->
        mount = mount_point(Path.expand(state.data_dir), device)
        Logger.info("Termelix.HostAlarms watching #{mount} (holds #{state.data_dir})")
        %{state | mount: mount, device: device}
    end
  end

  # Climb towards the root while the device number stays the same: the first parent on a
  # DIFFERENT device is already across the mount, so the last path that matched is the mount
  # point. No `df` to shell out to and no output format to parse — this is the same `st_dev`
  # the kernel mounts on.
  defp mount_point(path, device) do
    parent = Path.dirname(path)

    cond do
      parent == path -> path
      device_id(parent) == device -> mount_point(parent, device)
      true -> path
    end
  end

  defp device_id(path) do
    case File.stat(path) do
      {:ok, %File.Stat{major_device: major, minor_device: minor}} -> {major, minor}
      {:error, _reason} -> nil
    end
  end

  # -- os_mon ----------------------------------------------------------------------------

  defp configure_os_mon(false), do: :ok

  defp configure_os_mon(true) do
    # `:os_mon` is an `extra_applications` entry, so it is already running by the time this
    # child starts and has read its app env. The env is set anyway — for a later `:os_mon`
    # restart, and so the threshold is discoverable from `Application.get_env/2` — while the
    # setters below are what actually moves the live values.
    Application.put_env(:os_mon, :disk_almost_full_threshold, @disk_threshold)
    Application.put_env(:os_mon, :disk_space_check_interval, @check_interval_minutes)

    os_mon(:disksup, :set_almost_full_threshold, [@disk_threshold])
    os_mon(:disksup, :set_check_interval, [@check_interval_minutes])

    # Muting memsup rather than reading it — see `report/3` for why its numbers are a lie in
    # a container. `start_memsup: false` would be cleaner but has to be set before `:os_mon`
    # boots, i.e. in config this module does not own; a watermark of 1.0 can never be
    # exceeded, which gets the same silence from here.
    os_mon(:memsup, :set_sysmem_high_watermark, [1.0])
    os_mon(:memsup, :set_procmem_high_watermark, [1.0])
  end

  # Called through `apply/3` on purpose: `:os_mon` is an OTP application the release may not
  # include, and a static remote call would make this module fail to compile — and, worse,
  # fail to load — where it should merely degrade.
  defp os_mon(module, function, args) do
    apply(module, function, args)
    :ok
  rescue
    error ->
      Logger.warning(
        "Termelix.HostAlarms: :os_mon unavailable (#{inspect(error)}) — running degraded, " <>
          "disk alarms are whatever the defaults produce"
      )
  catch
    :exit, reason ->
      Logger.warning(
        "Termelix.HostAlarms: :os_mon not started (#{inspect(reason)}) — running degraded, " <>
          "disk alarms are whatever the defaults produce"
      )
  end

  # Best-effort colour for the log line: `disksup` keeps the last percentage it measured per
  # mount point, and "85%" versus "99%" is the difference between an errand and an incident.
  defp usage_detail(mount) do
    wanted = String.to_charlist(mount)

    Enum.find_value(disk_data(), "", fn
      {^wanted, _kbytes, percent} -> " (#{percent}% used)"
      _other -> nil
    end)
  end

  defp disk_data do
    apply(:disksup, :get_disk_data, [])
  rescue
    _error -> []
  catch
    :exit, _reason -> []
  end

  defp data_dir,
    do: Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "data"
end
