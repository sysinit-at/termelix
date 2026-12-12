defmodule Termelix.Tmux.ControlMode do
  @moduledoc """
  One persistent tmux control-mode channel per watched host, so structural change is *pushed*
  instead of discovered on the next poll.

  ## What this is and is not

  `Termelix.Tmux.Watcher` samples: every tick it runs one combined script over a pooled SSH
  connection and gets sessions, windows, panes, a `ps` CPU snapshot and a `capture-pane` tail.
  The CPU sample and the screen tail are the two inputs `Termelix.Tmux.Activity` needs and
  **tmux cannot push either of them**, so control mode cannot replace the poll.

  What it can do is tell us the instant the *shape* of the host changed — a session created, a
  window or pane appearing or going away. Those are the events behind "an agent opened a new
  pane" and "the pane finished and closed", and without a push they are found somewhere inside
  the idle interval, up to 30 seconds late. So this process is a **signal**, not a sampler: it
  turns a structural notification into an immediate `Watcher.poll_now/2`.

  Which notifications actually arrive is narrower than the tmux manual suggests, and was
  measured rather than assumed (tmux 3.7b): a control client attached to a session of its OWN
  is **not** sent `%window-add` / `%window-close` for another session's windows. What it is
  sent for those sessions is `%sessions-changed`, `%unlinked-window-add`,
  `%unlinked-window-close`, `%session-window-changed` and `%window-pane-changed` — enough to
  know the shape moved, never enough to say how. That is all this process needs, because every
  one of them collapses into the same "poll now".

  Classification latency for an EXISTING pane (`:awaiting_input`) is unchanged. Saying so
  plainly matters, because that is the latency the product promise actually rests on.

  ## Attaching to its own session is the whole safety argument

  A control client is an attached client, and an attached client is an input to how tmux sizes
  the session it is attached to. Exactly which input depends on the version and on
  `window-size` / `aggressive-resize` — 3.x defaults to `latest`, `smallest` and older tmux
  size to the smallest attached client — so there is no single sizing rule worth writing down
  here, and betting the safety argument on one would mean re-checking it against every tmux a
  user might be running. We do not have to: this client only ever attaches to a session it
  creates for itself, so a monitored session never has us as a client at all and no sizing
  rule of any version or option can reach it.

  That costs nothing, measured against tmux 3.7b: a client attached to a session of its OWN is
  still told when other sessions change shape (the notifications listed above), while
  `%output` stays scoped to the client's own session. So the trade lands twice over:

    * the user's sessions are never attached, so nothing we do can resize them;
    * no byte of the user's terminal output crosses this channel — the only `%output` we could
      receive is from our own idle pane.

  ## The monitor session cleans itself up

  The session is created with `destroy-unattached on`, so when this channel dies — process
  crash, network drop, redeploy — tmux destroys the monitor session itself. A monitoring tool
  that leaves state behind on someone's production host when it falls over is a worse problem
  than the latency it was solving. It also runs `sleep`, not a shell: there is no interactive
  process to inherit a signal or hold a working directory.

  `Termelix.Tmux.overview/2` filters the monitor session out of what it reports, so it never
  appears in the UI.

  ## Opt-in

  Off unless `tmux_control_mode_enabled` says otherwise. It holds an extra SSH channel per
  watched host for the life of the watcher and creates a (self-destroying) session on the
  remote; that is a footprint an operator should choose, not inherit from an upgrade. With it
  off, the watcher polls exactly as it always has.
  """

  use GenServer, restart: :temporary

  require Logger

  alias Termelix.Hosts
  alias Termelix.SSH.Pool
  alias Termelix.Tmux

  @registry Termelix.Tmux.ControlRegistry
  @supervisor Termelix.Tmux.ControlSupervisor

  # Opening the SSH channel and issuing the control-mode command. A monitor that cannot start
  # is a host that keeps being polled, so this only has to be long enough for a healthy host on
  # a slow link — a channel that has not opened in 15 s is not one worth waiting on.
  @channel_timeout 15_000

  # Ceiling on the trailing partial line carried in `state.buffer`. Control-mode lines are
  # short protocol notifications (`%window-add @3`, `%sessions-changed`) — nothing legitimate
  # approaches this. A compromised or misbehaving host that writes bytes with no newline would
  # otherwise grow this GenServer's heap without bound, the same class of problem
  # `Termelix.SSH.Exec`'s `:max_output_bytes` guards against.
  @max_buffer_bytes 64 * 1024

  # Structural notifications: the shape of the host changed and the next sample will differ.
  # `%output` is deliberately absent — see the moduledoc; we could only ever receive our own.
  # Renames are deliberately NOT here. tmux ships `automatic-rename on`, which renames a window
  # after every foreground command — so `%window-renamed` fires on `ls`, on `cd`, on each step
  # of a build. Treating it as a shape change would turn "somebody is typing" into one SSH
  # overview per command, which is the opposite of what holding this channel is for. A rename
  # also changes no shape: the next scheduled poll picks the new name up.
  @structural ~w(
    %sessions-changed
    %session-changed
    %session-window-changed
    %window-add
    %window-close
    %window-pane-changed
    %unlinked-window-add
    %unlinked-window-close
    %layout-change
    %pane-mode-changed
  )

  @doc "Whether control mode is enabled for this instance (default off)."
  @spec enabled?() :: boolean()
  def enabled? do
    case Application.get_env(:termelix, :tmux_control_mode_enabled) do
      value when value in [true, "true"] -> true
      value when value in [false, "false"] -> false
      _ -> Termelix.Settings.get_value("tmux_control_mode_enabled") == "true"
    end
  rescue
    # Settings unreadable (boot ordering, Repo restart) is not a reason to fail a watcher tick.
    _error -> false
  end

  @doc """
  Start the control channel for `host_id` owned by `user_id`, notifying `notify` on change.

  Idempotent. Returns `{:error, :disabled}` when the feature is off, so a caller can treat
  "not enabled" and "could not start" the same way: keep polling.
  """
  @spec ensure_started(String.t(), integer(), pid()) :: {:ok, pid()} | {:error, term()}
  def ensure_started(user_id, host_id, notify \\ self()) do
    cond do
      not enabled?() ->
        {:error, :disabled}

      pid = whereis(user_id, host_id) ->
        {:ok, pid}

      true ->
        spec = {__MODULE__, {user_id, host_id, notify}}

        case DynamicSupervisor.start_child(@supervisor, spec) do
          {:ok, pid} -> {:ok, pid}
          {:error, {:already_started, pid}} -> {:ok, pid}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  @doc "The running control channel for this (user, host), or nil."
  @spec whereis(String.t(), integer()) :: pid() | nil
  def whereis(user_id, host_id) do
    case Registry.lookup(@registry, {user_id, host_id}) do
      [{pid, _}] -> pid
      _ -> nil
    end
  end

  @doc "Stop the control channel. Idempotent."
  @spec stop(String.t(), integer()) :: :ok
  def stop(user_id, host_id) do
    case whereis(user_id, host_id) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 5_000)
    end
  catch
    :exit, _ -> :ok
  end

  @doc false
  def start_link({user_id, host_id, notify}) do
    GenServer.start_link(__MODULE__, {user_id, host_id, notify},
      name: {:via, Registry, {@registry, {user_id, host_id}, %{user_id: user_id}}}
    )
  end

  # --- server -----------------------------------------------------------------

  @impl true
  def init({user_id, host_id, notify}) do
    # Monitor the watcher rather than relying on it to stop us.
    #
    # This channel exists only to feed that process, and it holds an SSH channel plus a session
    # on the remote host — so "the watcher is gone" must mean "this is gone", by every route the
    # watcher can die. Its `terminate/2` covers only the polite ones: the unwatchable-host path
    # ends in `Process.exit(self(), :normal)`, which kills a non-trapping GenServer outright
    # without running any callback, and a supervisor shutdown can be brutal. A monitor has no
    # such gaps, and it is the same discipline the socket/session pair already uses.
    Process.monitor(notify)

    # The SSH dial belongs after init/1 returns: it can take the full connect budget, and every
    # sibling this DynamicSupervisor starts would queue behind it.
    {:ok,
     %{
       user_id: user_id,
       host_id: host_id,
       notify: notify,
       conn: nil,
       chan: nil,
       conn_monitor: nil,
       # Partial trailing line carried between :ssh_cm data chunks. tmux's protocol is
       # line-oriented and a TCP read has no idea about that.
       buffer: "",
       notified: 0
     }, {:continue, :connect}}
  end

  @impl true
  def handle_continue(:connect, state) do
    case connect(state) do
      {:ok, conn, chan} ->
        Logger.debug("tmux control mode attached for host #{state.host_id}")

        # The pooled conn is a whole separate process from this one and from the watcher we
        # monitor above — its own crash, or a revocation that tears it down, sends neither of
        # them a message. Without this, that conn dying leaves this GenServer sitting on a dead
        # `conn`/`chan` pair forever: no more `:ssh_cm` messages ever arrive (they came from the
        # conn's own handler), so nothing here notices and the watcher it feeds silently stops
        # getting pushes. `Termelix.SSH.Client` monitors its conn for the identical reason.
        {:noreply, %{state | conn: conn, chan: chan, conn_monitor: Process.monitor(conn)}}

      {:error, reason} ->
        # Not an error worth restarting for: the watcher keeps polling, which is the whole
        # fallback. Saying so at debug keeps a fleet of tmux-less hosts from filling the log.
        Logger.debug(
          "tmux control mode unavailable for host #{state.host_id}: #{inspect(reason)}"
        )

        {:stop, :normal, state}
    end
  end

  @impl true
  def handle_info({:ssh_cm, conn, {:data, chan, 0, data}}, %{chan: chan} = state) do
    # The window must be replenished or the remote stops sending after one window's worth.
    :ssh_connection.adjust_window(conn, chan, byte_size(data))

    case consume(state, data) do
      {:ok, state} ->
        {:noreply, state}

      {:stop, reason, state} ->
        Logger.warning(
          "tmux control mode buffer exceeded #{@max_buffer_bytes} bytes for host " <>
            "#{state.host_id} with no newline; stopping (#{inspect(reason)})"
        )

        {:stop, reason, state}
    end
  end

  # stderr from the remote tmux (a version too old for control mode, a missing binary).
  def handle_info({:ssh_cm, conn, {:data, chan, 1, data}}, %{chan: chan} = state) do
    :ssh_connection.adjust_window(conn, chan, byte_size(data))
    Logger.debug("tmux control mode stderr (host #{state.host_id}): #{inspect(data)}")
    {:noreply, state}
  end

  def handle_info({:ssh_cm, _conn, {:closed, chan}}, %{chan: chan} = state) do
    {:stop, :normal, state}
  end

  def handle_info({:ssh_cm, _conn, {:eof, chan}}, %{chan: chan} = state) do
    {:stop, :normal, state}
  end

  def handle_info({:ssh_cm, _conn, {:exit_status, chan, _status}}, %{chan: chan} = state) do
    {:stop, :normal, state}
  end

  # The watcher this channel feeds is gone; there is nobody to notify and no reason to keep an
  # SSH channel and a remote session open.
  def handle_info({:DOWN, _ref, :process, notify, _reason}, %{notify: notify} = state) do
    {:stop, :normal, state}
  end

  # The pooled conn died out from under us (crash, revocation) without a channel-level
  # `:ssh_cm` close — OTP sends no `{closed, chan}` for that, so without this the process sat
  # forever on a dead conn/chan pair, structurally alive but never receiving another
  # notification. `terminate/2`'s `:ssh_connection.close/2` is a no-op against the already-gone
  # conn (best-effort, catches its own exit), so stopping here is enough: the remote monitor
  # session is unattached either way and `destroy-unattached on` tears it down.
  def handle_info(
        {:DOWN, ref, :process, conn, _reason},
        %{conn_monitor: ref, conn: conn} = state
      ) do
    {:stop, :normal, state}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    # Closing the channel is what detaches the control client, and `destroy-unattached on`
    # makes tmux tear the monitor session down with it. Best-effort: if the connection is
    # already gone the remote session is unattached anyway, which triggers the same cleanup.
    if state.conn && state.chan do
      try do
        :ssh_connection.close(state.conn, state.chan)
      catch
        _kind, _reason -> :ok
      end
    end

    :ok
  end

  # --- connecting -------------------------------------------------------------

  defp connect(state) do
    with {:ok, host} <- Hosts.fetch_for_connect(state.host_id, state.user_id),
         {:ok, conn} <- Pool.checkout(Tmux.conn_opts(host)),
         {:ok, chan} <- session_channel(conn),
         :ok <- exec(conn, chan, Tmux.control_mode_command()) do
      {:ok, conn, chan}
    else
      {:error, reason} -> {:error, reason}
      other -> {:error, other}
    end
  end

  defp session_channel(conn) do
    case :ssh_connection.session_channel(conn, @channel_timeout) do
      {:ok, chan} -> {:ok, chan}
      {:error, reason} -> {:error, reason}
      other -> {:error, other}
    end
  catch
    :exit, _ -> {:error, :conn_down}
  end

  defp exec(conn, chan, command) do
    case :ssh_connection.exec(conn, chan, String.to_charlist(command), @channel_timeout) do
      :success -> :ok
      :failure -> {:error, :exec_failed}
      {:error, reason} -> {:error, reason}
    end
  catch
    :exit, _ -> {:error, :conn_down}
  end

  # --- the protocol -----------------------------------------------------------

  # One notification per CHUNK, not per line.
  #
  # A single tmux action produces a burst: creating a window in a monitored session brings
  # `%sessions-changed`, `%unlinked-window-add` and `%session-window-changed` in one go. The
  # watcher answers each by cancelling its timer and observing immediately, so forwarding them
  # one-for-one turns one user action into three SSH round trips against a host that has
  # already settled. The question the watcher is being asked — "has the shape changed?" — has
  # the same answer for all of them.
  defp consume(state, data) do
    {structural_count, rest} = scan(state.buffer, data)

    if byte_size(rest) > @max_buffer_bytes do
      # Drop the buffer rather than reporting it anywhere — it is unterminated remote bytes,
      # never a notification we could act on. `terminate/2` closes the channel; `ensure_started/3`
      # reconnecting (or the caller falling back to polling) is what recovers the host.
      {:stop, {:output_too_large, @max_buffer_bytes}, %{state | buffer: ""}}
    else
      state = if structural_count > 0, do: notify(state), else: state
      {:ok, %{state | buffer: rest}}
    end
  end

  @doc """
  Count the structural notifications in `data`, carrying `buffer` from the previous chunk.

  Returns `{structural_count, remaining_partial_line}`. Public because this is the one part of
  control mode with no SSH in it and every interesting failure: tmux's protocol is
  line-oriented and a TCP read knows nothing about that, so a notification split across two
  chunks is routine — and half a line matches nothing, silently, forever.
  """
  @spec scan(binary(), iodata()) :: {non_neg_integer(), binary()}
  def scan(buffer, data) do
    {lines, rest} = split_lines(buffer <> to_string(data))
    {Enum.count(lines, &structural?/1), rest}
  end

  defp split_lines(binary) do
    parts = String.split(binary, "\n")
    {complete, [partial]} = Enum.split(parts, length(parts) - 1)
    {complete, partial}
  end

  # Matched on the notification NAME, not with a prefix test on the whole line. `%output` and
  # `%exit` also start with `%`, and — the case that matters — an `%output` line carries
  # arbitrary terminal bytes, so anything resembling a substring search would fire on pane
  # CONTENT rather than on an event.
  defp structural?(line) do
    case line |> String.trim_trailing("\r") |> String.split(" ", parts: 2) do
      [name | _rest] -> name in @structural
      _ -> false
    end
  end

  defp notify(state) do
    send(state.notify, {:tmux_structure_changed, state.host_id})
    %{state | notified: state.notified + 1}
  end
end
