defmodule Termelix.Terminal.NdjsonRecorder do
  @moduledoc """
  Writes a session as a two-file NDJSON container: `data.ndjson` (the event stream) and
  `index.ndjson` (a sidecar of seek anchors), each an independent
  `Termelix.Crypto.StreamEnvelope` stream sealed under the owner's DEK.

  ## Why two files, and why NDJSON

  The single-file asciicast writer (`Termelix.Terminal.Recorder`) is a fine transcript but a
  poor *container*: there is no way to seek without decrypting from the start, and its event
  payload is `Jason.encode!([t, "o", raw])` over the RAW SSH bytes — which raises the moment a
  chunk splits a multi-byte glyph, a routine event on any host that prints UTF-8. This format
  fixes both. Payloads are base64, so any byte sequence round-trips exactly and the invalid-UTF-8
  crash class is gone. And the sidecar index records a byte offset + record counter at every
  seekable point, so a reader can range-read the file and open just the slice it needs
  (`StreamEnvelope.open_from/4`).

  ## The offset/counter invariant

  For every seekable line the writer captures, BEFORE sealing it, `off` = the current byte
  length of `data.ndjson`'s content (the start of the record about to be written) and `cnt` =
  the envelope writer's record counter. So an index `off` is ALWAYS a real record boundary — the
  writer never asks the reader to compute one. `data_bytes` starts at the header size
  (`StreamEnvelope.header_size/0`) and each sealed record advances it by
  `4 + byte_size(plaintext) + 16` (LENGTH ‖ CIPHERTEXT ‖ TAG), mirroring the wire format.

  ## Generations

  A `gen` integer lives in the data header line and in every index entry, NOT in the format
  string (which stays `"ndjson-index-enc"` across generations). v1 is `gen: 1`, offset-index
  only. A `keyframe` row type is RESERVED for gen 2 (server-rendered screen snapshots) and is
  never emitted here — adding it later changes no discriminator the controller or pruner switch
  on.

  ## Safety properties (identical to `Termelix.Terminal.Recorder`)

  Lossy under its own backpressure (`record/2` returns `:dropped` past the mailbox watermark),
  `restart: :temporary`, traps exits, opens its files in `handle_continue/2` and stops
  `:normal` (session carries on unrecorded) if it cannot, syncs both files every couple of
  seconds, splits oversized paints, writes the row at the START, and completes it on close. The
  `end` footer is written synchronously on close, so a cleanly-closed recording is always
  self-describing.
  """
  use GenServer, restart: :temporary

  @behaviour Termelix.Terminal.RecorderApi

  require Logger

  alias Termelix.Crypto.StreamEnvelope
  alias Termelix.SessionRecordings

  @gen 1
  @flush_interval_ms 2_000

  # Same watermark and rationale as Recorder: a detached session acks the SSH client at line
  # rate while each event is written synchronously, so past this many pending chunks the
  # recorder drops rather than growing VM binary memory without bound.
  @max_queue_len 1_000

  # A single paint larger than this is split across records. base64 inflates by 4/3, so the
  # bound is on the RAW bytes to keep each record's plaintext comfortably bounded.
  @max_event_bytes 64 * 1024

  @type opts :: %{
          session_id: String.t(),
          user_id: String.t(),
          host_id: integer(),
          host_name: String.t(),
          key: binary(),
          cols: pos_integer(),
          rows: pos_integer(),
          dir: String.t()
        }

  @impl Termelix.Terminal.RecorderApi
  @spec start_link(opts()) :: GenServer.on_start()
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc """
  Record one chunk of output. Fire-and-forget: recording must never block the terminal.

  Returns `:dropped` instead of casting when the recorder's mailbox is past `@max_queue_len`.
  """
  @impl Termelix.Terminal.RecorderApi
  @spec record(pid(), binary()) :: :ok | :dropped
  def record(recorder, data) when is_binary(data) do
    case Process.info(recorder, :message_queue_len) do
      {:message_queue_len, n} when n >= @max_queue_len ->
        :telemetry.execute(
          [:termelix, :terminal, :recorder, :drop],
          %{count: 1, queue_len: n},
          %{}
        )

        if rem(n, 500) == 0,
          do: Logger.warning("recorder backlog at #{n} chunks; dropping terminal output")

        :dropped

      # `nil` = the recorder is already gone; the cast below is then a no-op — the "lossy under
      # its own failure" contract.
      _ ->
        GenServer.cast(recorder, {:data, data})
    end
  end

  @doc "Note a resize — a seekable point, so it is anchored in the index."
  @impl Termelix.Terminal.RecorderApi
  @spec resize(pid(), pos_integer(), pos_integer()) :: :ok
  def resize(recorder, cols, rows), do: GenServer.cast(recorder, {:resize, cols, rows})

  @doc """
  Finish the recording: seal both trailers, write the index `end` entry, complete the row.

  Bounded — a recorder wedged on a slow disk must not hold up the session's shutdown.
  """
  @impl Termelix.Terminal.RecorderApi
  @spec stop(pid()) :: :ok
  def stop(recorder) do
    GenServer.call(recorder, :finish, 5_000)
  catch
    :exit, _ ->
      Process.exit(recorder, :kill)
      :ok
  end

  @doc "Where a user's recordings live (the per-session directory is a child of this)."
  @impl Termelix.Terminal.RecorderApi
  @spec directory(String.t(), String.t()) :: String.t()
  def directory(dir, user_id), do: Path.join([dir, "recordings", user_id])

  @doc "The directory a single session's two files live in."
  @spec session_directory(String.t(), String.t(), String.t()) :: String.t()
  def session_directory(dir, user_id, session_id),
    do: Path.join(directory(dir, user_id), session_id)

  # --- server -----------------------------------------------------------------

  @impl GenServer
  def init(opts) do
    Process.flag(:trap_exit, true)
    {:ok, opts, {:continue, :open}}
  end

  @impl GenServer
  def handle_continue(:open, opts) do
    dir = session_directory(opts.dir, opts.user_id, opts.session_id)
    data_path = Path.join(dir, "data.ndjson")
    index_path = Path.join(dir, "index.ndjson")

    with :ok <- File.mkdir_p(dir),
         {:ok, data_file} <- File.open(data_path, [:write, :binary, :raw]),
         {:ok, index_file} <- File.open(index_path, [:write, :binary, :raw]) do
      {data_header, data_writer} = StreamEnvelope.init(opts.key)
      :ok = IO.binwrite(data_file, data_header)
      {index_header, index_writer} = StreamEnvelope.init(opts.key)
      :ok = IO.binwrite(index_file, index_header)

      started_at = DateTime.utc_now()

      state =
        %{
          data_file: data_file,
          index_file: index_file,
          dir: dir,
          data_writer: data_writer,
          index_writer: index_writer,
          # Content length of data.ndjson so far: the header, then each sealed record.
          data_bytes: byte_size(data_header),
          opts: opts,
          started_at: started_at,
          origin: System.monotonic_time(:microsecond),
          recording_id: nil,
          timer: schedule_flush()
        }
        |> write_data(data_header_term(opts, started_at))
        |> write_index(%{type: "header", gen: @gen, of: opts.session_id})

      recording = create_row(opts, dir, started_at)

      {:noreply, %{state | recording_id: recording && recording.id}}
    else
      {:error, reason} ->
        # A recorder that cannot open its files stops; the session carries on unrecorded. The
        # alternative — failing the terminal — trades a missing transcript for a missing shell.
        Logger.warning("ndjson recorder: cannot open #{dir}: #{inspect(reason)}")
        {:stop, :normal, opts}
    end
  end

  @impl GenServer
  def handle_cast({:data, data}, state), do: {:noreply, append_data(state, data)}

  def handle_cast({:resize, cols, rows}, state), do: {:noreply, append_resize(state, cols, rows)}

  @impl GenServer
  def handle_call(:finish, _from, state), do: {:stop, :normal, :ok, close(state)}

  @impl GenServer
  def handle_info(:flush, state) do
    # `:raw` files are not line-buffered, but the OS page cache still holds writes. A periodic
    # sync of BOTH files bounds how much a hard kill loses; every record before it is intact.
    _ = :file.sync(state.data_file)
    _ = :file.sync(state.index_file)
    {:noreply, %{state | timer: schedule_flush()}}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @impl GenServer
  def terminate(_reason, %{data_file: _} = state) do
    close(state)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  # --- writing ----------------------------------------------------------------

  defp append_data(state, data) do
    now = relative_now(state)

    data
    |> chunk()
    |> Enum.reduce(state, fn piece, st ->
      write_data(st, %{type: "data", t: now, d: Base.encode64(piece)})
    end)
  end

  # A resize is seekable: capture the offset + counter of the record it is about to become
  # (so the index `off` is a real boundary the reader never has to compute), then seal the data
  # record and record the anchor.
  defp append_resize(state, cols, rows) do
    now = relative_now(state)
    off = state.data_bytes
    cnt = state.data_writer.counter

    state
    |> write_data(%{type: "resize", t: now, cols: cols, rows: rows})
    |> write_index(%{type: "resize", t: now, off: off, cnt: cnt, cols: cols, rows: rows})
  end

  # Terminals emit big paints; a multi-megabyte record makes the loss from a truncated file
  # coarser and inflates awkwardly under base64. Split the RAW bytes.
  defp chunk(data) when byte_size(data) <= @max_event_bytes, do: [data]

  defp chunk(data) do
    <<piece::binary-size(@max_event_bytes), rest::binary>> = data
    [piece | chunk(rest)]
  end

  defp write_data(state, term) do
    {record, writer} = StreamEnvelope.seal(state.data_writer, Jason.encode!(term) <> "\n")
    :ok = IO.binwrite(state.data_file, record)
    %{state | data_writer: writer, data_bytes: state.data_bytes + byte_size(record)}
  end

  defp write_index(state, term) do
    {record, writer} = StreamEnvelope.seal(state.index_writer, Jason.encode!(term) <> "\n")
    :ok = IO.binwrite(state.index_file, record)
    %{state | index_writer: writer}
  end

  # Synchronous end footer (the §7 correction): the index `end` entry and both trailers are
  # written before the process goes, so a cleanly-closed recording is always self-describing.
  # `end.off` is the trailer offset (== data.ndjson content byte size) and `end.cnt` is the
  # total records written — both index-supplied boundaries a reader trusts over `File.stat`.
  defp close(%{data_file: data_file, index_file: index_file} = state) do
    if state[:timer], do: Process.cancel_timer(state.timer)

    now = relative_now(state)

    state =
      write_index(state, %{
        type: "end",
        t: now,
        off: state.data_bytes,
        cnt: state.data_writer.counter,
        dur: now
      })

    _ = IO.binwrite(data_file, StreamEnvelope.finish(state.data_writer))
    _ = IO.binwrite(index_file, StreamEnvelope.finish(state.index_writer))
    _ = :file.sync(data_file)
    _ = :file.sync(index_file)
    _ = File.close(data_file)
    _ = File.close(index_file)

    finish_row(state)
    Map.delete(state, :data_file)
  end

  # Relative to the recording's start, seconds with microsecond resolution, from the monotonic
  # clock — a recording must not jump backwards if the system clock is stepped mid-session.
  defp relative_now(state),
    do: (System.monotonic_time(:microsecond) - state.origin) / 1_000_000

  defp data_header_term(opts, started_at) do
    %{
      type: "header",
      gen: @gen,
      width: opts.cols,
      height: opts.rows,
      ts: DateTime.to_unix(started_at),
      title: "#{opts.host_name} (#{opts.session_id})",
      term: "xterm-256color"
    }
  end

  # --- the database row -------------------------------------------------------

  # Best-effort, both ways. A recording whose row could not be written is still on disk and
  # readable; a terminal that died because a row could not be inserted is not. `recordingPath`
  # is the DIRECTORY — the content route joins the two files under it.
  defp create_row(opts, dir, started_at) do
    SessionRecordings.create(%{
      userId: opts.user_id,
      hostId: opts.host_id,
      startedAt: DateTime.to_iso8601(started_at),
      recordingPath: dir,
      protocol: "ssh",
      format: "ndjson-index-enc"
    })
  rescue
    error ->
      Logger.warning("ndjson recorder: could not create row: #{Exception.message(error)}")
      nil
  end

  defp finish_row(%{recording_id: nil}), do: :ok

  defp finish_row(state) do
    ended_at = DateTime.utc_now()

    SessionRecordings.finish(state.recording_id, %{
      endedAt: DateTime.to_iso8601(ended_at),
      duration: DateTime.diff(ended_at, state.started_at)
    })
  rescue
    error ->
      Logger.warning("ndjson recorder: could not finish row: #{Exception.message(error)}")
      :ok
  end

  defp schedule_flush, do: Process.send_after(self(), :flush, @flush_interval_ms)
end
