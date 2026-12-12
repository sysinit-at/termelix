defmodule Termelix.Terminal.RecorderApi do
  @moduledoc """
  The contract a session recorder implements, so `Termelix.Terminal.Session` can hold a
  *writer module* rather than a hard-coded one and switch containers per host/instance.

  Two implementations satisfy it today:

    * `Termelix.Terminal.Recorder` — the original single-file encrypted asciicast writer;
    * `Termelix.Terminal.NdjsonRecorder` — the two-file NDJSON + offset-index container.

  Every implementation keeps the same safety properties the session depends on: `record/2` is
  lossy under its own backpressure (returns `:dropped` past a mailbox watermark rather than
  growing memory without bound), the process is `restart: :temporary` and its death never takes
  the session with it, and a row exists from the START of the recording so a crashed session is
  still listed.
  """

  @doc "Start a recorder from the record options the session assembled."
  @callback start_link(map()) :: GenServer.on_start()

  @doc "Record one chunk of output. Fire-and-forget; `:dropped` past the mailbox watermark."
  @callback record(pid(), binary()) :: :ok | :dropped

  @doc "Note a resize (an index anchor in formats that carry one)."
  @callback resize(pid(), pos_integer(), pos_integer()) :: :ok

  @doc "Finish the recording: flush, seal the trailer(s), complete the row. Bounded."
  @callback stop(pid()) :: :ok

  @doc "Where a user's recordings live, given the data dir and the user id."
  @callback directory(String.t(), String.t()) :: String.t()
end
