defmodule TermelixWeb.SessionRecordingController do
  @moduledoc """
  Ports the `/session_logs` surface (`session-log-routes.ts`): list the signed-in user's
  terminal session recordings, read one recording's metadata, download its content,
  delete one, and the admin-gated retention setting.

  The `Authenticate` plug has run, so the owner is `conn.assigns.current_user_id`; ownership is
  enforced in the context (a recording owned by another user is invisible → `404`). Retention
  read/write sits in the router's admin scope (`TermelixWeb.Plugs.RequireAdmin`, 403
  `{error: "Admin access required"}`), matching Node's `permissionManager.isAdmin` check.

  ## Content is decrypted on serve

  Recordings are encrypted at rest under the owner's DEK (`Termelix.Crypto.StreamEnvelope`), so
  the content route DECRYPTS before it responds — it must never ship ciphertext labelled as a
  playable format. Two on-disk shapes are decrypted here:

    * `"ndjson-index-enc"` — the two-file NDJSON container (`Termelix.Terminal.NdjsonRecorder`),
      transcoded to asciicast v2 and streamed with `send_chunked`. `GET …/index` returns the
      decrypted sidecar index, and `…/content?format=ndjson` the decrypted raw event stream —
      both for a future native player, both owner-scoped.
    * `"asciicast-v2-enc"` — the single-file encrypted asciicast (`Termelix.Terminal.Recorder`),
      `StreamEnvelope.open/2`-decrypted and served as asciicast JSON.

  A legacy row carrying an unknown/plaintext format keeps the old raw-file behaviour.

  ## Cross-user: no ciphertext ever escapes to a non-owner

  Content is ownership-scoped (`get_for_user/2` keys on the CALLER), so a non-owner — an admin
  included — never reaches a foreign recording's bytes at all: the row is invisible and the
  route `404`s before any file is read. And the one key the server will ever unseal on this path
  is the recording OWNER's DEK; it is derived per user and never another's. So the two layers
  compose to the same guarantee from either direction — a request that is not the owner's gets a
  `404`, and a request that IS the owner's but whose DEK is unavailable gets the clear "owner key
  required" error (`423`), never ciphertext and never a decrypt under the wrong key. Listing and
  delete metadata are unaffected.
  """
  use Phoenix.Controller, formats: [:json]

  import Plug.Conn

  alias Termelix.Crypto.{StreamEnvelope, UserKeyManager}
  alias Termelix.Terminal.RecordingReader
  alias Termelix.{SessionRecordings, Settings}

  @default_retention_days 30
  @min_retention_days 1
  @max_retention_days 3650

  # GET /session_logs
  def index(conn, _params) do
    records =
      conn.assigns.current_user_id
      |> SessionRecordings.list_for_user_with_host()
      |> Enum.map(&Map.put(&1, :sizeBytes, file_size(&1.recordingPath)))

    json(conn, %{logs: records})
  end

  # GET /session_logs/retention  (admin only, :admin_access pipeline)
  def retention(conn, _params), do: json(conn, %{retentionDays: retention_days()})

  # PUT /session_logs/retention  (admin only, :admin_access pipeline)
  def set_retention(conn, params) do
    if valid_retention?(params["retentionDays"]) do
      days = to_int(params["retentionDays"])
      Settings.put_value("session_recording_retention_days", Integer.to_string(days))
      json(conn, %{retentionDays: days})
    else
      error(conn, 400, "Retention must be between 1 and 3650 days")
    end
  end

  # GET /session_logs/:id
  def show(conn, %{"id" => id}) do
    with {:ok, rec_id} <- parse_id(id),
         %{} = recording <- SessionRecordings.get_for_user(conn.assigns.current_user_id, rec_id) do
      json(conn, %{log: to_map(recording)})
    else
      :error -> error(conn, 400, "Invalid id")
      nil -> error(conn, 404, "Not found")
    end
  end

  # GET /session_logs/:id/content
  def content(conn, %{"id" => id} = params) do
    with {:ok, rec_id} <- parse_id(id),
         %{} = recording <- SessionRecordings.get_for_user(conn.assigns.current_user_id, rec_id) do
      serve_content(conn, recording, params)
    else
      :error -> error(conn, 400, "Invalid id")
      nil -> error(conn, 404, "Not found")
    end
  end

  # GET /session_logs/:id/index  — the decrypted NDJSON sidecar (owner-scoped).
  def index_json(conn, %{"id" => id}) do
    with {:ok, rec_id} <- parse_id(id),
         %{} = recording <- SessionRecordings.get_for_user(conn.assigns.current_user_id, rec_id) do
      serve_index(conn, recording)
    else
      :error -> error(conn, 400, "Invalid id")
      nil -> error(conn, 404, "Not found")
    end
  end

  # --- content dispatch on format --------------------------------------------

  # The NDJSON container: decrypt on serve. `?format=ndjson` returns the raw decrypted event
  # stream (for a future native player); otherwise transcode to asciicast v2 and stream it.
  defp serve_content(conn, %{format: "ndjson-index-enc"} = recording, params) do
    with {:ok, dir} <- recording_path(recording),
         :ok <- allow_path(dir),
         {:ok, dek} <- owner_dek(recording) do
      case params["format"] do
        "ndjson" -> stream_data(conn, dir, dek, :ndjson, "application/x-ndjson")
        _ -> stream_data(conn, dir, dek, :asciicast, "application/x-asciicast")
      end
    else
      {:error, :no_path} -> error(conn, 404, "No recording file")
      {:error, :forbidden} -> error(conn, 403, "Forbidden")
      {:error, :locked} -> locked_error(conn)
    end
  end

  # The single-file encrypted asciicast, decrypted on serve (the route once shipped the sealed
  # bytes, which no player can read). Two passes over the file, one record in memory at a time:
  # the first verifies every record, so a damaged file still answers 422 before any byte goes
  # out; the second streams the plaintext, stopping at the count the first pass verified. It
  # used to read the whole file and decrypt it into a second whole copy, per request.
  defp serve_content(conn, %{format: "asciicast-v2-enc"} = recording, _params) do
    with {:ok, path} <- recording_path(recording),
         :ok <- allow_path(path),
         {:ok, dek} <- owner_dek(recording),
         {:ok, records} <- verify_stream(path, dek) do
      stream_records(conn, path, dek, records)
    else
      {:error, :no_path} -> error(conn, 404, "No recording file")
      {:error, :forbidden} -> error(conn, 403, "Forbidden")
      {:error, :locked} -> locked_error(conn)
      {:error, :missing} -> error(conn, 404, "File not found")
      {:error, :undecryptable} -> error(conn, 422, "Recording could not be decrypted")
    end
  end

  # A legacy/plaintext row (e.g. the retired "guacamole" format): serve the raw file unchanged.
  defp serve_content(conn, recording, _params) do
    with {:ok, path} <- recording_path(recording),
         :ok <- allow_path(path),
         {:ok, body} <- read_file(path) do
      conn |> put_resp_content_type(content_type(recording, path)) |> send_resp(200, body)
    else
      {:error, :no_path} -> error(conn, 404, "No recording file")
      {:error, :forbidden} -> error(conn, 403, "Forbidden")
      {:error, :missing} -> error(conn, 404, "File not found")
    end
  end

  defp serve_index(conn, %{format: "ndjson-index-enc"} = recording) do
    with {:ok, dir} <- recording_path(recording),
         :ok <- allow_path(dir),
         {:ok, dek} <- owner_dek(recording),
         {:ok, entries} <- RecordingReader.read_index(dir, dek) do
      json(conn, %{index: entries})
    else
      {:error, :no_path} -> error(conn, 404, "No recording file")
      {:error, :forbidden} -> error(conn, 403, "Forbidden")
      {:error, :locked} -> locked_error(conn)
      {:error, _reason} -> error(conn, 404, "File not found")
    end
  end

  defp serve_index(conn, _recording), do: error(conn, 404, "No index for this recording")

  # Same two passes as the single-file route: verify every record, then stream them up to the
  # verified count. Both used to decrypt the whole `data.ndjson` per request, and `?format=ndjson`
  # also sent it whole. A recording that does not verify keeps its old answer, 404.
  defp stream_data(conn, dir, dek, format, content_type) do
    case RecordingReader.verify_data(dir, dek) do
      {:ok, records} ->
        conn = conn |> put_resp_content_type(content_type) |> send_chunked(200)

        dir
        |> RecordingReader.reduce_data(dek, format, conn, &send_chunk/2, records)
        |> streamed_conn()

      {:error, _reason} ->
        error(conn, 404, "File not found")
    end
  end

  defp send_chunk(data, conn) do
    case chunk(conn, data) do
      {:ok, conn} -> {:cont, conn}
      {:error, _closed} -> {:halt, conn}
    end
  end

  # After the 200 there is no status left to change: a file that broke between the passes ends
  # the body early.
  defp streamed_conn({:ok, conn, _count}), do: conn
  defp streamed_conn({:ok, conn, _count, _stopped}), do: conn
  defp streamed_conn({:error, _reason, conn}), do: conn

  # The owner's DEK, or a locked signal. The server only ever unseals the OWNER's key, so an
  # admin fetching a foreign recording lands here with `nil` and gets the clear locked error —
  # never ciphertext.
  defp owner_dek(%{userId: user_id}) do
    case UserKeyManager.try_get_user_dek(user_id) do
      key when is_binary(key) -> {:ok, key}
      nil -> {:error, :locked}
    end
  end

  defp verify_stream(path, dek) do
    case StreamEnvelope.reduce_file(path, dek, nil, fn _plain, acc -> {:cont, acc} end) do
      {:ok, _acc, records} -> {:ok, records}
      # A crashed recording (no trailer) is still worth playing back.
      {:ok, _acc, records, :unterminated} -> {:ok, records}
      {:error, :missing, _acc} -> {:error, :missing}
      {:error, _reason, _acc} -> {:error, :undecryptable}
    end
  end

  defp stream_records(conn, path, dek, records) do
    conn = conn |> put_resp_content_type("application/x-asciicast") |> send_chunked(200)

    path
    |> StreamEnvelope.reduce_file(dek, conn, &send_chunk/2, limit: records)
    |> streamed_conn()
  end

  defp locked_error(conn),
    do: error(conn, 423, "Recording is encrypted; the owner's key is unavailable")

  # DELETE /session_logs/:id
  def delete(conn, %{"id" => id}) do
    with {:ok, rec_id} <- parse_id(id),
         {:ok, recording} <-
           SessionRecordings.delete_for_user(conn.assigns.current_user_id, rec_id) do
      unlink_recording(recording.recordingPath)
      json(conn, %{success: true})
    else
      :error -> error(conn, 400, "Invalid id")
      {:error, :not_found} -> error(conn, 404, "Not found")
    end
  end

  # --- retention --------------------------------------------------------------

  # Node `getRetentionDays`: a valid stored setting wins, else a valid env value, else 30.
  defp retention_days do
    cond do
      valid_days?(setting_days()) -> setting_days()
      valid_days?(env_days()) -> env_days()
      true -> @default_retention_days
    end
  end

  defp setting_days, do: to_int(Settings.get_value("session_recording_retention_days"))
  defp env_days, do: to_int(System.get_env("SESSION_RECORDING_RETENTION_DAYS"))

  defp valid_retention?(value) do
    case to_int(value) do
      n when is_integer(n) -> valid_days?(n)
      _ -> false
    end
  end

  defp valid_days?(n) when is_integer(n),
    do: n >= @min_retention_days and n <= @max_retention_days

  defp valid_days?(_), do: false

  # --- content-file serving ---------------------------------------------------

  defp recording_path(%{recordingPath: path}) when is_binary(path) and path != "",
    do: {:ok, path}

  defp recording_path(_), do: {:error, :no_path}

  # Node `isAllowedRecordingPath`: the resolved path must live under one of the
  # recording roots. `recordings/` is where the P10 recorder
  # (`Termelix.Terminal.Recorder.directory/2`) and the retention pruner already agree
  # files live; `session_logs`/`session_recordings` are the legacy Node-era roots
  # existing rows may still point at. Without `recordings/` here, content 403s for
  # every recording this server actually produces, and a delete removes the row while
  # silently orphaning the ciphertext on the volume — the pruner finds files by
  # selecting rows, so an orphaned file is never swept.
  defp allow_path(path) do
    resolved = Path.expand(path)
    # The same resolution chain the recorder's writer (TerminalSocket) and the pruner
    # use — app env first. Reading only DATA_DIR here 403s every recording whenever
    # the directory comes from the application env rather than the environment.
    data_dir =
      Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "./db/data"

    allowed? =
      ["session_logs", "session_recordings", "recordings"]
      |> Enum.any?(fn dir ->
        base = Path.expand(dir, data_dir) <> "/"
        String.starts_with?(resolved, base)
      end)

    if allowed?, do: :ok, else: {:error, :forbidden}
  end

  defp read_file(path) do
    case File.read(path) do
      {:ok, body} -> {:ok, body}
      {:error, _} -> {:error, :missing}
    end
  end

  # A known format wins; else infer from the `.cast` extension (asciicast) or fall back to text.
  # A legacy row carrying a retired format (e.g. the removed "guacamole") falls through to
  # text/plain rather than raising. The encrypted formats are transcoded/decrypted to asciicast
  # before this is reached, so they resolve to `application/x-asciicast` too.
  defp content_type(%{format: "ndjson-index-enc"}, _path), do: "application/x-asciicast"
  defp content_type(%{format: "asciicast-v2-enc"}, _path), do: "application/x-asciicast"
  defp content_type(%{format: "asciicast"}, _path), do: "application/x-asciicast"
  defp content_type(%{format: "text"}, _path), do: "text/plain"

  defp content_type(_recording, path) do
    if String.ends_with?(path, ".cast"), do: "application/x-asciicast", else: "text/plain"
  end

  # Best-effort unlink after the row is deleted (only under the allowed dirs); a missing path or
  # one outside the allowlist is ignored. `rm_rf` covers both shapes a `recordingPath` takes: a
  # single `.cast` file (asciicast) and a directory of two files (the NDJSON container).
  defp unlink_recording(path) when is_binary(path) and path != "" do
    case allow_path(path) do
      :ok -> File.rm_rf(path)
      _ -> :ok
    end
  end

  defp unlink_recording(_), do: :ok

  # --- helpers ----------------------------------------------------------------

  defp file_size(path) when is_binary(path) and path != "" do
    case File.stat(path) do
      {:ok, %File.Stat{size: size}} -> size
      {:error, _} -> nil
    end
  end

  defp file_size(_), do: nil

  defp to_map(struct), do: struct |> Map.from_struct() |> Map.delete(:__meta__)

  # Node `parseInt(...)` + `isNaN` guard: a non-numeric id is a 400, not a 404.
  defp parse_id(id) when is_integer(id), do: {:ok, id}

  defp parse_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {n, _rest} -> {:ok, n}
      :error -> :error
    end
  end

  defp parse_id(_), do: :error

  defp to_int(v) when is_integer(v), do: v

  defp to_int(v) when is_binary(v) do
    case Integer.parse(String.trim(v)) do
      {n, _} -> n
      :error -> nil
    end
  end

  defp to_int(_), do: nil

  defp error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})
end
