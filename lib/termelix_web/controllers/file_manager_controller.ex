defmodule TermelixWeb.FileManagerController do
  @moduledoc """
  Ports the SFTP file-manager endpoints the frontend calls under `/ssh/file_manager`
  (port 30004): listing a directory and reading/writing a file's content, plus the operation
  breadth the UI drives — create file/folder, delete, rename, move, multipart upload, and
  download (JSON base64 + streamed octet-stream). Callers in `ssh-file-operations-api.ts`:
  `listSSHFiles`/`readSSHFile`/`writeSSHFile`, `createSSHFile`/`createSSHFolder`,
  `deleteSSHItem`, `renameSSHItem`/`moveSSHItem`, `uploadSSHFile`,
  `downloadSSHFile`/`downloadSSHFileStream`.

  The `Authenticate` plug has run, so the owning user is `conn.assigns.current_user_id` — a
  body `userId` is never trusted. `sessionId` is the host id (the frontend sets it to
  `host.id.toString()`); the host is resolved+decrypted and connected to per request via
  `Termelix.SSH.Sftp` (short-lived connection, closed after).
  """
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers, only: [auth_session_id: 1]

  alias Termelix.ConnectPolicy
  alias Termelix.ConnectPolicy.StepUp, as: StepUpPolicy
  alias Termelix.FileManagerSessions
  alias Termelix.Hosts
  alias Termelix.Settings
  alias Termelix.SSH.Sftp
  alias Termelix.StepUp

  # The data calls. Each carries only `sessionId` (the host id) and opens its own pooled SFTP
  # channel, so on a host the human connect policy guards they need proof that THIS auth session
  # passed the gate: the open marker `connect` writes (see `sftp_policy/2`).
  @data_actions [
    :resolve_path,
    :list_files,
    :read_file,
    :write_file,
    :create_file,
    :create_folder,
    :delete_item,
    :rename_item,
    :move_item,
    :upload_file_stream,
    :download_file,
    :download_file_stream
  ]

  plug :sftp_policy when action in @data_actions

  # Chunk size for streaming multipart uploads to the host (256 KB).
  @stream_chunk_size 262_144

  # `Termelix.SSH.Pool` refuses a checkout with `:pool_exhausted` once `ConnSupervisor` is at its
  # `max_children` bound, and that reached the browser inside the same `{:connect_failed, _}`
  # envelope a rejected password uses: a 500 reading "SSH connection failed: pool_exhausted",
  # which tells the operator their HOST is broken when nothing is wrong with it. 503 is the
  # honest status — the node is temporarily unable to take the work, and the request is worth
  # retrying — and the message says what makes it retryable.
  #
  # Wording constrained by `FileWindow.tsx`: a message containing "connection" or "established"
  # is swallowed and replaced by the generic "check your connection to <host>" toast, which is
  # the misdirection this exists to remove. Hence "SSH capacity" and not "SSH connections".
  @pool_exhausted_message "Server at SSH capacity: too many hosts are in use at once. " <>
                            "Close a file manager or terminal you are not using and retry."

  # --- session lifecycle (connect / status / keepalive / disconnect) ----------
  #
  # The SPA refuses to browse until `POST /ssh/connect` succeeds, then polls `status` and
  # `keepalive` (`ssh-file-operations-api.ts`). The Node backend managed a live ssh2 client
  # per sessionId here; our SFTP layer opens short-lived connections per operation, so
  # connect *probes* the host once (stat "/") and records a virtual session
  # (`Termelix.FileManagerSessions`) that status/keepalive/disconnect then manage.

  # POST /ssh/file_manager/ssh/connect  body {sessionId, hostId?, ip, username, port, ...}
  def connect(conn, params) do
    user_id = conn.assigns.current_user_id
    session_id = params["sessionId"]

    logs = [
      log_entry(
        "info",
        "sftp_connecting",
        "Initiating SFTP connection to #{params["username"]}@#{params["ip"]}:#{params["port"]}"
      )
    ]

    with {:ok, session_id} <- non_empty(session_id),
         {:ok, host_id} <- connect_host_id(params, session_id),
         {:ok, gated_host} <- connect_policy(conn, host_id),
         {:ok, _stat} <- Sftp.stat(host_id, user_id, "/") do
      FileManagerSessions.register(session_id, user_id)
      if gated_host, do: StepUp.mark_open(user_id, auth_session_id(conn), gated_host.id)

      logs =
        logs ++ [log_entry("success", "sftp_connected", "SFTP session established successfully")]

      json(conn, %{status: "success", message: "SSH connection established", connectionLogs: logs})
    else
      {:error, :missing} ->
        logs =
          logs ++
            [log_entry("error", "sftp_connecting", "Missing required connection parameters")]

        conn
        |> put_status(400)
        |> json(%{error: "Missing required connection parameters", connectionLogs: logs})

      {:error, :host_not_found} ->
        logs = logs ++ [log_entry("error", "sftp_connecting", "Host not found")]
        conn |> put_status(404) |> json(%{error: "Host not found", connectionLogs: logs})

      {:error, {:connect_policy, answer}} ->
        body = ConnectPolicy.error_body(answer)
        logs = logs ++ [log_entry("error", "sftp_connecting", body.error)]

        conn
        |> put_status(ConnectPolicy.status(answer))
        |> json(Map.put(body, :connectionLogs, logs))

      {:error, reason} ->
        {status, message} = connect_failure(reason)
        logs = logs ++ [log_entry("error", "sftp_error", message)]
        conn |> put_status(status) |> json(%{error: message, connectionLogs: logs})
    end
  end

  # GET /ssh/file_manager/ssh/status?sessionId=
  def status(conn, params) do
    case FileManagerSessions.lookup(params["sessionId"]) do
      {:ok, owner, _last_active} when owner != conn.assigns.current_user_id ->
        error(conn, 403, "Session access denied")

      {:ok, _owner, _last_active} ->
        json(conn, %{status: "success", connected: true})

      :error ->
        json(conn, %{status: "success", connected: false})
    end
  end

  # POST /ssh/file_manager/ssh/keepalive  body {sessionId}
  def keepalive(conn, params) do
    session_id = params["sessionId"]

    with {:ok, _} <- non_empty(session_id),
         {:ok, owner, _} <- FileManagerSessions.lookup(session_id) do
      if owner == conn.assigns.current_user_id do
        {:ok, last_active} = FileManagerSessions.touch(session_id)

        json(conn, %{
          status: "success",
          connected: true,
          message: "Session keepalive successful",
          lastActive: last_active
        })
      else
        error(conn, 403, "Session access denied")
      end
    else
      {:error, :missing} ->
        error(conn, 400, "Session ID is required")

      :error ->
        conn
        |> put_status(400)
        |> json(%{error: "SSH session not found or not connected", connected: false})
    end
  end

  # POST /ssh/file_manager/ssh/disconnect  body {sessionId}
  def disconnect(conn, params) do
    session_id = params["sessionId"]

    case FileManagerSessions.lookup(session_id) do
      {:ok, owner, _} when owner != conn.assigns.current_user_id ->
        error(conn, 403, "Session access denied")

      _ ->
        FileManagerSessions.remove(session_id)
        json(conn, %{status: "success", message: "SSH connection disconnected"})
    end
  end

  # GET /ssh/file_manager/ssh/listFiles?sessionId=<hostId>&path=<path>
  def list_files(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- optional_string(params, "path", "/", "File path is required"),
         {:ok, result} <- Sftp.list_directory(host_id, conn.assigns.current_user_id, path) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, :not_found} -> error(conn, 404, "Directory not found")
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # GET /ssh/file_manager/ssh/resolvePath?sessionId=<hostId>&path=<path>
  #
  # The SPA (`resolveSSHPath`) sends `~` and `$` paths here before listing, and opens a host
  # without a `defaultPath` at `~`, the login directory. Answers `{resolvedPath}`. Ownership is
  # checked by `Sftp` exactly as for `listFiles`. An absent `path` means the home directory.
  def resolve_path(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- optional_string(params, "path", "", "Path must be a string"),
         {:ok, result} <- Sftp.resolve_path(host_id, conn.assigns.current_user_id, path) do
      json(conn, result)
    else
      {:error, :missing_session} ->
        error(conn, 400, "Session ID is required")

      {:error, {:missing_field, message}} ->
        error(conn, 400, message)

      {:error, :not_found} ->
        error(conn, 404, "Path not found")

      {:error, :unsupported_variable} ->
        error(conn, 400, "Only ~ and $HOME can be resolved. Type the full path instead.")

      {:error, reason} ->
        respond_error(conn, reason)
    end
  end

  # GET /ssh/file_manager/ssh/readFile?sessionId=<hostId>&path=<path>
  def read_file(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- require_string(params, "path", "File path is required"),
         {:ok, result} <- Sftp.read_file(host_id, conn.assigns.current_user_id, path) do
      json(conn, result)
    else
      {:error, :missing_session} ->
        error(conn, 400, "Session ID is required")

      {:error, {:missing_field, message}} ->
        error(conn, 400, message)

      {:error, :not_found} ->
        conn |> put_status(404) |> json(%{error: "File not found", fileNotFound: true})

      {:error, {:too_large, size}} ->
        conn
        |> put_status(400)
        |> json(%{
          error:
            "File too large to open in editor. Maximum size is #{div(max_read_size(), 1024 * 1024)}MB. Use download instead.",
          fileSize: size,
          maxSize: max_read_size(),
          tooLarge: true
        })

      {:error, reason} ->
        respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/writeFile  body {sessionId, path, content, encoding?, ...}
  def write_file(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- require_string(params, "path", "File path is required"),
         {:ok, content} <- require_content(params),
         {:ok, result} <-
           Sftp.write_file(
             host_id,
             conn.assigns.current_user_id,
             path,
             content,
             optional_encoding(params)
           ) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, :not_found} -> error(conn, 404, "File not found")
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/createFile  body {sessionId, path, fileName, ...}
  def create_file(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, dir} <- require_string(params, "path", "File path and name are required"),
         {:ok, name} <- require_string(params, "fileName", "File path and name are required"),
         {:ok, result} <- Sftp.create_file(host_id, conn.assigns.current_user_id, dir, name) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/createFolder  body {sessionId, path, folderName, ...}
  def create_folder(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, dir} <- require_string(params, "path", "Folder path and name are required"),
         {:ok, name} <- require_string(params, "folderName", "Folder path and name are required"),
         {:ok, result} <- Sftp.create_folder(host_id, conn.assigns.current_user_id, dir, name) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # DELETE /ssh/file_manager/ssh/deleteItem  body {sessionId, path, isDirectory, ...}
  def delete_item(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- require_string(params, "path", "Item path is required"),
         is_dir <- truthy(params["isDirectory"]),
         {:ok, result} <- Sftp.delete_item(host_id, conn.assigns.current_user_id, path, is_dir) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # PUT /ssh/file_manager/ssh/renameItem  body {sessionId, oldPath, newName, ...}
  def rename_item(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, old_path} <-
           require_string(params, "oldPath", "Old path and new name are required"),
         {:ok, new_name} <-
           require_string(params, "newName", "Old path and new name are required"),
         {:ok, result} <-
           Sftp.rename_item(host_id, conn.assigns.current_user_id, old_path, new_name) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # PUT /ssh/file_manager/ssh/moveItem  body {sessionId, oldPath, newPath, ...}
  def move_item(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, old_path} <-
           require_string(params, "oldPath", "Old path and new path are required"),
         {:ok, new_path} <-
           require_string(params, "newPath", "Old path and new path are required"),
         {:ok, result} <-
           Sftp.move_item(host_id, conn.assigns.current_user_id, old_path, new_path) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Session ID is required")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/uploadFileStream  multipart {sessionId, path, file}
  def upload_file_stream(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, dir} <- require_string(params, "path", "Missing sessionId or path field"),
         {:ok, %Plug.Upload{filename: name} = upload} <- require_upload(params),
         :ok <- ensure_upload_readable(upload),
         {:ok, result} <-
           Sftp.upload_file_stream(
             host_id,
             conn.assigns.current_user_id,
             dir,
             name,
             File.stream!(upload.path, @stream_chunk_size, [])
           ) do
      json(conn, result)
    else
      {:error, :missing_session} -> error(conn, 400, "Missing sessionId or path field")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, :missing_file} -> error(conn, 400, "Missing sessionId or path field")
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/downloadFile  body {sessionId, path, ...} -> JSON base64
  def download_file(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- require_string(params, "path", "Missing download parameters"),
         {:ok, result} <- Sftp.download_file(host_id, conn.assigns.current_user_id, path) do
      json(conn, result)
    else
      {:error, :missing_session} ->
        error(conn, 400, "Missing download parameters")

      {:error, {:missing_field, message}} ->
        error(conn, 400, message)

      {:error, :not_a_file} ->
        error(conn, 400, "Cannot download directories or special files")

      {:error, {:download_too_large, size}} ->
        error(conn, 400, too_large_message(size))

      {:error, reason} ->
        respond_error(conn, reason)
    end
  end

  # POST /ssh/file_manager/ssh/downloadFileStream  body {sessionId, path} -> octet-stream
  def download_file_stream(conn, params) do
    with {:ok, host_id} <- require_session(params),
         {:ok, path} <- require_string(params, "path", "Missing download parameters"),
         {:ok, download} <- Sftp.open_download(host_id, conn.assigns.current_user_id, path) do
      conn =
        conn
        |> put_resp_content_type("application/octet-stream", nil)
        |> put_resp_header(
          "content-disposition",
          ~s(attachment; filename="#{URI.encode(download.fileName)}")
        )
        |> send_chunked(200)

      # Headers are already sent, so a failed read cannot become an error status. Returning the
      # conn would end the body like a complete one, and the client would keep a cut-off file as
      # a good download. Raising ends the connection without the final chunk.
      case Sftp.stream_download(download, conn, &write_chunk/2) do
        {:ok, conn} -> conn
        {:error, {:client, _reason}} -> conn
        {:error, reason} -> raise TermelixWeb.DownloadAborted, reason
      end
    else
      {:error, :missing_session} -> error(conn, 400, "Missing download parameters")
      {:error, {:missing_field, message}} -> error(conn, 400, message)
      {:error, :not_a_file} -> error(conn, 400, "Cannot download directories")
      {:error, reason} -> respond_error(conn, reason)
    end
  end

  # --- param validation -------------------------------------------------------

  defp non_empty(s) when is_binary(s) and s != "", do: {:ok, s}
  defp non_empty(_), do: {:error, :missing}

  # The host to probe at connect: an explicit numeric `hostId`, else the numeric
  # `sessionId` (the SPA sets sessionId to `host.id.toString()`). `Sftp.stat/3` resolves
  # ownership + decryption, so an unknown/unowned host surfaces as `:host_not_found`.
  # The human connect policy at file-manager open. `{:ok, host}` when the step-up provider guards
  # this host (so `connect` records the open marker), `{:ok, nil}` when it does not or the host is
  # not the caller's (then `Sftp.stat/3` answers "Host not found" exactly as before).
  defp connect_policy(conn, host_id) do
    with true <- Settings.human_step_up_enabled?(),
         %{} = host <- Hosts.get_for_user(host_id, conn.assigns.current_user_id) do
      case ConnectPolicy.check(conn.assigns.current_user, host, :sftp,
             auth_session_id: auth_session_id(conn)
           ) do
        :ok -> {:ok, if(StepUpPolicy.applies?(host), do: host)}
        answer -> {:error, {:connect_policy, answer}}
      end
    else
      _ -> {:ok, nil}
    end
  end

  # Data calls on a guarded host: see `TermelixWeb.SftpPolicy`. For `uploadFileStream` the
  # `:upload` pipeline has already run the same check before the file part was read, which wrote
  # the open marker, so this second pass is a marker renewal.
  defp sftp_policy(conn, _opts), do: TermelixWeb.SftpPolicy.check(conn)

  defp connect_host_id(params, session_id) do
    case params["hostId"] do
      id when is_integer(id) -> {:ok, id}
      id when is_binary(id) and id != "" -> parse_int(id)
      _ -> parse_int(session_id)
    end
  end

  defp parse_int(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> {:ok, n}
      _ -> {:error, :missing}
    end
  end

  # The frontend renders these under the connection-log viewer (`createConnectionLog`
  # shape minus id/timestamp).
  defp log_entry(type, stage, message), do: %{type: type, stage: stage, message: message}

  # Unwrap the Sftp error envelopes into the underlying reason for the failure message.
  defp connect_reason({:connect_failed, reason}), do: reason
  defp connect_reason({:sftp, reason}), do: reason
  defp connect_reason(reason), do: reason

  # The connect probe's own funnel. It builds its message before the status (the connection log
  # the SPA renders carries the same text), so the capacity split happens here rather than in
  # `respond_error/2` — same rule, two call shapes.
  defp connect_failure(reason) do
    case connect_reason(reason) do
      :pool_exhausted -> {503, @pool_exhausted_message}
      other -> {500, "SSH connection failed: #{format_reason(other)}"}
    end
  end

  # `sessionId` is the host id; require it non-empty.
  defp require_session(params) do
    case params["sessionId"] do
      s when is_binary(s) and s != "" -> {:ok, s}
      s when is_integer(s) -> {:ok, s}
      _ -> {:error, :missing_session}
    end
  end

  defp require_string(params, key, message) do
    case params[key] do
      s when is_binary(s) and s != "" -> {:ok, s}
      _ -> {:error, {:missing_field, message}}
    end
  end

  # Like `require_string/3`, but the key is optional: an absent key falls back to `default`.
  # `path[]=x` (a query param sent as a bracketed list) still parses, just as a list instead
  # of a binary — without this check that reached `String.to_charlist/1` downstream and
  # raised a `FunctionClauseError` instead of the 400 every other malformed param gets.
  defp optional_string(params, key, default, message) do
    case Map.get(params, key, default) do
      s when is_binary(s) -> {:ok, s}
      _ -> {:error, {:missing_field, message}}
    end
  end

  # Mirrors Node's `content === undefined` guard: a present-but-empty string is allowed, an
  # absent key is not.
  defp require_content(params) do
    if Map.has_key?(params, "content") and is_binary(params["content"]) do
      {:ok, params["content"]}
    else
      {:error, {:missing_field, "File content is required"}}
    end
  end

  # The web and macOS clients send the encoding `readFile` answered. Released mobile versions do
  # not; see `Sftp.write_file/5` for what a missing one means.
  defp optional_encoding(params) do
    case params["encoding"] do
      s when is_binary(s) -> s
      _ -> nil
    end
  end

  # `isDirectory` arrives as a real JSON boolean, but tolerate the stringy "true" too.
  defp truthy(true), do: true
  defp truthy("true"), do: true
  defp truthy(_), do: false

  # The multipart `file` part is delivered by Plug.Parsers as a `%Plug.Upload{}`.
  defp require_upload(params) do
    case params["file"] do
      %Plug.Upload{} = upload -> {:ok, upload}
      _ -> {:error, :missing_file}
    end
  end

  # The multipart tempfile is streamed to the host in chunks; surface an unreadable tempfile
  # in the same envelope the old whole-file `File.read` used.
  defp ensure_upload_readable(%Plug.Upload{path: path}) do
    case File.stat(path) do
      {:ok, _} -> :ok
      {:error, reason} -> {:error, {:sftp, reason}}
    end
  end

  # Per-chunk consumer for `Sftp.stream_download/3`: push the chunk to the client, threading
  # the conn (every `Plug.Conn.chunk/2` call returns it updated); abort on send failure. The tag
  # tells a client that went away from a host that stopped sending.
  defp write_chunk(chunk, conn) do
    case Plug.Conn.chunk(conn, chunk) do
      {:ok, conn} -> {:ok, conn}
      {:error, reason} -> {:error, {:client, reason}}
    end
  end

  # --- error mapping ----------------------------------------------------------

  # Shared translation for the connection/SFTP-level failures.
  defp respond_error(conn, :host_not_found),
    do: error(conn, 400, "SSH connection not established")

  defp respond_error(conn, :permission_denied), do: error(conn, 403, "Permission denied")

  defp respond_error(conn, :invalid_name),
    do: error(conn, 400, ~s(Invalid name. A name cannot contain "/" and cannot be "." or ".."))

  # Capacity, not a broken host — see `@pool_exhausted_message`. Both shapes are matched because
  # the envelope depends on where the checkout was refused: `Termelix.SSH.Sftp` wraps a failed
  # `Pool.checkout/2` in `{:connect_failed, _}`, while a bare reason reaches the catch-all below,
  # where it would be reported as an "SFTP error" against a host that never saw a request.
  defp respond_error(conn, {:connect_failed, :pool_exhausted}),
    do: error(conn, 503, @pool_exhausted_message)

  defp respond_error(conn, :pool_exhausted), do: error(conn, 503, @pool_exhausted_message)

  defp respond_error(conn, {:connect_failed, reason}),
    do: error(conn, 500, "SSH connection failed: #{format_reason(reason)}")

  defp respond_error(conn, {:sftp, reason}),
    do: error(conn, 500, "SFTP error: #{format_reason(reason)}")

  defp respond_error(conn, reason), do: error(conn, 500, "SFTP error: #{format_reason(reason)}")

  defp format_reason(reason) when is_atom(reason), do: to_string(reason)
  defp format_reason(reason) when is_binary(reason), do: reason
  defp format_reason(reason), do: inspect(reason)

  defp max_read_size, do: 500 * 1024 * 1024

  # The JSON/base64 download path holds the whole file in memory — keep it small (see
  # `Termelix.SSH.Sftp`); larger files must go through the streamed download.
  defp max_download_size, do: 100 * 1024 * 1024

  # Mirrors the Node downloadFile message: whole-MB cap, 2-decimal actual size.
  defp too_large_message(size) do
    max_mb = div(max_download_size(), 1024 * 1024)
    file_mb = :erlang.float_to_binary(size / (1024 * 1024), decimals: 2)
    "File too large. Maximum size is #{max_mb}MB, file is #{file_mb}MB"
  end

  defp error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})
end
