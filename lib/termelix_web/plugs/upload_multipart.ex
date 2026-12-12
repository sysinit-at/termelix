defmodule TermelixWeb.Plugs.UploadMultipart do
  @moduledoc """
  The multipart parser of `uploadFileStream`, with a check run before the file is read.

  `Plug.Parsers.MULTIPART` reads the whole body before anything can look at it, so a refused
  upload (the human connect policy answering 403) was received and written to a temp file in
  full first. All three clients send their fields (`sessionId`, `path`) before the `file` part.
  This plug reads the parts in order and, at the first file part, runs `:before_file` (an
  `{module, function}` taking and returning the conn) with the fields read so far as params. A
  halted conn answers at once. The rest of the body is then read and DISCARDED: no temp file is
  written for a refused upload, but the client still gets the answer. A browser or `URLSession`
  sends the whole body before it reads the response, and Bandit drains only one 8 MB read of an
  unread body before it closes the connection, so without the drain a refused upload above that
  size ended in a connection reset instead of the 403 the SPA's step-up dialog reads. A body whose
  fields come after the file is read in full, as before, and the controller's own check still
  runs.

  The result matches `Plug.Parsers.MULTIPART`: fields become params, a file part becomes a
  `%Plug.Upload{}`, and the total size is capped at `:length` (413 above it). Only a body that
  no earlier parser fetched is parsed, so it composes with the endpoint's parsers, which leave
  this route's multipart body unread (`TermelixWeb.MultipartParser`).
  """
  @behaviour Plug

  # Per-call read size. At most this much of the file part is read before the check runs.
  @read_opts [length: 1_000_000, read_length: 1_000_000]

  @impl true
  def init(opts) do
    %{
      length: Keyword.fetch!(opts, :length),
      before_file: Keyword.fetch!(opts, :before_file)
    }
  end

  @impl true
  def call(%Plug.Conn{body_params: %Plug.Conn.Unfetched{}} = conn, opts) do
    case Plug.Conn.get_req_header(conn, "content-type") do
      [ct | _] ->
        case Plug.Conn.Utils.content_type(ct) do
          {:ok, "multipart", sub, _} when sub in ["form-data", "mixed"] -> parse(conn, opts)
          _ -> conn
        end

      [] ->
        conn
    end
  end

  def call(conn, _opts), do: conn

  defp parse(conn, opts) do
    conn
    # The endpoint has normally fetched them; a conn that did not must not merge an
    # `Unfetched` struct into params.
    |> Plug.Conn.fetch_query_params()
    |> Plug.Conn.read_part_headers(@read_opts)
    |> parts(%{limit: opts.length, fields: [], checked?: false, opts: opts})
  rescue
    e in [Plug.Parsers.RequestTooLargeError, Plug.UploadError] -> reraise e, __STACKTRACE__
    e -> reraise Plug.Parsers.ParseError.exception(exception: e), __STACKTRACE__
  end

  defp parts({:done, conn}, acc), do: with_params(conn, acc.fields)
  defp parts({:error, :too_large, _conn}, _acc), do: raise(Plug.Parsers.RequestTooLargeError)

  defp parts({:ok, headers, conn}, acc) do
    acc = %{acc | limit: acc.limit - headers_size(headers)}
    if acc.limit < 0, do: raise(Plug.Parsers.RequestTooLargeError)

    case part_kind(headers) do
      {:file, name, filename, content_type} ->
        conn = if acc.checked?, do: conn, else: run_check(conn, acc)

        if conn.halted do
          drain(conn, acc.limit)
        else
          # Created only past the check, so a refusal leaves no temp file behind.
          upload = %Plug.Upload{
            filename: filename,
            path: Plug.Upload.random_file!("multipart"),
            content_type: content_type
          }

          {conn, limit} = read_file(Plug.Conn.read_part_body(conn, @read_opts), acc.limit, upload)
          acc = %{acc | limit: limit, checked?: true, fields: [{name, upload} | acc.fields]}
          parts(Plug.Conn.read_part_headers(conn, @read_opts), acc)
        end

      {:field, name} ->
        {conn, limit, body} =
          read_field(Plug.Conn.read_part_body(conn, @read_opts), acc.limit, "")

        acc = %{acc | limit: limit, fields: [{name, body} | acc.fields]}
        parts(Plug.Conn.read_part_headers(conn, @read_opts), acc)

      :skip ->
        {conn, limit, _} = read_field(Plug.Conn.read_part_body(conn, @read_opts), acc.limit, "")
        parts(Plug.Conn.read_part_headers(conn, @read_opts), %{acc | limit: limit})
    end
  end

  # The check sees the fields read so far as params, exactly as it would after a full parse.
  defp run_check(conn, acc) do
    {mod, fun} = acc.opts.before_file
    checked = apply(mod, fun, [with_params(conn, acc.fields)])
    if checked.halted, do: checked, else: conn
  end

  # Read the rest of a refused body and throw it away, within the same cap. A client that stops
  # sending (it read the early answer) ends the drain at the read timeout; nothing is kept.
  @drain_opts [length: 1_000_000, read_length: 1_000_000, read_timeout: 5_000]

  defp drain(conn, limit) when limit <= 0, do: conn

  defp drain(conn, limit) do
    case Plug.Conn.read_body(conn, @drain_opts) do
      {:more, data, conn} -> drain(conn, limit - byte_size(data))
      {:ok, _data, conn} -> conn
      {:error, _reason} -> conn
    end
  rescue
    _error -> conn
  end

  defp read_field({:more, chunk, conn}, limit, body) do
    limit = limit - byte_size(chunk)
    if limit < 0, do: raise(Plug.Parsers.RequestTooLargeError)
    read_field(Plug.Conn.read_part_body(conn, @read_opts), limit, body <> chunk)
  end

  defp read_field({:ok, chunk, conn}, limit, body) do
    limit = limit - byte_size(chunk)
    if limit < 0, do: raise(Plug.Parsers.RequestTooLargeError)
    {conn, limit, body <> chunk}
  end

  defp read_file(result, limit, %Plug.Upload{path: path}) do
    file = File.open!(path, [:write, :binary, :delayed_write, :raw])

    try do
      write_file(result, limit, file)
    after
      File.close(file)
    end
  end

  defp write_file({:more, chunk, conn}, limit, file) do
    limit = limit - byte_size(chunk)
    if limit < 0, do: raise(Plug.Parsers.RequestTooLargeError)
    :ok = IO.binwrite(file, chunk)
    write_file(Plug.Conn.read_part_body(conn, @read_opts), limit, file)
  end

  defp write_file({:ok, chunk, conn}, limit, file) do
    limit = limit - byte_size(chunk)
    if limit < 0, do: raise(Plug.Parsers.RequestTooLargeError)
    :ok = IO.binwrite(file, chunk)
    {conn, limit}
  end

  defp part_kind(headers) do
    with {_, disposition} <- List.keyfind(headers, "content-disposition", 0),
         [_, params] <- :binary.split(disposition, ";"),
         %{"name" => name} = params <- Plug.Conn.Utils.params(params) do
      case params do
        %{"filename" => ""} ->
          :skip

        %{"filename" => filename} ->
          {:file, name, filename, content_type(headers)}

        _ ->
          {:field, name}
      end
    else
      _ -> :skip
    end
  end

  defp content_type(headers) do
    case List.keyfind(headers, "content-type", 0) do
      {_, value} -> value
      nil -> nil
    end
  end

  defp headers_size(headers),
    do: Enum.reduce(headers, 0, fn {k, v}, acc -> acc + byte_size(k) + byte_size(v) + 4 end)

  # Fields in the order they came, decoded like `Plug.Parsers.MULTIPART` does (`a[b]` nests),
  # and merged into params the way `Plug.Parsers` merges a body.
  defp with_params(conn, fields) do
    body =
      fields
      |> Enum.reverse()
      |> Enum.reduce(Plug.Conn.Query.decode_init(), &Plug.Conn.Query.decode_each/2)
      |> Plug.Conn.Query.decode_done()

    params =
      conn.query_params
      |> Map.merge(unfetched_to_map(conn.params))
      |> Map.merge(body)
      |> Map.merge(conn.path_params)

    %{conn | body_params: body, params: params}
  end

  defp unfetched_to_map(%Plug.Conn.Unfetched{}), do: %{}
  defp unfetched_to_map(map), do: map
end
