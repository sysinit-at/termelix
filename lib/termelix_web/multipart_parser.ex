defmodule TermelixWeb.MultipartParser do
  @moduledoc """
  The endpoint's multipart parser.

  `Plug.Parsers` in `TermelixWeb.Endpoint` runs before routing and before authentication, so
  its limit applies to every request, signed in or not, and Plug writes every file part to a
  temp file while it reads. The limits there are Plug's defaults: 8 MB for the files and 1 MB
  for the form fields, which stay in memory.

  The one route that takes large multipart bodies, `uploadFileStream`, is left unparsed here:
  its `:upload` router pipeline parses it after `:authenticated`, with the 4 GB limit. When
  this parser passes, `Plug.Parsers` leaves `body_params` unfetched, which is what lets the
  second parser run.
  """
  @behaviour Plug.Parsers

  @multipart Plug.Parsers.MULTIPART

  # Matched on `path_info`, the same segments the router matches, so the route and this
  # exception cannot disagree about which request is the upload.
  @upload_path ["ssh", "file_manager", "ssh", "uploadFileStream"]

  @impl true
  def init(opts), do: @multipart.init(opts)

  @impl true
  def parse(%Plug.Conn{path_info: @upload_path} = conn, "multipart", _subtype, _headers, _opts),
    do: {:next, conn}

  def parse(conn, type, subtype, headers, opts),
    do: @multipart.parse(conn, type, subtype, headers, opts)
end
