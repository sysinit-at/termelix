defmodule TermelixWeb.AgentScriptController do
  @moduledoc """
  Serves the `tmx` CLI (`priv/agent/tmx`) so an agent host can install it from the server it
  talks to: `GET /agent/tmx` and its checksum, `GET /agent/tmx.sha256`.

  No authentication: the script is static, holds no secret (the URL and the API key come from
  the caller's environment), and a host that has no key yet must be able to fetch it.

  The script is read at COMPILE time and embedded here, so the release carries it whatever ends
  up in its `priv` and serving it costs no file read. Its `TMX_VERSION="dev"` line is replaced
  with this build's version first, so `tmx version` names the server it came from, and the
  published SHA-256 is the checksum of exactly the bytes served.
  """
  use TermelixWeb, :controller

  @source Path.expand("../../../priv/agent/tmx", __DIR__)
  @external_resource @source

  @placeholder ~s(TMX_VERSION="dev")
  @version Mix.Project.config()[:version]

  raw = File.read!(@source)

  unless String.contains?(raw, @placeholder) do
    raise "#{@source} lost its #{@placeholder} line, which `tmx version` and this controller rely on"
  end

  @script String.replace(raw, @placeholder, ~s(TMX_VERSION="#{@version}"), global: false)
  @sha256 :sha256 |> :crypto.hash(@script) |> Base.encode16(case: :lower)
  @etag ~s("#{@sha256}")

  @doc "The script, with its checksum as the ETag and in `X-Checksum-SHA256`."
  def script(conn, _params) do
    conn =
      conn
      |> put_resp_header("etag", @etag)
      |> put_resp_header("x-checksum-sha256", @sha256)
      # Revalidate every time: a cached copy of an older script is exactly what the ETag is for.
      |> put_resp_header("cache-control", "no-cache")

    if @etag in get_req_header(conn, "if-none-match") do
      send_resp(conn, 304, "")
    else
      conn
      |> put_resp_content_type("text/x-shellscript")
      |> send_resp(200, @script)
    end
  end

  @doc "`<sha256>  tmx`, the line `sha256sum -c` reads."
  def checksum(conn, _params) do
    conn
    |> put_resp_header("cache-control", "no-cache")
    |> put_resp_content_type("text/plain")
    |> send_resp(200, "#{@sha256}  tmx\n")
  end

  @doc false
  def sha256, do: @sha256

  @doc false
  def version, do: @version
end
