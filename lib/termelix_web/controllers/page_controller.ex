defmodule TermelixWeb.PageController do
  @moduledoc """
  Serves the React SPA's index.html for the root and any client-side route that the API
  router did not match, and answers API clients with a 404 instead.

  Static assets are served earlier by `Plug.Static`. Missing assets get a 404, including
  scripts fetched with `*/*` after a deployment. Other GETs (and HEADs, which
  `Plug.Head` turns into GETs) that no route matched reach here. The SPA keeps its state in
  the query string on `/`, so a deep link is any path, and a bookmarked or typed one must load.
  An API client that calls a route this server does not have must get a 404 it can read, not
  HTML with a 200: axios clients turned that into an empty result.

  The request decides by its `Accept` header, which every client here sets in a known way:

    * names `text/html`, `application/xhtml+xml` or `text/*` (browsers, WebViews, the service
      worker's navigations): the SPA;
    * names only other types (axios sends `application/json, text/plain, */*`, the macOS
      client `application/json`): 404 JSON;
    * absent or only `*/*` (curl, wget, a plain `fetch`): 404 JSON when the path's first
      segment is one the router serves (`/users`, `/agent`, ...), the SPA otherwise, so
      `curl https://host/` and `curl https://host/login` still get the page.
  """
  use Phoenix.Controller, formats: [:html]

  def index(conn, _params) do
    if spa?(conn), do: send_spa(conn), else: not_found(conn)
  end

  defp send_spa(conn) do
    path = Path.join(:code.priv_dir(:termelix), "static/spa/index.html")

    if File.exists?(path) do
      conn
      |> put_resp_header("content-type", "text/html; charset=utf-8")
      # index.html is the deploy manifest for the fingerprinted assets — never cache it.
      |> put_resp_header("cache-control", "no-cache")
      |> Plug.Conn.send_file(200, path)
    else
      conn
      |> put_resp_content_type("text/plain")
      |> Plug.Conn.send_resp(
        200,
        "Termelix (BEAM) backend is running. Build the frontend to serve the UI."
      )
    end
  end

  defp not_found(conn) do
    conn
    |> put_status(404)
    |> json(%{error: "Not found", code: "ROUTE_NOT_FOUND"})
  end

  @doc false
  # Public so the rule can be tested without a request.
  @spec spa?(Plug.Conn.t()) :: boolean()
  @static_paths TermelixWeb.static_paths()
  def spa?(%{path_info: [first | _]}) when first in @static_paths, do: false

  def spa?(conn) do
    case accept_kind(Plug.Conn.get_req_header(conn, "accept")) do
      :html -> true
      :other -> false
      :any -> not api_prefix?(conn.path_info)
    end
  end

  @html_types ["text/html", "application/xhtml+xml", "text/*"]

  defp accept_kind(headers) do
    types =
      headers
      |> Enum.flat_map(&String.split(&1, ","))
      |> Enum.map(fn range ->
        range |> String.split(";") |> hd() |> String.trim() |> String.downcase()
      end)
      |> Enum.reject(&(&1 == ""))

    cond do
      Enum.any?(types, &(&1 in @html_types)) -> :html
      Enum.all?(types, &(&1 == "*/*")) -> :any
      true -> :other
    end
  end

  defp api_prefix?([first | _rest]), do: MapSet.member?(api_prefixes(), first)
  defp api_prefix?([]), do: false

  # The first path segments the router serves, read from the router itself so a new API scope
  # counts without a second list to keep in step. Computed once per node; routes are fixed at
  # compile time.
  defp api_prefixes do
    case :persistent_term.get({__MODULE__, :api_prefixes}, nil) do
      nil ->
        prefixes =
          TermelixWeb.Router.__routes__()
          |> Enum.map(&(&1.path |> String.split("/", trim: true) |> List.first()))
          |> Enum.reject(&(is_nil(&1) or String.starts_with?(&1, "*")))
          |> MapSet.new()

        :persistent_term.put({__MODULE__, :api_prefixes}, prefixes)
        prefixes

      prefixes ->
        prefixes
    end
  end
end
