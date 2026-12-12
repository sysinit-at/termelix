defmodule TermelixWeb.SpaFallbackTest do
  @moduledoc """
  The SPA fallback (`get "/*path"`) must answer browser navigations and plain `curl`, and must
  not answer API clients.

  It answered every unmatched GET with `index.html` and 200, so an API client calling a route
  the server does not have got HTML it could not parse instead of a 404. The SPA's axios
  clients read `[]` from such answers (`/open-tabs/active-sessions` was that bug, ARCHITECTURE_
  REVIEW defect 26), and a client could not tell "no such route" from "empty result".

  The Accept headers below are the ones the clients really send: browsers and WebViews
  navigate with `text/html`, axios sends `application/json, text/plain, */*`, the macOS client
  sends `application/json`, and curl and wget send `*/*`.

  The SPA bundle is not built in the test environment, so the fallback answers with its
  plain-text placeholder. What matters here is 200 from the fallback versus the 404 JSON.
  """
  use TermelixWeb.ConnCase, async: true

  @browser "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
  @axios "application/json, text/plain, */*"
  @curl "*/*"

  defp get_with(conn, path, accept) do
    conn = if accept, do: put_req_header(conn, "accept", accept), else: conn
    get(conn, path)
  end

  defp assert_not_found_json(conn) do
    assert conn.status == 404

    assert {"content-type", "application/json" <> _} =
             List.keyfind(conn.resp_headers, "content-type", 0)

    assert Jason.decode!(conn.resp_body) == %{"error" => "Not found", "code" => "ROUTE_NOT_FOUND"}
  end

  describe "the SPA still loads" do
    test "a browser navigation to /", %{conn: conn} do
      assert get_with(conn, "/", @browser).status == 200
    end

    test "a browser navigation to a deep link", %{conn: conn} do
      assert get_with(conn, "/login", @browser).status == 200
    end

    # A navigation under an API prefix is still a navigation: the operator typed or bookmarked
    # it, and the SPA is what can answer.
    test "a browser navigation under an API prefix", %{conn: conn} do
      assert get_with(conn, "/users/no-such-route", @browser).status == 200
    end

    test "plain curl on / and on a deep link", %{conn: conn} do
      assert get_with(conn, "/", @curl).status == 200
      assert get_with(build_conn(), "/login", @curl).status == 200
      assert get_with(build_conn(), "/login", nil).status == 200
    end
  end

  describe "an API client gets 404 JSON" do
    test "missing bundles and fonts never get a successful HTML response" do
      for path <- ["/assets/old-build.js", "/fonts/no-such-font.ttf", "/icons/missing.png"],
          accept <- [@curl, @browser, nil] do
        response = get_with(build_conn(), path, accept)
        assert_not_found_json(response)
        assert get_resp_header(response, "cache-control") == ["no-store"]
      end
    end

    test "axios on an unmatched route under an API prefix", %{conn: conn} do
      assert_not_found_json(get_with(conn, "/users/no-such-route", @axios))
    end

    test "axios on an unmatched route anywhere", %{conn: conn} do
      assert_not_found_json(get_with(conn, "/database/export", @axios))
    end

    test "the macOS client's application/json", %{conn: conn} do
      assert_not_found_json(get_with(conn, "/open-tabs/active-sessions-v2", "application/json"))
    end

    test "curl or a header-less client under an API prefix", %{conn: conn} do
      assert_not_found_json(get_with(conn, "/agent/no-such-verb", @curl))
      assert_not_found_json(get_with(build_conn(), "/agent/no-such-verb", nil))
    end

    # An MCP client may open the optional SSE channel with a GET. It used to get the SPA.
    test "an MCP client's optional SSE GET", %{conn: conn} do
      assert_not_found_json(get_with(conn, "/mcp", "text/event-stream"))
    end

    test "HEAD answers the same status", %{conn: conn} do
      conn = conn |> put_req_header("accept", @axios) |> head("/users/no-such-route")
      assert conn.status == 404
    end
  end

  test "matched routes are untouched", %{conn: conn} do
    assert get_with(conn, "/health", @curl).status == 200
    assert get_with(build_conn(), "/agent/tmx", @curl).status == 200
  end
end
