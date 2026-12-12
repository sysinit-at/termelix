defmodule TermelixWeb.SseRoutingTest do
  @moduledoc """
  Both server-sent-event endpoints must be reachable by a browser's native `EventSource`.

  `EventSource` sends `Accept: text/event-stream`. The `:api` pipeline is
  `plug :accepts, ["json"]`, which answers that with **406 Not Acceptable before the
  controller runs** — so an SSE route wired into `:api` is unreachable from a browser no
  matter how correct the controller behind it is. That is what had happened to the tunnel
  status stream: the SPA's `EventSource` never got past content negotiation, silently fell
  back to its poll, and nothing in the server logs said why.

  These requests are deliberately UNAUTHENTICATED. `:accepts` runs before `:authenticated`,
  so a 406 would still win if the pipeline were wrong — while a 401 proves the request got
  past content negotiation and reached the auth plug. It also means the stream never opens,
  so the test cannot hang on a connection designed to be held forever.
  """
  use TermelixWeb.ConnCase, async: false

  @sse_routes ["/events", "/ssh/tunnel/status/stream"]

  for route <- @sse_routes do
    test "#{route} accepts text/event-stream (reaches auth rather than 406)", %{conn: conn} do
      conn =
        conn
        |> put_req_header("accept", "text/event-stream")
        |> get(unquote(route))

      refute conn.status == 406,
             "#{unquote(route)} rejected an EventSource Accept header at content negotiation; " <>
               "it needs the :sse pipeline, not :api"

      assert conn.status == 401
    end

    test "#{route} still accepts a plain JSON client", %{conn: conn} do
      conn =
        conn
        |> put_req_header("accept", "application/json")
        |> get(unquote(route))

      refute conn.status == 406
      assert conn.status == 401
    end
  end

  # Without this the tests above could pass for the wrong reason — if `:accepts` were lenient
  # about unknown media types, they would pass on the broken pipeline too. This pins that the
  # mechanism is real: an ordinary `:api` route genuinely refuses an EventSource.
  #
  # `Phoenix.NotAcceptableError` is what `plug :accepts` raises; the endpoint's error handler
  # renders it as 406 in production, and it propagates here. Either way the request never
  # reaches the controller, which is the point — so a misrouted SSE endpoint fails the tests
  # above by raising, not by quietly returning some other status.
  test "the control: an :api route DOES refuse text/event-stream", %{conn: conn} do
    assert_raise Phoenix.NotAcceptableError, fn ->
      conn
      |> put_req_header("accept", "text/event-stream")
      |> get("/ssh/tunnel/status")
    end
  end
end
