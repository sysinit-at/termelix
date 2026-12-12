defmodule TermelixWeb.DownloadStreamRoutingTest do
  @moduledoc """
  `POST /ssh/file_manager/ssh/downloadFileStream` answers raw bytes
  (`application/octet-stream`), so a client that asks for exactly that must get past content
  negotiation.

  The route used to sit on the `:api` pipeline, which is `plug :accepts, ["json"]`. A client
  whose `Accept` named only `application/octet-stream` got **406 before the controller ran**.
  The native macOS client found it and has to send `application/json, application/octet-stream`
  to work around it.

  The negotiation requests are unauthenticated on purpose, as in `sse_routing_test.exs`:
  `:accepts` runs before `:authenticated`, so a 406 still wins if the pipeline is wrong, and a 401
  proves the request reached the auth plug. One signed-in request checks that an error under the
  `bin` format is still a JSON body.
  """
  use TermelixWeb.ConnCase, async: false

  @route "/ssh/file_manager/ssh/downloadFileStream"

  test "an octet-stream Accept header reaches auth instead of 406", %{conn: conn} do
    conn =
      conn
      |> put_req_header("accept", "application/octet-stream")
      |> post(@route, %{sessionId: "1", path: "/etc/hostname"})

    assert conn.status == 401
  end

  test "a plain JSON client still reaches auth", %{conn: conn} do
    conn =
      conn
      |> put_req_header("accept", "application/json")
      |> post(@route, %{sessionId: "1", path: "/etc/hostname"})

    assert conn.status == 401
  end

  test "the workaround header the macOS client sends still works", %{conn: conn} do
    conn =
      conn
      |> put_req_header("accept", "application/json, application/octet-stream")
      |> post(@route, %{sessionId: "1", path: "/etc/hostname"})

    assert conn.status == 401
  end

  # Past auth, under format `bin`: an error before the first chunk is still a JSON body.
  test "a signed-in bytes-only client gets a JSON error for an unknown session", %{conn: conn} do
    password = "correct horse battery staple"
    username = "dl-auth-#{System.unique_integer([:positive])}"
    conn |> post("/users/create", %{username: username, password: password}) |> json_response(200)
    login = build_conn() |> post("/users/login", %{username: username, password: password})
    %{"jwt" => %{value: token}} = login.resp_cookies

    resp =
      build_conn()
      |> put_req_header("authorization", "Bearer #{token}")
      |> put_req_header("accept", "application/octet-stream")
      |> post(@route, %{sessionId: "999999999", path: "/etc/hostname"})

    assert resp.status in [400, 403, 404]
    assert %{"error" => message} = Jason.decode!(resp.resp_body)
    assert is_binary(message)
  end

  # Pins the mechanism: the sibling JSON route still refuses a bytes-only client, so the tests
  # above prove the download route's own pipeline, not a lenient `:accepts`.
  test "the control: the JSON download route still refuses octet-stream only", %{conn: conn} do
    assert_raise Phoenix.NotAcceptableError, fn ->
      conn
      |> put_req_header("accept", "application/octet-stream")
      |> post("/ssh/file_manager/ssh/downloadFile", %{sessionId: "1", path: "/etc/hostname"})
    end
  end
end
