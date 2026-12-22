defmodule TermelixWeb.FileManagerUploadFlowTest do
  @moduledoc """
  HTTP coverage for `POST /ssh/file_manager/ssh/uploadFileStream`'s multipart size limit,
  exercised through the real endpoint. `sftp_test.exs`'s "controller action" tests call
  `FileManagerController.upload_file_stream/2` directly on a hand-built conn, which never
  runs `Plug.Parsers` at all — this is the only test that actually sends bytes through
  `endpoint.ex`'s multipart parser and its `:length` option.
  """
  use TermelixWeb.ConnCase

  @password "correct horse battery staple"
  @boundary "----termelixTestBoundary"

  describe "multipart upload size" do
    test "a body over Plug.Parsers.MULTIPART's 8 MB default reaches the controller, not a 413",
         %{conn: _c} do
      {token, _user} = register_and_login("uploader")

      boundary = "----termelixTestBoundary"
      # One byte over the *default* 8_000_000 :length Plug.Parsers.MULTIPART falls back to —
      # endpoint.ex raises it to 4 GB for this route, since uploads are streamed to the
      # remote host, never buffered whole.
      file_bytes = :binary.copy(<<0>>, 8_000_001)

      body =
        IO.iodata_to_binary([
          "--",
          boundary,
          "\r\n",
          ~s(Content-Disposition: form-data; name="sessionId"\r\n\r\n),
          # No host with this id — the request must reach the controller and fail there for
          # an ordinary reason, not get rejected by the parser before routing even happens.
          "999999999",
          "\r\n--",
          boundary,
          "\r\n",
          ~s(Content-Disposition: form-data; name="path"\r\n\r\n),
          "/tmp",
          "\r\n--",
          boundary,
          "\r\n",
          ~s(Content-Disposition: form-data; name="file"; filename="big.bin"\r\n),
          "Content-Type: application/octet-stream\r\n\r\n",
          file_bytes,
          "\r\n--",
          boundary,
          "--\r\n"
        ])

      resp =
        authed(token)
        |> put_req_header("content-type", "multipart/form-data; boundary=#{boundary}")
        |> post("/ssh/file_manager/ssh/uploadFileStream", body)

      # Never 413 — the parser accepted the whole body and the request reached the
      # controller, which then failed for the unrelated, ordinary reason that host
      # 999999999 doesn't exist.
      refute resp.status == 413
      assert resp.status in [400, 404]
    end

    # The endpoint's parser runs before routing and before `:authenticated`. With the upload
    # route's 4 GB limit set there, any client could send a 4 GB multipart body to ANY route,
    # signed in or not, and Plug wrote every byte to a temp file before the route answered.
    test "any other route refuses a multipart body over 8 MB before it is read in full" do
      body = multipart_body(:binary.copy(<<0>>, 8_000_001))

      assert_error_sent 413, fn ->
        build_conn()
        |> put_req_header("content-type", "multipart/form-data; boundary=#{@boundary}")
        |> post("/users/login", body)
      end
    end

    test "an unauthenticated upload is refused before its body is parsed" do
      resp =
        build_conn()
        |> put_req_header("content-type", "multipart/form-data; boundary=#{@boundary}")
        |> post("/ssh/file_manager/ssh/uploadFileStream", multipart_body("small"))

      assert resp.status == 401
      # Nothing parsed the body: no temp file was written for a caller nobody authenticated.
      assert %Plug.Conn.Unfetched{} = resp.body_params
    end
  end

  # `writeFile` carries the text of the file in a JSON body. Plug 1.21 lowered the default JSON
  # limit from 8 MB to 1 MB, which refused every save of a text file above that size.
  describe "JSON body size" do
    test "saving a text file above 1 MB reaches the controller, not a 413" do
      {token, _user} = register_and_login("writer")

      resp = write_file(token, String.duplicate("a line of text\n", 200_000))

      # Host 999999999 does not exist, so the controller refuses it for that ordinary reason.
      assert resp.status in [400, 404]
    end

    test "a JSON body over 8 MB is refused" do
      {token, _user} = register_and_login("writer")

      assert_error_sent 413, fn -> write_file(token, String.duplicate("a", 8_000_001)) end
    end
  end

  defp write_file(token, content) do
    body = Jason.encode!(%{sessionId: "999999999", path: "/tmp/big.txt", content: content})

    authed(token)
    |> put_req_header("content-type", "application/json")
    |> post("/ssh/file_manager/ssh/writeFile", body)
  end

  defp multipart_body(file_bytes) do
    IO.iodata_to_binary([
      "--",
      @boundary,
      "\r\n",
      ~s(Content-Disposition: form-data; name="sessionId"\r\n\r\n),
      "999999999",
      "\r\n--",
      @boundary,
      "\r\n",
      ~s(Content-Disposition: form-data; name="file"; filename="big.bin"\r\n),
      "Content-Type: application/octet-stream\r\n\r\n",
      file_bytes,
      "\r\n--",
      @boundary,
      "--\r\n"
    ])
  end

  defp register_and_login(username) do
    conn = build_conn()

    conn
    |> post("/users/create", %{username: username, password: @password})
    |> json_response(200)

    login = post(conn, "/users/login", %{username: username, password: @password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Termelix.Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")
end
