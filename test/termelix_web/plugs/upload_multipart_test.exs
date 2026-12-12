defmodule TermelixWeb.Plugs.UploadMultipartTest do
  @moduledoc """
  `UploadMultipart` replaces `Plug.Parsers.MULTIPART` on the upload route, so it must give the
  controller the same params, keep the size cap, and run its check only before the first file.
  """
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test

  alias TermelixWeb.Plugs.UploadMultipart

  @boundary "----unitBoundary"

  # Test hooks for `:before_file`. The test pid rides in the conn's assigns.
  def refuse(conn) do
    send(conn.assigns.test_pid, {:checked, conn.params})
    conn |> send_resp(403, "no") |> halt()
  end

  def allow(conn) do
    send(conn.assigns.test_pid, {:checked, conn.params})
    conn
  end

  defp body(parts) do
    IO.iodata_to_binary([
      Enum.map(parts, fn
        {:field, name, value} ->
          [
            "--",
            @boundary,
            "\r\n",
            ~s(Content-Disposition: form-data; name="#{name}"\r\n\r\n),
            value,
            "\r\n"
          ]

        {:file, name, filename, bytes} ->
          [
            "--",
            @boundary,
            "\r\n",
            ~s(Content-Disposition: form-data; name="#{name}"; filename="#{filename}"\r\n),
            "Content-Type: application/octet-stream\r\n\r\n",
            bytes,
            "\r\n"
          ]
      end),
      "--",
      @boundary,
      "--\r\n"
    ])
  end

  defp request(body) do
    conn(:post, "/ssh/file_manager/ssh/uploadFileStream?q=1", body)
    |> put_req_header("content-type", "multipart/form-data; boundary=#{@boundary}")
    |> assign(:test_pid, self())
  end

  defp run(conn, hook, length \\ 4_000_000_000) do
    UploadMultipart.call(
      conn,
      UploadMultipart.init(length: length, before_file: {__MODULE__, hook})
    )
  end

  test "gives the same params as Plug.Parsers.MULTIPART" do
    b =
      body([
        {:field, "sessionId", "7"},
        {:field, "path", "/tmp"},
        {:field, "meta[kind]", "x"},
        {:file, "file", "a.bin", "hello"}
      ])

    ours = run(request(b), :allow)

    theirs =
      Plug.Parsers.call(
        request(b),
        Plug.Parsers.init(parsers: [:multipart], pass: ["*/*"])
      )

    strip = fn params -> Map.update!(params, "file", &Map.delete(&1, :path)) end
    assert strip.(ours.params) == strip.(theirs.params)
    assert ours.params["q"] == "1"
    assert File.read!(ours.params["file"].path) == "hello"
  end

  test "runs the check once, before the file, with the fields read so far" do
    b =
      body([
        {:field, "sessionId", "7"},
        {:file, "file", "a.bin", "x"},
        {:file, "two", "b.bin", "y"}
      ])

    run(request(b), :allow)

    assert_received {:checked, %{"sessionId" => "7"} = params}
    refute Map.has_key?(params, "file")
    refute_received {:checked, _}
  end

  test "a refusal parses no file part and drains the rest" do
    conn =
      run(
        request(
          body([
            {:field, "sessionId", "7"},
            {:file, "file", "a.bin", :binary.copy("z", 3_000_000)}
          ])
        ),
        :refuse
      )

    assert conn.halted and conn.status == 403
    refute Map.has_key?(conn.params, "file")
    {Plug.Adapters.Test.Conn, %{req_body: unread}} = conn.adapter
    assert unread == ""
  end

  test "fields after the file reach the check without them, and the body is read in full" do
    b = body([{:file, "file", "a.bin", "x"}, {:field, "sessionId", "7"}])
    conn = run(request(b), :allow)

    assert_received {:checked, params}
    refute Map.has_key?(params, "sessionId")
    assert conn.params["sessionId"] == "7"
  end

  test "keeps the size cap" do
    b = body([{:field, "sessionId", "7"}, {:file, "file", "a.bin", :binary.copy("z", 2_000)}])

    assert_raise Plug.Parsers.RequestTooLargeError, fn -> run(request(b), :allow, 1_000) end
  end

  test "leaves a body that is not multipart alone" do
    conn =
      conn(:post, "/x", ~s({"a":1}))
      |> put_req_header("content-type", "application/json")
      |> run(:refuse)

    refute conn.halted
    assert %Plug.Conn.Unfetched{} = conn.body_params
  end
end
