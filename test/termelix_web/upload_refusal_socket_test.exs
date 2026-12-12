defmodule TermelixWeb.UploadRefusalSocketTest do
  @moduledoc """
  A refused upload must reach the client as a 403 over a real socket, whatever the client does
  while it sends.

  The test adapter cannot show this. A browser or `URLSession` sends the whole body before it
  reads the response, and Bandit drains only one 8 MB read of a body the plug left unread before
  it closes the connection. The first version of the early policy check stopped reading at the
  refusal, so a refused 30 MB upload ended in a connection reset after about 12 MB, and the
  client never saw the `step_up_required` body the SPA's dialog reads. The parser now drains the
  refused body without keeping it.

  Loopback only. Behind the reverse proxy the proxy's own request buffering decides what the
  client sees; that is not covered here.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, Hosts, Settings, StepUp}

  @size 30 * 1_048_576
  @boundary "----refusalBoundary"

  setup_all do
    # A private listener in front of the same endpoint, as in `event_controller_test.exs`.
    {:ok, server} =
      Bandit.start_link(plug: TermelixWeb.Endpoint, scheme: :http, ip: {127, 0, 0, 1}, port: 0)

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    on_exit(fn -> if Process.alive?(server), do: Process.exit(server, :kill) end)
    %{port: port}
  end

  setup %{port: port} do
    StepUp.reset_all()

    {:ok, user, _} =
      Accounts.register_user("refusal-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, token, _} = Accounts.issue_login_session(user, "web", "refusal-test", false)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "guarded",
        ip: "127.0.0.1",
        port: 1,
        username: "tester",
        authType: "password",
        password: "secret",
        requireWebApproval: true
      })

    Settings.put_value("human_step_up_enabled", "true")
    on_exit(fn -> Settings.put_value("human_step_up_enabled", "false") end)
    %{port: port, token: token, host: host}
  end

  test "a client that sends the whole body before reading still gets the 403", ctx do
    {:ok, socket} = open(ctx)

    # Every byte, as a browser does, then the answer.
    assert :ok = send_file_bytes(socket, @size)
    assert :ok = :gen_tcp.send(socket, epilogue())

    response = read_response(socket)
    assert response =~ "HTTP/1.1 403"
    assert response =~ "step_up_required"
  end

  test "a client that reads early gets the 403 before it has sent the file", ctx do
    {:ok, socket} = open(ctx)
    assert :ok = :gen_tcp.send(socket, :binary.copy(<<0>>, 1_048_576))

    response = read_response(socket)
    assert response =~ "HTTP/1.1 403"
    assert response =~ "step_up_required"
  end

  defp open(ctx) do
    {:ok, socket} =
      :gen_tcp.connect(~c"127.0.0.1", ctx.port, [:binary, active: false, send_timeout: 10_000])

    prologue = prologue(ctx.host.id)
    length = byte_size(prologue) + @size + byte_size(epilogue())

    head =
      "POST /ssh/file_manager/ssh/uploadFileStream HTTP/1.1\r\nHost: localhost\r\n" <>
        "Authorization: Bearer #{ctx.token}\r\n" <>
        "Content-Type: multipart/form-data; boundary=#{@boundary}\r\n" <>
        "Content-Length: #{length}\r\n\r\n"

    :ok = :gen_tcp.send(socket, head <> prologue)
    {:ok, socket}
  end

  defp prologue(host_id) do
    IO.iodata_to_binary([
      "--#{@boundary}\r\n",
      ~s(Content-Disposition: form-data; name="sessionId"\r\n\r\n),
      "#{host_id}\r\n--#{@boundary}\r\n",
      ~s(Content-Disposition: form-data; name="path"\r\n\r\n),
      "/tmp\r\n--#{@boundary}\r\n",
      ~s(Content-Disposition: form-data; name="file"; filename="big.bin"\r\n),
      "Content-Type: application/octet-stream\r\n\r\n"
    ])
  end

  defp epilogue, do: "\r\n--#{@boundary}--\r\n"

  defp send_file_bytes(socket, size) do
    chunk = :binary.copy(<<0>>, 65_536)

    Enum.reduce_while(1..div(size, 65_536), :ok, fn _, :ok ->
      case :gen_tcp.send(socket, chunk) do
        :ok -> {:cont, :ok}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  # Until the JSON body of the answer is in, or the connection ends.
  defp read_response(socket, acc \\ "") do
    if acc =~ ~r/\r\n\r\n.*\}/s do
      acc
    else
      case :gen_tcp.recv(socket, 0, 5_000) do
        {:ok, data} -> read_response(socket, acc <> data)
        {:error, _closed_or_timeout} -> acc
      end
    end
  end
end
