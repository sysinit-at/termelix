defmodule TermelixWeb.DownloadAbortSocketTest do
  @moduledoc """
  A download that the SSH host breaks off must not look complete.

  `downloadFileStream` answers with a chunked body and no length, so the final chunk is the only
  thing that tells a client the file is whole. The controller used to return the conn after a
  failed read, Bandit wrote the final chunk, and the browser saved a cut-off file as a success.

  This needs a real socket: the test adapter collects chunks and has no final one. Loopback only.
  A reverse proxy that sees the upstream end early ends the client's connection as well.
  """
  use TermelixWeb.ConnCase, async: false

  import ExUnit.CaptureLog

  alias Termelix.{Accounts, Hosts}
  alias Termelix.SSH.Pool

  @final_chunk "\r\n0\r\n\r\n"
  # Far more than the sockets between the server and this test can hold, so the server is still
  # reading from the SSH host when the host goes away.
  @size 256 * 1_048_576

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssh)

    {:ok, server} =
      Bandit.start_link(plug: TermelixWeb.Endpoint, scheme: :http, ip: {127, 0, 0, 1}, port: 0)

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    on_exit(fn -> if Process.alive?(server), do: Process.exit(server, :kill) end)
    %{port: port}
  end

  setup do
    Pool.stop_all()
    dir = Path.join(System.tmp_dir!(), "termelix_abort_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf(dir) end)

    key = Path.join(dir, "ssh_host_ed25519_key")
    {_, 0} = System.cmd("ssh-keygen", ["-t", "ed25519", "-f", key, "-N", "", "-q"])

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        subsystems: [:ssh_sftpd.subsystem_spec([])]
      )

    # One test stops it itself.
    on_exit(fn -> if Process.alive?(daemon), do: :ssh.stop_daemon(daemon) end)
    {:ok, info} = :ssh.daemon_info(daemon)

    {:ok, user, _} =
      Accounts.register_user("abort-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, token, _} = Accounts.issue_login_session(user, "web", "abort-test", false)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "files",
        ip: "127.0.0.1",
        port: info[:port],
        username: "tester",
        authType: "password",
        password: "secret"
      })

    %{daemon: daemon, token: token, host: host, dir: dir}
  end

  test "a host that goes away ends the connection without the final chunk", ctx do
    path = Path.join(ctx.dir, "big.bin")
    write_sparse(path, @size)

    log =
      capture_log(fn ->
        socket = request(ctx, path)
        {:ok, head} = :gen_tcp.recv(socket, 0, 10_000)
        assert head =~ "HTTP/1.1 200"

        :ok = :ssh.stop_daemon(ctx.daemon)

        {received, tail} = read_to_end(socket, byte_size(head), head)
        assert received < @size
        refute String.ends_with?(tail, @final_chunk)
      end)

    assert log =~ "the SSH host stopped sending the file"
  end

  test "a complete download ends with the final chunk", ctx do
    path = Path.join(ctx.dir, "small.bin")
    File.write!(path, "all of it")

    socket = request(ctx, path)
    {_received, tail} = read_to_end(socket, 0, "")
    assert tail =~ "all of it"
    assert String.ends_with?(tail, @final_chunk)
  end

  defp request(ctx, path) do
    {:ok, socket} = :gen_tcp.connect(~c"127.0.0.1", ctx.port, [:binary, active: false])
    body = Jason.encode!(%{sessionId: to_string(ctx.host.id), path: path})

    :ok =
      :gen_tcp.send(
        socket,
        "POST /ssh/file_manager/ssh/downloadFileStream HTTP/1.1\r\nHost: localhost\r\n" <>
          "Authorization: Bearer #{ctx.token}\r\nConnection: close\r\n" <>
          "Content-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n\r\n" <> body
      )

    socket
  end

  # The number of bytes until the server closes, and the last ones.
  defp read_to_end(socket, received, tail) do
    case :gen_tcp.recv(socket, 0, 20_000) do
      {:ok, data} ->
        tail = tail <> data
        keep = min(byte_size(tail), 4096)
        tail = binary_part(tail, byte_size(tail) - keep, keep)
        read_to_end(socket, received + byte_size(data), tail)

      {:error, :closed} ->
        {received, tail}
    end
  end

  defp write_sparse(path, size) do
    {:ok, file} = :file.open(path, [:write, :raw])
    {:ok, _} = :file.position(file, size - 1)
    :ok = :file.write(file, <<0>>)
    :ok = :file.close(file)
  end
end
