defmodule Termelix.SSH.ForwardTest do
  @moduledoc """
  What `Termelix.SSH.Forward` has to do itself since it replaced OTP's forward: flow control, a
  target that refuses, and the end of the connection. That it keeps the first bytes of the target
  is tested where it matters, in `jump_chain_test.exs` and `tunnel_test.exs`.
  """
  use ExUnit.Case, async: true

  alias Termelix.SSH.Forward

  setup do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_forward_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    key = Path.join(dir, "ssh_host_ed25519_key")
    {_, 0} = System.cmd("ssh-keygen", ["-t", "ed25519", "-f", key, "-N", "", "-q"])

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        tcpip_tunnel_in: true
      )

    on_exit(fn ->
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    {:ok, info} = :ssh.daemon_info(daemon)

    {:ok, conn} =
      :ssh.connect(~c"127.0.0.1", info[:port],
        user: ~c"tester",
        password: ~c"secret",
        silently_accept_hosts: true,
        save_accepted_host: false,
        user_interaction: false
      )

    {:ok, target} = :gen_tcp.listen(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])
    {:ok, target_port} = :inet.port(target)
    %{conn: conn, target: target, target_port: target_port}
  end

  test "carries more than one SSH window in each direction", ctx do
    {:ok, port} = Forward.to_server(ctx.conn, "127.0.0.1", 0, "127.0.0.1", ctx.target_port)
    client = dial(port)
    {:ok, server} = :gen_tcp.accept(ctx.target, 5_000)
    data = :crypto.strong_rand_bytes(4 * 1024 * 1024)

    for {from, to} <- [{client, server}, {server, client}] do
      sender = Task.async(fn -> :gen_tcp.send(from, data) end)
      assert {:ok, ^data} = :gen_tcp.recv(to, byte_size(data), 15_000)
      assert :ok = Task.await(sender)
    end
  end

  test "closes the client when the target refuses, and keeps listening", ctx do
    {:ok, port} = Forward.to_server(ctx.conn, "127.0.0.1", 0, "127.0.0.1", ctx.target_port)
    :gen_tcp.close(ctx.target)

    for _ <- 1..2, do: assert({:error, :closed} = :gen_tcp.recv(dial(port), 0, 5_000))
  end

  test "the end of the connection closes the clients and frees the port", ctx do
    {:ok, port} = Forward.to_server(ctx.conn, "127.0.0.1", 0, "127.0.0.1", ctx.target_port)
    client = dial(port)
    {:ok, _server} = :gen_tcp.accept(ctx.target, 5_000)
    # The listener process watches the connection; its end is the signal that the port is free.
    {:monitored_by, watchers} = Process.info(ctx.conn, :monitored_by)
    refs = for pid <- watchers, is_pid(pid), do: Process.monitor(pid)

    :ssh.close(ctx.conn)

    assert {:error, :closed} = :gen_tcp.recv(client, 0, 5_000)
    for ref <- refs, do: assert_receive({:DOWN, ^ref, :process, _pid, _reason}, 5_000)
    assert {:error, :econnrefused} = :gen_tcp.connect({127, 0, 0, 1}, port, [], 5_000)
  end

  test "reports a port that is in use", ctx do
    assert {:error, :eaddrinuse} =
             Forward.to_server(ctx.conn, "127.0.0.1", ctx.target_port, "127.0.0.1", 1)
  end

  test "reports a connection that is already closed", ctx do
    ref = Process.monitor(ctx.conn)
    :ssh.close(ctx.conn)
    assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000

    assert {:error, :closed} =
             Forward.to_server(ctx.conn, "127.0.0.1", 0, "127.0.0.1", ctx.target_port)
  end

  defp dial(port) do
    {:ok, sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, {:active, false}], 5_000)
    sock
  end
end
