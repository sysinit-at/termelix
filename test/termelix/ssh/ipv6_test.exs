defmodule Termelix.SSH.IPv6Test do
  @moduledoc """
  A host stored with an IPv6 literal must be dialled.

  `:ssh.connect/4` and `:gen_tcp.connect/4` look a charlist host up in the `inet` family only,
  so `~c"::1"` answered `:nxdomain` before a packet left. Every host with an IPv6 address was
  shown offline and no terminal, file manager or tunnel could reach it. The loopback daemon
  and listener here are real, so the tests fail on `:nxdomain` and pass on a connection.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts, Metrics}
  alias Termelix.SSH.{ConnectOpts, Pool}

  @loopback {0, 0, 0, 0, 0, 0, 0, 1}

  describe "ConnectOpts.dial_host/1" do
    test "an IPv6 literal becomes its address tuple, with or without brackets" do
      assert ConnectOpts.dial_host("::1") == @loopback
      assert ConnectOpts.dial_host("[::1]") == @loopback
      assert ConnectOpts.dial_host(" 2001:db8::10 ") == {0x2001, 0xDB8, 0, 0, 0, 0, 0, 0x10}
    end

    test "names and IPv4 literals stay charlists, as every caller passed them before" do
      assert ConnectOpts.dial_host("10.0.0.5") == ~c"10.0.0.5"
      assert ConnectOpts.dial_host("db.example.com") == ~c"db.example.com"
    end
  end

  describe "the reachability ping" do
    setup do
      {:ok, user, _} =
        Accounts.register_user("v6-#{System.unique_integer([:positive])}", "password-123-abc")

      {:ok, socket} = :gen_tcp.listen(0, [:inet6, ip: @loopback])
      {:ok, port} = :inet.port(socket)
      on_exit(fn -> :gen_tcp.close(socket) end)
      %{user: user, port: port}
    end

    for ip <- ["::1", "[::1]"] do
      test "a host stored as #{ip} that listens is online", %{user: user, port: port} do
        {:ok, host} =
          Hosts.create_host(user.id, %{
            name: "v6",
            ip: unquote(ip),
            port: port,
            username: "tester",
            authType: "password",
            password: "secret",
            connectionType: "ssh"
          })

        assert Metrics.ping(host.id, user.id) == {:ok, :online}
      end
    end
  end

  describe "an SSH connection" do
    setup do
      dir = Path.join(System.tmp_dir!(), "termelix_v6_#{System.unique_integer([:positive])}")
      File.mkdir_p!(dir)

      {_, 0} =
        System.cmd(
          "ssh-keygen",
          ~w(-t ed25519 -N) ++ ["", "-q", "-f", "#{dir}/ssh_host_ed25519_key"]
        )

      {:ok, daemon} =
        :ssh.daemon(@loopback, 0,
          system_dir: String.to_charlist(dir),
          user_passwords: [{~c"tester", ~c"secret"}],
          auth_methods: ~c"password"
        )

      {:ok, info} = :ssh.daemon_info(daemon)

      on_exit(fn ->
        :ssh.stop_daemon(daemon)
        File.rm_rf(dir)
      end)

      %{port: Keyword.fetch!(info, :port)}
    end

    test "reaches a daemon on an IPv6 address", %{port: port} do
      opts = %{host: "::1", port: port, username: "tester", password: "secret"}

      assert {:ok, conn} = Pool.fresh_conn(opts)
      :ssh.close(conn)
    end
  end
end
