defmodule Termelix.SSH.SftpChannelLimitTest do
  @moduledoc """
  Listings against a server that refuses SFTP channels, the way OpenSSH does at `MaxSessions`
  (default 10). `:ssh_sftp.start_channel/2` passes that refusal through raw, as
  `{:open_error, 2, ~c"Connection refused", ~c"en"}`, and the stat fan-out only knew
  `{:ok, _}` / `{:error, _}`: it raised `CaseClauseError` (a 500), skipped its cleanup, and
  leaked the stat channels it had opened, so every later listing on that pooled connection
  failed too. The SPA now lists the main pane and the directory tree at the same time, which
  is two listings of 1 + 8 channels each on one connection.

  OTP's daemon option `max_channels` produces the same refusal (code 2) as `MaxSessions`.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts}
  alias Termelix.SSH.{Credential, Pool, Sftp}

  setup do
    {:ok, _} = Application.ensure_all_started(:ssh)
    Pool.stop_all()
    on_exit(fn -> Pool.stop_all() end)

    work =
      Path.join(System.tmp_dir!(), "termelix_sftp_limit_#{System.unique_integer([:positive])}")

    File.mkdir_p!(work)
    for n <- 1..40, do: File.write!(Path.join(work, "f#{n}.txt"), "x")
    on_exit(fn -> File.rm_rf(work) end)

    {:ok, user, _} =
      Accounts.register_user("limit-#{System.unique_integer([:positive])}", "password-123-abc")

    %{user: user, work: work}
  end

  defp daemon(max_channels) do
    dir = Path.join(System.tmp_dir!(), "termelix_sftp_keys_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    {_, 0} =
      System.cmd("ssh-keygen", [
        "-t",
        "ed25519",
        "-f",
        Path.join(dir, "ssh_host_ed25519_key"),
        "-N",
        "",
        "-q"
      ])

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        subsystems: [:ssh_sftpd.subsystem_spec([])],
        max_channels: max_channels
      )

    on_exit(fn ->
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    {:ok, info} = :ssh.daemon_info(daemon)
    Keyword.fetch!(info, :port)
  end

  defp host(user, port) do
    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "limited",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableFileManager: true
      })

    host
  end

  defp list(ctx, host), do: Sftp.list_directory(host.id, ctx.user.id, ctx.work)

  defp assert_full_listing(result) do
    assert {:ok, %{files: files, truncated: false}} = result
    assert length(files) == 40
    assert Enum.all?(files, &(&1.type == "file" and &1.size == 1))
  end

  # The pooled connection the listings use, found through the same builder they use.
  defp pooled_conn(ctx, host) do
    {:ok, decrypted} = Hosts.fetch_for_connect(host.id, ctx.user.id)
    {:ok, conn} = Pool.checkout(Credential.resolve(decrypted))
    conn
  end

  defp open_channels(conn) do
    case :ssh.connection_info(conn, [:channels]) do
      [channels: channels] -> length(channels)
      _ -> 0
    end
  end

  # A stopped channel leaves the connection's table when the peer confirms the close, which is
  # asynchronous; the bound is generous and only a leak can exhaust it.
  defp assert_channels_closed(conn, deadline \\ System.monotonic_time(:millisecond) + 2_000) do
    cond do
      open_channels(conn) == 0 ->
        :ok

      System.monotonic_time(:millisecond) > deadline ->
        flunk("#{open_channels(conn)} SFTP channels are still open on the pooled connection")

      true ->
        receive do
        after
          10 -> assert_channels_closed(conn, deadline)
        end
    end
  end

  test "a listing whose stat channels hit the limit part-way answers in full and leaks nothing",
       ctx do
    # Main channel + 4 stat channels fit; the next stat channel is refused part-way.
    host = host(ctx.user, daemon(5))

    assert_full_listing(list(ctx, host))
    conn = pooled_conn(ctx, host)
    assert_channels_closed(conn)

    # The connection still lists, with its full fan-out.
    assert_full_listing(list(ctx, host))
    assert_channels_closed(conn)
  end

  test "two listings at once on one connection both answer in full", ctx do
    # OpenSSH's default MaxSessions.
    host = host(ctx.user, daemon(10))

    results =
      [Task.async(fn -> list(ctx, host) end), Task.async(fn -> list(ctx, host) end)]
      |> Task.await_many(30_000)

    Enum.each(results, &assert_full_listing/1)
    assert_full_listing(list(ctx, host))
    assert_channels_closed(pooled_conn(ctx, host))
  end

  test "a refused MAIN channel falls back to a dedicated connection", ctx do
    host = host(ctx.user, daemon(2))
    conn = pooled_conn(ctx, host)

    # Another holder (another listing, a download) has both channels of the pooled connection.
    held = for _ <- 1..2, do: elem(:ssh_sftp.start_channel(conn, timeout: 5_000), 1)
    on_exit(fn -> Enum.each(held, &:ssh_sftp.stop_channel/1) end)

    assert_full_listing(list(ctx, host))
  end
end
