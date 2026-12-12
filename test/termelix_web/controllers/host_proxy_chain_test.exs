defmodule TermelixWeb.HostProxyChainTest do
  @moduledoc """
  The SOCKS5 proxy chain's node passwords are write-only secrets: encrypted at rest in
  `socks5_proxy_chain_secrets`, never returned (only a per-node `hasPassword`), replace-only per
  node on update, moved out of the clear column by `Termelix.Hosts.ChainSecretMigration`, and
  readable by a connect path through `Termelix.Hosts.proxy_chain_for_connect/1`.
  """
  use TermelixWeb.ConnCase

  import Ecto.Query, only: [from: 2]

  alias Termelix.{Accounts, Hosts, Repo, UserDataExport}
  alias Termelix.Hosts.ChainSecretMigration
  alias Termelix.Schema.Host

  @password "correct horse battery staple"

  setup do
    {token, user} = register_and_login("alice", @password)
    %{token: token, user: user}
  end

  defp chain_host(chain, overrides \\ %{}) do
    Map.merge(
      %{
        name: "chained",
        ip: "10.0.0.9",
        port: 22,
        username: "root",
        authType: "password",
        useSocks5: true,
        socks5Host: nil,
        socks5ProxyChain: chain
      },
      overrides
    )
  end

  defp proxy(host, extra \\ %{}),
    do: Map.merge(%{host: host, port: 1080, type: "socks5", username: "pu"}, extra)

  defp create(token, chain) do
    authed(token) |> post_json("/host/db/host", chain_host(chain)) |> json_response(200)
  end

  defp connect_chain(id, user) do
    {:ok, host} = Hosts.fetch_for_connect(id, user.id)
    Hosts.proxy_chain_for_connect(host)
  end

  test "GET and list never contain a node password, only hasPassword", %{token: token} do
    created = create(token, [proxy("p1", %{password: "n0de-s3cret"}), proxy("p2")])

    for body <- [
          created,
          authed(token) |> get("/host/db/host/#{created["id"]}") |> json_response(200),
          authed(token) |> get("/host/db/host") |> json_response(200) |> hd()
        ] do
      refute Jason.encode!(body) =~ "n0de-s3cret"

      assert [%{"host" => "p1", "hasPassword" => true}, %{"hasPassword" => false}] =
               body["socks5ProxyChain"]

      refute Enum.any?(body["socks5ProxyChain"], &Map.has_key?(&1, "password"))
      refute Map.has_key?(body, "socks5ProxyChainSecrets")
    end
  end

  test "the secret is encrypted at rest, not in the clear column", %{token: token} do
    %{"id" => id} = create(token, [proxy("p1", %{password: "n0de-s3cret"})])

    stored = Repo.get(Host, id)
    refute stored.socks5ProxyChain =~ "n0de-s3cret"
    refute stored.socks5ProxyChainSecrets =~ "n0de-s3cret"
    assert String.starts_with?(stored.socks5ProxyChainSecrets, "{")
  end

  test "PUT keeps, replaces and drops node secrets", %{token: token, user: user} do
    %{"id" => id} =
      create(token, [proxy("p1", %{password: "one"}), proxy("p2", %{password: "two"})])

    # The SPA echoes the GET shape back: no password, hasPassword true. Both keep.
    put = fn chain ->
      authed(token) |> put_json("/host/db/host/#{id}", chain_host(chain)) |> json_response(200)
    end

    put.([proxy("p1", %{hasPassword: true}), proxy("p2", %{password: ""})])
    assert Enum.map(connect_chain(id, user), & &1.password) == ["one", "two"]

    # A typed password replaces only its node.
    put.([proxy("p1"), proxy("p2", %{password: "two-new"})])
    assert Enum.map(connect_chain(id, user), & &1.password) == ["one", "two-new"]

    # Removing the first node drops its secret and the second keeps its own.
    updated = put.([proxy("p2")])
    assert [%{host: "p2", password: "two-new"}] = connect_chain(id, user)
    assert [%{"hasPassword" => true}] = updated["socks5ProxyChain"]

    # Leaving chain mode clears the chain and every node secret.
    put_single = chain_host(nil, %{socks5Host: "single.proxy"})
    authed(token) |> put_json("/host/db/host/#{id}", put_single) |> json_response(200)
    stored = Repo.get(Host, id)
    assert stored.socks5ProxyChain == nil
    assert stored.socks5ProxyChainSecrets == nil
  end

  test "the connect path receives the decrypted secret", %{token: token, user: user} do
    %{"id" => id} = create(token, [proxy("p1", %{password: "n0de-s3cret"})])

    assert [%{host: "p1", port: 1080, username: "pu", password: "n0de-s3cret"}] =
             connect_chain(id, user)
  end

  test "bulk import stores node passwords encrypted", %{token: token, user: user} do
    row = chain_host([proxy("p9", %{password: "imp0rted"})], %{name: "imported"})

    authed(token) |> post_json("/host/bulk-import", %{hosts: [row]}) |> json_response(200)

    [host] = Repo.all(from h in Host, where: h.userId == ^user.id)
    refute host.socks5ProxyChain =~ "imp0rted"
    assert [%{password: "imp0rted"}] = connect_chain(host.id, user)
  end

  test "the user data export carries no clear node password", %{user: user} do
    {:ok, host} =
      Hosts.create_host(user.id, %{
        ip: "10.0.0.1",
        port: 22,
        username: "root",
        authType: "password"
      })

    legacy = Jason.encode!([%{"host" => "p1", "port" => 1080, "password" => "legacy-s3cret"}])
    Repo.update_all(from(h in Host, where: h.id == ^host.id), set: [socks5ProxyChain: legacy])

    {:ok, export} = UserDataExport.export_user_data(user.id, format: :encrypted)
    refute Jason.encode!(export) =~ "legacy-s3cret"
  end

  describe "ChainSecretMigration" do
    setup %{user: user} do
      {:ok, host} =
        Hosts.create_host(user.id, %{
          ip: "10.0.0.1",
          port: 22,
          username: "root",
          authType: "password"
        })

      legacy =
        Jason.encode!([
          %{"host" => "p1", "port" => 1080, "username" => "pu", "password" => "legacy-s3cret"},
          %{"host" => "p2", "port" => 1080, "password" => ""}
        ])

      Repo.update_all(from(h in Host, where: h.id == ^host.id), set: [socks5ProxyChain: legacy])
      %{host_id: host.id}
    end

    test "a clear-text row is never served before migration", %{token: token, host_id: id} do
      body = authed(token) |> get("/host/db/host/#{id}") |> json_response(200)
      refute Jason.encode!(body) =~ "legacy-s3cret"
      assert [%{"hasPassword" => true}, %{"hasPassword" => false}] = body["socks5ProxyChain"]
    end

    test "moves clear-text passwords into encrypted storage, idempotently", %{
      user: user,
      host_id: id
    } do
      assert %{migrated: 1, locked: 0} = ChainSecretMigration.run()

      stored = Repo.get(Host, id)
      refute stored.socks5ProxyChain =~ "password\""
      refute stored.socks5ProxyChainSecrets =~ "legacy-s3cret"
      assert [%{password: "legacy-s3cret"}, %{password: nil}] = connect_chain(id, user)

      assert %{migrated: 0, locked: 0} = ChainSecretMigration.run()
      assert Repo.get(Host, id) == stored
    end

    test "the boot job runs the sweep once and stops", %{user: user, host_id: id} do
      pid = start_supervised!({ChainSecretMigration, name: nil})
      ref = Process.monitor(pid)
      assert_receive {:DOWN, ^ref, :process, ^pid, :normal}

      assert [%{password: "legacy-s3cret"} | _] = connect_chain(id, user)
    end
  end

  defp register_and_login(username, password) do
    conn = build_conn()
    conn |> post("/users/create", %{username: username, password: password}) |> json_response(200)
    login = post(conn, "/users/login", %{username: username, password: password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end

  defp put_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> put(path, Jason.encode!(payload))
  end
end
