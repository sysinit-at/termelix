defmodule TermelixWeb.HostExportControllerTest do
  @moduledoc """
  `GET /host/db/hosts/export[?share=1]`: the file round-trips through `POST /host/bulk-import`
  (hosts, jump links, credential links, look) and never contains a secret in either mode.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Credentials, Hosts}

  @password "correct horse battery staple"

  # Every secret value the fixture stores. None may appear anywhere in an export.
  @secrets ~w(host-pw-1 key-pass-1 socks-pw-1 chain-pw-1 cred-pw-1)

  setup do
    {token, user} = register_and_login("alice", @password)
    %{token: token, user: user, key: private_key()}
  end

  defp seed(token, user, key) do
    {:ok, cred} =
      Credentials.create_credential(user.id, %{
        name: "deploy",
        authType: "password",
        username: "deployer",
        password: "cred-pw-1",
        usageCount: 0
      })

    bastion =
      create(token, %{
        name: "bastion",
        ip: "10.0.0.1",
        password: "host-pw-1",
        notes: "private note",
        pin: true,
        color: "#22c55e",
        icon: "shield",
        useSocks5: true,
        socks5Host: "proxy.internal",
        socks5Password: "socks-pw-1"
      })

    web =
      create(token, %{
        name: "web",
        ip: "10.0.0.2",
        authType: "key",
        key: key,
        keyPassword: "key-pass-1",
        jumpHosts: [%{hostId: bastion["id"]}],
        quickActions: [%{name: "x", snippetId: 1}]
      })

    db =
      create(token, %{
        name: "db",
        ip: "10.0.0.3",
        authType: "credential",
        credentialId: cred.id,
        useSocks5: true,
        socks5ProxyChain: [%{host: "p1", port: 1080, type: "socks5", password: "chain-pw-1"}],
        jumpHosts: [%{hostId: web["id"]}, %{hostId: 999_999}]
      })

    %{bastion: bastion, web: web, db: db}
  end

  test "Export all carries every host, no secret, and presence flags", ctx do
    %{token: token, user: user, key: key} = ctx
    %{bastion: bastion, web: web} = seed(token, user, key)

    export = token |> authed() |> get("/host/db/hosts/export") |> json_response(200)
    encoded = Jason.encode!(export)

    for secret <- [key | @secrets], do: refute(encoded =~ secret)
    refute encoded =~ "PRIVATE KEY"
    assert export["secretsIncluded"] == false
    assert export["notice"] =~ "not exported"

    by_name = Map.new(export["hosts"], &{&1["name"], &1})
    assert by_name["bastion"]["hasPassword"] == true
    assert by_name["bastion"]["hasSocks5Password"] == true
    assert by_name["bastion"]["notes"] == "private note"
    assert by_name["bastion"]["color"] == "#22c55e"
    assert by_name["web"]["hasKey"] == true
    assert by_name["web"]["jumpHosts"] == [%{"hostId" => bastion["id"]}]
    # The jump to a host that no longer exists is dropped, the real one stays.
    assert by_name["db"]["jumpHosts"] == [%{"hostId" => web["id"]}]
    assert by_name["db"]["credentialAlias"] == "deploy"
    assert [%{"hasPassword" => true} = node] = by_name["db"]["socks5ProxyChain"]
    refute Map.has_key?(node, "password")
    refute Map.has_key?(by_name["db"], "credentialId")

    assert [%{"alias" => "deploy", "username" => "deployer"} = cred] = export["credentials"]
    refute Map.has_key?(cred, "password")
  end

  test "Export for sharing also leaves out personal fields", ctx do
    %{token: token, user: user, key: key} = ctx
    seed(token, user, key)

    export = token |> authed() |> get("/host/db/hosts/export?share=1") |> json_response(200)
    encoded = Jason.encode!(export)

    for secret <- [key | @secrets], do: refute(encoded =~ secret)
    refute encoded =~ "private note"
    assert export["shareMode"] == true

    for host <- export["hosts"], field <- ~w(notes pin quickActions hasPassword hasKey) do
      refute Map.has_key?(host, field), "#{host["name"]} exported #{field}"
    end
  end

  test "export then import into a fresh user recreates hosts and jump links", ctx do
    %{token: token, user: user, key: key} = ctx
    seed(token, user, key)
    export = token |> authed() |> get("/host/db/hosts/export") |> json_response(200)

    {bob_token, bob} = register_and_login("bob", @password)
    body = Map.take(export, ["hosts", "credentials"])
    result = bob_token |> authed() |> post_json("/host/bulk-import", body) |> json_response(200)

    assert result["success"] == 3
    assert result["failed"] == 0

    hosts = Map.new(Hosts.list_for_user(bob.id), &{&1.name, &1})
    assert map_size(hosts) == 3
    assert Jason.decode!(hosts["web"].jumpHosts) == [%{"hostId" => hosts["bastion"].id}]
    assert Jason.decode!(hosts["db"].jumpHosts) == [%{"hostId" => hosts["web"].id}]
    assert {hosts["bastion"].color, hosts["bastion"].icon} == {"#22c55e", "shield"}
    assert hosts["bastion"].socks5Host == "proxy.internal"

    # The credential arrives as a named placeholder and the host links to it.
    [cred] = Credentials.list_for_user(bob.id)
    assert cred.name == "deploy"
    assert hosts["db"].credentialId == cred.id

    # No secret travelled.
    assert hosts["bastion"].password in [nil, ""]
    assert hosts["web"].key in [nil, ""]
    assert Hosts.proxy_chain_for_connect(hosts["db"]) |> Enum.map(& &1.password) == [nil]
  end

  test "requires authentication" do
    assert build_conn() |> get("/host/db/hosts/export") |> json_response(401)
  end

  defp create(token, overrides) do
    base = %{port: 22, username: "root", authType: "password"}

    token
    |> authed()
    |> post_json("/host/db/host", Map.merge(base, overrides))
    |> json_response(200)
  end

  defp private_key do
    key = :public_key.generate_key({:namedCurve, :secp256r1})
    :public_key.pem_encode([:public_key.pem_entry_encode(:ECPrivateKey, key)])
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
end
