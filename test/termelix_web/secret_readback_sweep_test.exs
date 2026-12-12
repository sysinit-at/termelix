defmodule TermelixWeb.SecretReadbackSweepTest do
  @moduledoc """
  Host and credential secrets are write-only (CLAUDE.md). This sweeps every route that reads a
  host or a credential and requires that no stored secret comes back, in any field, under any
  name, encrypted or not.

  It pins the server side of Chaku task 544 ("the host menu still shows 'copy password'"). The
  SPA lost that menu item on 2026-07-26 (frontend `c023b4f5`); the retired Node backend in the
  frontend fork still routes `GET /host/db/host/:id/password`, which ships only in the Electron
  standalone build. This server must never answer such a path with a secret: the three Node-era
  read-back paths answer 404 `ROUTE_NOT_FOUND` to an API client.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, ApiKeys}

  @password "correct horse battery staple"

  # Distinct markers, so a hit names the field that leaked.
  @secrets %{
    host_password: "hostpw-0f3a9c",
    host_key:
      "-----BEGIN OPENSSH PRIVATE KEY-----\nhostkey-7d21\n-----END OPENSSH PRIVATE KEY-----",
    host_key_password: "hostkeypw-91be",
    sudo_password: "sudopw-4c5d",
    socks5_password: "socks5pw-2a7e",
    chain_password: "chainpw-6f10",
    cred_password: "credpw-8b3c",
    cred_key:
      "-----BEGIN OPENSSH PRIVATE KEY-----\ncredkey-55aa\n-----END OPENSSH PRIVATE KEY-----",
    cred_key_password: "credkeypw-e402"
  }

  setup do
    build_conn()
    |> post("/users/create", %{username: "owner", password: @password})
    |> json_response(200)

    login = post(build_conn(), "/users/login", %{username: "owner", password: @password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    user = Accounts.get_user_by_username("owner")

    %{"id" => host_id} =
      authed(token)
      |> post_json("/host/db/host", %{
        name: "sweep",
        ip: "10.9.9.9",
        port: 22,
        username: "root",
        authType: "password",
        password: @secrets.host_password,
        keyPassword: @secrets.host_key_password,
        sudoPassword: @secrets.sudo_password,
        useSocks5: true,
        socks5Host: "10.9.9.1",
        socks5Port: 1080,
        socks5Password: @secrets.socks5_password,
        socks5ProxyChain: [%{host: "10.9.9.2", port: 1080, password: @secrets.chain_password}]
      })
      |> json_response(200)

    %{"id" => cred_id} =
      authed(token)
      |> post_json("/credentials", %{
        name: "sweep-cred",
        authType: "password",
        username: "root",
        password: @secrets.cred_password
      })
      |> json_response(201)

    %{"id" => key_cred_id} =
      authed(token)
      |> post_json("/credentials", %{
        name: "sweep-key",
        authType: "key",
        username: "root",
        key: @secrets.cred_key,
        keyPassword: @secrets.cred_key_password
      })
      |> json_response(201)

    {:ok, _key, api_token} =
      ApiKeys.create(user.id, %{name: "sweep", scopes: ["tmux:read"], host_ids: [host_id]})

    %{token: token, api_token: api_token, host_id: host_id, cred_ids: [cred_id, key_cred_id]}
  end

  test "no read route returns a stored host or credential secret", ctx do
    [cred_id, key_cred_id] = ctx.cred_ids

    reads = [
      "/host/db/host",
      "/host/db/host/#{ctx.host_id}",
      "/host/db/hosts/export",
      "/host/db/hosts/export?share=1",
      "/host/folders",
      "/credentials",
      "/credentials/#{cred_id}",
      "/credentials/#{key_cred_id}",
      "/credentials/#{cred_id}/hosts",
      "/credentials/folders",
      "/rbac/shared-hosts"
    ]

    for path <- reads do
      body = authed(ctx.token) |> get(path) |> response_body()
      assert_no_secret(body, path)
    end

    body =
      build_conn()
      |> put_req_header("authorization", "Bearer #{ctx.api_token}")
      |> get("/agent/hosts")
      |> response_body()

    assert_no_secret(body, "/agent/hosts")
  end

  # The paths the Node backend served secrets on. An API client gets the 404 JSON (2026-11-12
  # catch-all rule), never a body.
  test "the Node-era read-back paths do not exist here", ctx do
    for suffix <- ["password", "with-credentials", "export"] do
      conn =
        authed(ctx.token)
        |> put_req_header("accept", "application/json, text/plain, */*")
        |> get("/host/db/host/#{ctx.host_id}/#{suffix}")

      assert json_response(conn, 404)["code"] == "ROUTE_NOT_FOUND", suffix
      assert_no_secret(conn.resp_body, suffix)
    end
  end

  defp response_body(conn) do
    assert conn.status == 200, "#{conn.request_path} answered #{conn.status}"
    conn.resp_body
  end

  # Field names that carry a secret. A value under one of them is a leak even when it is
  # ciphertext: the list route skips decryption, so a dropped strip would leak envelopes there.
  @secret_keys ~w(password key privateKey keyPassword sudoPassword socks5Password
                  autostartPassword autostartKey autostartKeyPassword socks5ProxyChainSecrets)

  defp assert_no_secret(body, where) do
    for {name, secret} <- @secrets do
      # The marker line of a key, so a re-wrapped or escaped PEM is caught too.
      needle = secret |> String.split("\n") |> Enum.at(1, secret)
      refute body =~ needle, "#{where} returned #{name}"
    end

    case Jason.decode(body) do
      {:ok, json} -> refute_secret_fields(json, where)
      {:error, _} -> :ok
    end
  end

  defp refute_secret_fields(map, where) when is_map(map) do
    for {k, v} <- map do
      if k in @secret_keys,
        do: assert(v in [nil, ""], "#{where} carries a value under #{inspect(k)}")

      refute_secret_fields(v, where)
    end
  end

  defp refute_secret_fields(list, where) when is_list(list),
    do: Enum.each(list, &refute_secret_fields(&1, where))

  defp refute_secret_fields(_scalar, _where), do: :ok

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end
end
