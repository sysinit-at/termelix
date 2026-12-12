defmodule TermelixWeb.HostLookTest do
  @moduledoc """
  Host `color` and `icon` (upstream 26.10.6): saved on create, returned on GET, kept when a write
  leaves them out, cleared by an explicit null, and normalized (lowercase color, invalid values
  stored as null) like upstream's `normalizeHostLookFields`.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Hosts, Repo}
  alias Termelix.Schema.Host

  setup do
    conn = build_conn()
    creds = %{username: "alice", password: "correct horse battery staple"}
    conn |> post("/users/create", creds) |> json_response(200)
    %{"jwt" => %{value: token}} = post(conn, "/users/login", creds).resp_cookies
    %{token: token, user: Accounts.get_user_by_username("alice")}
  end

  @base %{name: "web", ip: "10.0.0.5", port: 22, username: "root", authType: "password"}

  defp stored(id), do: Repo.get(Host, id) |> Map.take([:color, :icon])

  test "saved on create, returned, kept when left out, cleared by null", %{token: token} do
    created =
      token
      |> authed()
      |> post_json("/host/db/host", Map.merge(@base, %{color: "#22C55E", icon: "database"}))

    %{"id" => id, "color" => "#22c55e", "icon" => "database"} = json_response(created, 200)

    listed = token |> authed() |> get("/host/db/host") |> json_response(200) |> hd()
    assert %{"color" => "#22c55e", "icon" => "database"} = listed

    token
    |> authed()
    |> put_json("/host/db/host/#{id}", Map.put(@base, :name, "renamed"))
    |> json_response(200)

    assert stored(id) == %{color: "#22c55e", icon: "database"}

    token
    |> authed()
    |> put_json("/host/db/host/#{id}", Map.merge(@base, %{color: nil, icon: nil}))
    |> json_response(200)

    assert stored(id) == %{color: nil, icon: nil}
  end

  test "invalid values are stored as null instead of failing the save", %{token: token} do
    for {color, icon} <- [
          {"red", "Data Base"},
          {"#12345", String.duplicate("a", 65)},
          {42, ["x"]}
        ] do
      body = Map.merge(@base, %{color: color, icon: icon})
      %{"id" => id} = token |> authed() |> post_json("/host/db/host", body) |> json_response(200)
      assert stored(id) == %{color: nil, icon: nil}
    end
  end

  test "bulk import carries the look", %{token: token, user: user} do
    row = Map.merge(@base, %{color: "#ABCDEF", icon: "server"})
    token |> authed() |> post_json("/host/bulk-import", %{hosts: [row]}) |> json_response(200)

    [host] = Hosts.list_for_user(user.id, decrypt: false)
    assert {host.color, host.icon} == {"#abcdef", "server"}
  end

  test "the changeset rejects a malformed look from a direct caller", %{user: user} do
    attrs = %{ip: "10.0.0.1", port: 22, username: "r", authType: "password", color: "blue"}
    assert {:error, %Ecto.Changeset{errors: [color: _]}} = Hosts.create_host(user.id, attrs)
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
