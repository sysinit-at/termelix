defmodule TermelixWeb.HostTagControllerTest do
  @moduledoc """
  Predefined host tags (upstream #1548): every signed-in user reads them, only an admin replaces
  them, and the list is bounded and normalized.
  """
  use TermelixWeb.ConnCase

  @password "correct horse battery staple"

  setup do
    # The first registered user is the admin.
    %{admin: login("alice"), user: login("bob")}
  end

  test "empty until an admin sets them, then readable by every user", %{admin: admin, user: user} do
    assert %{"tags" => []} = user |> authed() |> get("/host/tags") |> json_response(200)

    saved =
      admin
      |> authed()
      |> put_json("/host/tags", %{tags: [" prod ", "web", "prod", "db"]})
      |> json_response(200)

    assert saved == %{"tags" => ["prod", "web", "db"]}

    assert %{"tags" => ["prod", "web", "db"]} =
             user |> authed() |> get("/host/tags") |> json_response(200)
  end

  test "a non-admin cannot change them", %{user: user} do
    assert user |> authed() |> put_json("/host/tags", %{tags: ["x"]}) |> json_response(403)
  end

  test "rejects anything but a bounded list of short tags without commas", %{admin: admin} do
    for tags <- [
          "prod",
          nil,
          [""],
          ["  "],
          [42],
          ["a,b"],
          [String.duplicate("x", 101)],
          Enum.map(1..501, &"t#{&1}")
        ] do
      assert %{"error" => message} =
               admin |> authed() |> put_json("/host/tags", %{tags: tags}) |> json_response(400)

      assert message =~ "Expected up to 500"
    end

    assert %{"tags" => tags} =
             admin
             |> authed()
             |> put_json("/host/tags", %{tags: Enum.map(1..500, &"t#{&1}")})
             |> json_response(200)

    assert length(tags) == 500
  end

  test "an empty list clears them", %{admin: admin} do
    admin |> authed() |> put_json("/host/tags", %{tags: ["a"]}) |> json_response(200)

    assert %{"tags" => []} =
             admin |> authed() |> put_json("/host/tags", %{tags: []}) |> json_response(200)

    assert %{"tags" => []} = admin |> authed() |> get("/host/tags") |> json_response(200)
  end

  test "requires authentication" do
    assert build_conn() |> get("/host/tags") |> json_response(401)
  end

  defp login(username) do
    conn = build_conn()

    conn
    |> post("/users/create", %{username: username, password: @password})
    |> json_response(200)

    %{"jwt" => %{value: token}} =
      post(conn, "/users/login", %{username: username, password: @password}).resp_cookies

    token
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp put_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> put(path, Jason.encode!(payload))
  end
end
