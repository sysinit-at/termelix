defmodule TermelixWeb.AuthFlowTest do
  @moduledoc """
  End-to-end vertical slice over the real endpoint: health → setup-required → register →
  login (cookie) → /users/me → host listing (empty, then one host with secrets stripped).
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Hosts, RateLimiter, Settings}

  setup do
    RateLimiter.reset_all()
    :ok
  end

  test "health endpoint is up", %{conn: conn} do
    assert %{"status" => "ok", "service" => "termelix"} =
             conn |> get("/health") |> json_response(200)
  end

  test "setup-required is true with no users", %{conn: conn} do
    assert %{"setup_required" => true} =
             conn |> get("/users/setup-required") |> json_response(200)
  end

  test "full register → login → me → host list flow", %{conn: conn} do
    # Register the first user (becomes admin).
    created =
      conn
      |> post("/users/create", %{username: "alice", password: "correct horse battery staple"})
      |> json_response(200)

    assert created["message"] == "User created"
    assert created["is_admin"] == true

    # Log in — expect success and a jwt cookie.
    login_conn =
      conn
      |> post("/users/login", %{username: "alice", password: "correct horse battery staple"})

    login = json_response(login_conn, 200)
    assert login["success"] == true
    assert login["is_admin"] == true
    assert login["username"] == "alice"
    assert %{"jwt" => %{value: token}} = login_conn.resp_cookies
    assert is_binary(token) and token != ""

    # Authenticated identity.
    me = authed(token) |> get("/users/me") |> json_response(200)
    assert me["username"] == "alice"
    assert me["is_admin"] == true
    assert me["is_oidc"] == false
    assert me["totp_enabled"] == false

    # Empty host list initially.
    assert [] == authed(token) |> get("/host/db/host") |> json_response(200)

    # Seed a host with a secret, then list it — secret stripped, presence boolean set.
    user = Accounts.get_user_by_username("alice")

    {:ok, _host} =
      Hosts.create_host(user.id, %{
        name: "web-1",
        ip: "10.0.0.5",
        port: 22,
        username: "root",
        authType: "password",
        password: "s3cr3t",
        connectionType: "ssh",
        tags: "prod,web"
      })

    [host] = authed(token) |> get("/host/db/host") |> json_response(200)
    assert host["name"] == "web-1"
    assert host["ip"] == "10.0.0.5"
    assert host["username"] == "root"
    assert host["tags"] == ["prod", "web"]
    assert host["hasPassword"] == true
    # Secret itself is never present in the list response.
    refute Map.has_key?(host, "password")
  end

  test "unauthenticated access to /users/me is rejected", %{conn: conn} do
    assert %{"error" => "Missing authentication token"} =
             conn |> get("/users/me") |> json_response(401)
  end

  test "duplicate username is a 409", %{conn: conn} do
    conn
    |> post("/users/create", %{username: "bob", password: "pw-one-two-three"})
    |> json_response(200)

    assert %{"error" => "Username already exists"} =
             conn
             |> post("/users/create", %{username: "bob", password: "another-password"})
             |> json_response(409)
  end

  test "registration rejects passwords shorter than 8 characters", %{conn: conn} do
    assert %{"error" => "Password must be at least 8 characters"} =
             conn
             |> post("/users/create", %{username: "shorty", password: "1234567"})
             |> json_response(400)

    # And nothing was persisted.
    assert Accounts.get_user_by_username("shorty") == nil
  end

  test "admin_create_user enforces the same password policy" do
    assert {:error, :password_too_short} = Accounts.admin_create_user("newbie", "short")
  end

  # A JSON number or object in either field reached `String.downcase/1` and `Bcrypt` and
  # answered 500.
  test "login with a username or password that is not a string is a 400", %{conn: conn} do
    for body <- [
          %{username: 1, password: "pw"},
          %{username: %{a: 1}, password: "pw"},
          %{username: "mallory", password: 1},
          %{username: "mallory", password: ["pw"]}
        ] do
      assert %{"error" => "Invalid username or password"} =
               conn
               |> put_req_header("content-type", "application/json")
               |> post("/users/login", Jason.encode!(body))
               |> json_response(400)
    end
  end

  # A name that signs in through an identity provider only has no password hash. It used to get
  # its own 403, and an unknown name took about four times as long as a wrong password.
  test "a failed login does not tell whether the username exists", %{conn: conn} do
    {:ok, _user, _} = Accounts.register_user("local", "correct horse battery staple")
    {:ok, sso, _} = Accounts.register_user("sso", "correct horse battery staple")
    sso |> Ecto.Changeset.change(passwordHash: "", isOidc: true) |> Termelix.Repo.update!()

    answers =
      for username <- ["nobody", "sso", "local"] do
        answer = post(conn, "/users/login", %{username: username, password: "wrong-password"})
        {answer.status, json_response(answer, 401)}
      end

    assert Enum.uniq(answers) == [{401, %{"error" => "Invalid username or password"}}]
  end

  test "a username without a password hash costs as much as a wrong password" do
    {:ok, sso, _} = Accounts.register_user("sso", "correct horse battery staple")
    sso |> Ecto.Changeset.change(passwordHash: "", isOidc: true) |> Termelix.Repo.update!()

    # The cost of the stand-in hash is what the time of the answer depends on, so read the cost
    # and not a clock.
    for username <- ["nobody", "sso"] do
      assert hash_costs(fn -> Accounts.authenticate(username, "wrong-password") end) == [10]
    end
  end

  test "login is rate limited per IP+username after 10 failures", %{conn: conn} do
    # Isolate the RateLimiter layer: the DB-backed `LoginProtection` layer (default on) would
    # otherwise block this IP at its own lower per-IP threshold before the 10th RateLimiter
    # failure. `LoginProtection` has its own dedicated coverage.
    Settings.put_value("lp_enabled", "false")

    # 10 failures inside the window are still plain 401s.
    for _ <- 1..10 do
      assert %{"error" => "Invalid username or password"} =
               conn
               |> post("/users/login", %{username: "mallory", password: "wrong-password"})
               |> json_response(401)
    end

    # The next attempt is refused before any password check, with the contract shape.
    limited =
      conn
      |> post("/users/login", %{username: "mallory", password: "wrong-password"})
      |> json_response(429)

    assert limited["error"] == "Too many login attempts. Please try again later."
    assert is_integer(limited["remainingTime"]) and limited["remainingTime"] > 0

    # A different username has its own budget.
    assert %{"error" => "Invalid username or password"} =
             conn
             |> post("/users/login", %{username: "someone-else", password: "wrong-password"})
             |> json_response(401)
  end

  test "a successful login resets the failure budget", %{conn: conn} do
    # Same isolation as above: this exercises the RateLimiter's per-(IP, username) budget, which
    # the DB-backed layer's lower per-IP threshold would otherwise pre-empt.
    Settings.put_value("lp_enabled", "false")

    conn
    |> post("/users/create", %{username: "carol", password: "correct horse battery staple"})
    |> json_response(200)

    # Exhaust the budget down to a single attempt...
    for _ <- 1..9 do
      conn
      |> post("/users/login", %{username: "carol", password: "wrong-password"})
      |> json_response(401)
    end

    # ...then log in successfully, which must clear it...
    assert %{"success" => true} =
             conn
             |> post("/users/login", %{
               username: "carol",
               password: "correct horse battery staple"
             })
             |> json_response(200)

    # ...because otherwise one more failure would already trip the 429.
    assert %{"error" => "Invalid username or password"} =
             conn
             |> post("/users/login", %{username: "carol", password: "wrong-password"})
             |> json_response(401)
  end

  test "registration is rate limited per IP after 10 attempts", %{conn: conn} do
    for i <- 1..10 do
      assert %{"message" => "User created"} =
               conn
               |> post("/users/create", %{
                 username: "user-#{i}",
                 password: "long enough password"
               })
               |> json_response(200)
    end

    limited =
      conn
      |> post("/users/create", %{username: "user-11", password: "long enough password"})
      |> json_response(429)

    assert limited["error"] == "Too many registration attempts. Please try again later."
    assert is_integer(limited["remainingTime"]) and limited["remainingTime"] > 0
  end

  # The `log_rounds` of every salt that `fun` generates.
  defp hash_costs(fun) do
    task = Task.async(fn -> receive(do: (:go -> fun.())) end)
    :erlang.trace(task.pid, true, [:call])
    :erlang.trace_pattern({Bcrypt.Base, :gensalt_nif, 3}, true, [:local])
    send(task.pid, :go)
    Task.await(task)
    ref = :erlang.trace_delivered(task.pid)
    assert_receive {:trace_delivered, _pid, ^ref}
    :erlang.trace_pattern({Bcrypt.Base, :gensalt_nif, 3}, false, [:local])
    collect_costs([])
  end

  defp collect_costs(costs) do
    receive do
      {:trace, _pid, :call, {Bcrypt.Base, :gensalt_nif, [_random, rounds, _minor]}} ->
        collect_costs([rounds | costs])
    after
      0 -> costs
    end
  end

  defp authed(token),
    do:
      Phoenix.ConnTest.build_conn()
      |> Plug.Conn.put_req_header("authorization", "Bearer #{token}")
end
