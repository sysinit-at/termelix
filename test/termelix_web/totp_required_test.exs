defmodule TermelixWeb.TotpRequiredTest do
  @moduledoc """
  The `totp_required` login rule. A password login by a user without TOTP gets no session,
  only an enrol-only token. That token works at `POST /users/totp/enrol/setup` and
  `/enrol/enable` and nowhere else, and a finished enrolment issues the real session. LDAP and
  OIDC have their cases in their controller tests.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, RateLimiter, Settings, Totp}

  @password "correct horse battery staple"

  setup do
    RateLimiter.reset_all()
    {:ok, user, true} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  test "off by default: a user without TOTP gets a session", %{conn: conn} do
    conn = post(conn, "/users/login", %{username: "alice", password: @password})
    assert json_response(conn, 200)["is_admin"] == true
    assert %{"jwt" => %{value: _}} = conn.resp_cookies
  end

  describe "with totp_required on" do
    setup do
      Settings.put_value("totp_required", "true")
      :ok
    end

    test "a password login without TOTP gets only an enrol-only token", %{conn: conn} do
      conn =
        post(conn, "/users/login", %{username: "alice", password: @password, rememberMe: true})

      body = json_response(conn, 200)
      assert body["success"] == true
      assert body["requires_totp_setup"] == true
      assert body["rememberMe"] == true
      assert is_binary(body["temp_token"])
      refute Map.has_key?(body, "is_admin")
      refute Map.has_key?(conn.resp_cookies, "jwt")
    end

    test "the enrol-only token cannot call authenticated routes", %{user: user} do
      token = Accounts.totp_enrol_token(user)

      for {method, path} <- [
            {:get, "/users/me"},
            {:post, "/users/totp/setup"},
            {:post, "/users/totp/enable"},
            {:get, "/users/sessions"},
            {:get, "/host/db/host"}
          ] do
        conn =
          build_conn()
          |> put_req_header("authorization", "Bearer " <> token)
          |> dispatch(@endpoint, method, path, %{})

        assert json_response(conn, 401)["code"] == "TOTP_REQUIRED", "#{method} #{path}"
      end

      # Nor as a cookie.
      conn = build_conn() |> put_req_cookie("jwt", token) |> get("/users/me")
      assert json_response(conn, 401)["code"] == "TOTP_REQUIRED"
    end

    test "the enrol-only token cannot complete a TOTP login", %{user: user} do
      body =
        build_conn()
        |> post("/users/totp/verify-login", %{
          temp_token: Accounts.totp_enrol_token(user),
          totp_code: "123456"
        })
        |> json_response(400)

      assert body["error"] == "TOTP not enabled for this user"
    end

    test "a normal TOTP interim token is refused by the enrol routes", %{user: user} do
      pending = Accounts.pending_totp_token(user)

      for path <- ["/users/totp/enrol/setup", "/users/totp/enrol/enable"] do
        body =
          build_conn()
          |> post(path, %{temp_token: pending, totp_code: "123456", password: @password})
          |> json_response(401)

        assert body["error"] == "Invalid temporary token"
        assert body["code"] == "INVALID_TEMP_TOKEN"
      end
    end

    test "login, enrol, and the session is issued", %{conn: conn, user: user} do
      {:ok, _old_token, _} = Accounts.issue_login_session(user, "web", "older", false)

      login =
        conn
        |> post("/users/login", %{username: "alice", password: @password})
        |> json_response(200)

      setup_body =
        build_conn()
        |> post("/users/totp/enrol/setup", %{temp_token: login["temp_token"]})
        |> json_response(200)

      assert "data:image/png;base64," <> _ = setup_body["qr_code"]

      enable_conn =
        post(build_conn(), "/users/totp/enrol/enable", %{
          temp_token: login["temp_token"],
          totp_code: current_code(setup_body["secret"]),
          password: @password,
          rememberMe: true
        })

      body = json_response(enable_conn, 200)
      assert body["success"] == true
      assert body["userId"] == user.id
      assert body["totp_enabled"] == true
      assert length(body["backup_codes"]) == 8
      assert %{"jwt" => %{value: jwt, max_age: max_age}} = enable_conn.resp_cookies
      assert max_age == 30 * 86_400

      assert build_conn() |> put_req_cookie("jwt", jwt) |> get("/users/me") |> json_response(200)

      # Only the new session is left.
      assert [_one] = Termelix.Sessions.list_for_user(user.id)
    end

    test "enrolment still needs the account password", %{user: user} do
      token = Accounts.totp_enrol_token(user)

      %{"secret" => secret} =
        build_conn()
        |> post("/users/totp/enrol/setup", %{temp_token: token})
        |> json_response(200)

      conn =
        post(build_conn(), "/users/totp/enrol/enable", %{
          temp_token: token,
          totp_code: current_code(secret),
          password: "wrong password"
        })

      assert json_response(conn, 401) == %{
               "error" => "Incorrect password",
               "code" => "INVALID_PASSWORD"
             }

      refute Map.has_key?(conn.resp_cookies, "jwt")
    end

    test "a wrong code at enrolment is 401 INVALID_TOTP_CODE", %{user: user} do
      token = Accounts.totp_enrol_token(user)

      build_conn()
      |> post("/users/totp/enrol/setup", %{temp_token: token})
      |> json_response(200)

      conn =
        post(build_conn(), "/users/totp/enrol/enable", %{
          temp_token: token,
          totp_code: "000000",
          password: @password
        })

      assert json_response(conn, 401) == %{
               "error" => "Invalid TOTP code",
               "code" => "INVALID_TOTP_CODE"
             }

      refute Map.has_key?(conn.resp_cookies, "jwt")
    end

    test "a user who already has TOTP gets the normal second step", %{conn: conn, user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      past = System.os_time(:second) - 60
      code = NimbleTOTP.verification_code(raw(secret), time: past)
      {:ok, _} = Totp.enable(Accounts.get_user(user.id), @password, code, past)

      body =
        conn
        |> post("/users/login", %{username: "alice", password: @password})
        |> json_response(200)

      assert body["requires_totp"] == true
      refute Map.has_key?(body, "requires_totp_setup")
    end

    test "API keys are not logins and keep working", %{user: user} do
      {:ok, _key, plaintext} =
        Termelix.ApiKeys.create(user.id, %{"name" => "agent", "scopes" => ["tmux:read"]})

      conn =
        build_conn()
        |> put_req_header("authorization", "Bearer " <> plaintext)
        |> get("/agent/hosts")

      assert conn.status == 200
    end
  end

  defp current_code(secret), do: NimbleTOTP.verification_code(raw(secret))
  defp raw(secret), do: secret |> String.upcase() |> Base.decode32!(padding: false)
end
