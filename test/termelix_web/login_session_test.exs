defmodule TermelixWeb.LoginSessionTest do
  @moduledoc """
  The single session issuer (`Termelix.Accounts.issue_login_session/4`) and the login paths
  that go through it. The lifetime is observed where a client sees it: the `jwt` cookie
  `max_age` and the session row's `expiresAt`. LDAP and OIDC have their own cases in their
  controller tests, because those need the fake directory and the stubbed IdP.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, RateLimiter, Repo, Settings, Totp}
  alias Termelix.Schema.Session
  alias TermelixWeb.TotpController

  @password "correct horse battery staple"
  @day 86_400

  setup do
    RateLimiter.reset_all()
    {:ok, user, true} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  describe "login_session_ttl/1" do
    test "defaults: 24 hours, or 30 days with remember me" do
      assert Accounts.login_session_ttl(false) == 24 * 3600
      assert Accounts.login_session_ttl(true) == 30 * @day
    end

    test "the normal lifetime follows session_timeout_hours" do
      Settings.put_value("session_timeout_hours", "5")
      assert Accounts.login_session_ttl(false) == 5 * 3600
      assert Accounts.login_session_ttl(true) == 30 * @day
    end
  end

  describe "the stored session row" do
    # A backup of the database must not hold tokens that sign in.
    test "never holds the token, neither at login nor after a refresh", %{user: user} do
      {:ok, token, _ttl} = Accounts.issue_login_session(user, "web", "test", false)
      {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
      assert Repo.get(Session, sid).jwtToken == ""

      assert {:ok, refreshed, _ttl} = Termelix.Sessions.refresh_token(user.id, sid)
      assert Repo.get(Session, sid).jwtToken == ""
      assert {:ok, _} = Accounts.verify_token(refreshed)
    end
  end

  describe "remember_me_days" do
    test "sets the remember-me lifetime", %{conn: conn} do
      Settings.put_value("remember_me_days", "7")
      assert Accounts.login_session_ttl(true) == 7 * @day

      conn =
        post(conn, "/users/login", %{username: "alice", password: @password, rememberMe: true})

      assert conn.resp_cookies["jwt"][:max_age] == 7 * @day
    end

    test "is clamped to 1..365 and falls back to 30 for junk" do
      Settings.put_value("remember_me_days", "9999")
      assert Accounts.login_session_ttl(true) == 365 * @day

      for junk <- ["0", "-3", "soon", ""] do
        Settings.put_value("remember_me_days", junk)
        assert Accounts.login_session_ttl(true) == 30 * @day
      end
    end

    test "does not change the normal lifetime" do
      Settings.put_value("remember_me_days", "7")
      assert Accounts.login_session_ttl(false) == 24 * 3600
    end
  end

  describe "session_max_hours" do
    test "0 (the default) caps nothing" do
      Settings.put_value("remember_me_days", "365")
      assert Accounts.login_session_ttl(true) == 365 * @day
    end

    test "caps the normal and the remember-me lifetime", %{conn: conn} do
      Settings.put_value("session_max_hours", "8")
      assert Accounts.login_session_ttl(false) == 8 * 3600
      assert Accounts.login_session_ttl(true) == 8 * 3600

      conn =
        post(conn, "/users/login", %{username: "alice", password: @password, rememberMe: true})

      assert conn.resp_cookies["jwt"][:max_age] == 8 * 3600
    end

    test "a cap longer than the lifetime leaves it alone" do
      Settings.put_value("session_max_hours", "100")
      assert Accounts.login_session_ttl(false) == 24 * 3600
      assert Accounts.login_session_ttl(true) == 100 * 3600
    end

    test "ends an older session once it is past the cap", %{user: user} do
      {:ok, token, _ttl} = Accounts.issue_login_session(user, "web", "test", true)
      {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)

      created = DateTime.utc_now() |> DateTime.add(-3 * 3600, :second) |> DateTime.to_iso8601()
      Repo.get!(Session, sid) |> Ecto.Changeset.change(createdAt: created) |> Repo.update!()
      assert {:ok, _} = Accounts.verify_token(token)

      Settings.put_value("session_max_hours", "2")
      assert {:error, :session_expired} = Accounts.verify_token(token)
      assert Repo.get(Session, sid) == nil
    end
  end

  describe "issue_login_session/4" do
    test "the token, the session row and the returned ttl agree", %{user: user} do
      {:ok, token, ttl} = Accounts.issue_login_session(user, "web", "test", false)
      assert ttl == 24 * 3600

      assert {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
      session = Repo.get!(Session, sid)
      assert_expires_in(session, ttl)
    end
  end

  describe "password login" do
    test "without remember me the cookie lives for the session timeout", %{conn: conn} do
      conn = post(conn, "/users/login", %{username: "alice", password: @password})
      assert json_response(conn, 200)["success"] == true
      assert conn.resp_cookies["jwt"][:max_age] == 24 * 3600
    end

    test "with remember me the cookie lives for 30 days", %{conn: conn} do
      conn =
        post(conn, "/users/login", %{username: "alice", password: @password, rememberMe: true})

      assert json_response(conn, 200)["success"] == true
      assert conn.resp_cookies["jwt"][:max_age] == 30 * @day
    end
  end

  describe "TOTP verify-login" do
    test "honors rememberMe exactly like the password path", %{user: user} do
      secret = enable_totp!(user)
      temp = Accounts.pending_totp_token(Accounts.get_user(user.id))

      conn =
        TotpController.verify_login(build_conn(), %{
          "temp_token" => temp,
          "totp_code" => NimbleTOTP.verification_code(raw(secret)),
          "rememberMe" => true
        })

      assert json_response(conn, 200)["success"] == true
      assert conn.resp_cookies["jwt"][:max_age] == 30 * @day
    end
  end

  describe "remember_me_enabled off" do
    setup do
      Settings.put_value("remember_me_enabled", "false")
      :ok
    end

    test "the login screen is told to hide the checkbox", %{conn: conn} do
      body = conn |> get("/users/password-login-allowed") |> json_response(200)
      assert body == %{"allowed" => true, "rememberMeEnabled" => false, "rememberMeDays" => 30}
    end

    test "a password login asking for remember me gets the normal lifetime", %{conn: conn} do
      conn =
        post(conn, "/users/login", %{username: "alice", password: @password, rememberMe: true})

      assert json_response(conn, 200)["success"] == true
      assert conn.resp_cookies["jwt"][:max_age] == 24 * 3600
    end

    test "the TOTP step echoes the effective rememberMe and ignores the request", %{
      conn: conn,
      user: user
    } do
      secret = enable_totp!(user)

      login =
        conn
        |> post("/users/login", %{username: "alice", password: @password, rememberMe: true})
        |> json_response(200)

      assert login["requires_totp"] == true
      assert login["rememberMe"] == false

      conn =
        TotpController.verify_login(build_conn(), %{
          "temp_token" => login["temp_token"],
          "totp_code" => NimbleTOTP.verification_code(raw(secret)),
          "rememberMe" => true
        })

      assert json_response(conn, 200)["success"] == true
      assert conn.resp_cookies["jwt"][:max_age] == 24 * 3600
    end
  end

  test "remember me is on by default for the login screen", %{conn: conn} do
    body = conn |> get("/users/password-login-allowed") |> json_response(200)
    assert body == %{"allowed" => true, "rememberMeEnabled" => true, "rememberMeDays" => 30}

    Settings.put_value("remember_me_days", "14")
    body = build_conn() |> get("/users/password-login-allowed") |> json_response(200)
    assert body["rememberMeDays"] == 14
  end

  # --- helpers --------------------------------------------------------------

  # Enable at an already-elapsed step so the current code is strictly newer (anti-replay).
  defp enable_totp!(user) do
    {:ok, %{secret: secret}} = Totp.setup(user)
    past = System.os_time(:second) - 60
    code = NimbleTOTP.verification_code(raw(secret), time: past)
    {:ok, _codes} = Totp.enable(Accounts.get_user(user.id), @password, code, past)
    secret
  end

  defp raw(secret), do: secret |> String.upcase() |> Base.decode32!(padding: false)

  defp assert_expires_in(%Session{createdAt: created, expiresAt: expires}, ttl) do
    {:ok, c, _} = DateTime.from_iso8601(created)
    {:ok, e, _} = DateTime.from_iso8601(expires)
    assert DateTime.diff(e, c, :second) == ttl
  end
end
