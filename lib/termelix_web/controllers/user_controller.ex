defmodule TermelixWeb.UserController do
  @moduledoc "Ports the `/users` auth surface the React frontend depends on."
  use Phoenix.Controller, formats: [:json]

  import Plug.Conn
  import TermelixWeb.AuthHelpers

  import TermelixWeb.ControllerHelpers,
    only: [auth_session_id: 1, client_ip: 1, login_protection_refusal: 2]

  alias Termelix.{Accounts, LoginProtection, RateLimiter, WsTickets}

  # Scopes a `POST /users/ws-ticket` request may mint a WebSocket ticket for. Each maps to a
  # `"#{scope}_ws"` Phoenix.Token salt the matching WS-upgrade controller verifies.
  @ws_ticket_scopes ~w(ssh)

  # POST /users/create
  def create(conn, params) do
    ip = remote_ip_string(conn)

    case RateLimiter.check_register(ip) do
      {:error, retry_after} ->
        conn
        |> put_status(429)
        |> json(%{
          error: "Too many registration attempts. Please try again later.",
          remainingTime: retry_after
        })

      :ok ->
        RateLimiter.record_register_attempt(ip)
        do_create(conn, params)
    end
  end

  defp do_create(conn, params) do
    username = params["username"]
    password = params["password"]

    case Accounts.register_user(username, password) do
      {:ok, user, first?} ->
        json(conn, %{
          message: "User created",
          is_admin: first?,
          toast: %{type: "success", message: "User created: #{user.username}"}
        })

      {:error, :registration_disabled} ->
        error(conn, 403, "Registration is currently disabled")

      {:error, :missing_fields} ->
        error(conn, 400, "Username and password are required")

      {:error, :password_too_short} ->
        error(conn, 400, "Password must be at least 8 characters")

      {:error, :username_taken} ->
        error(conn, 409, "Username already exists")

      {:error, :encryption_setup_failed} ->
        error(conn, 500, "Failed to setup user security - user creation cancelled")

      {:error, _} ->
        error(conn, 500, "Failed to create user")
    end
  end

  # POST /users/login
  def login(conn, params) do
    username = params["username"]
    password = params["password"]
    remember_me = Accounts.effective_remember_me(params["rememberMe"])

    # Strings only: a JSON number or object went on to `String.downcase/1` and `Bcrypt` and
    # answered 500.
    if not is_binary(username) or not is_binary(password) do
      error(conn, 400, "Invalid username or password")
    else
      ip = remote_ip_string(conn)

      case RateLimiter.check_login(ip, username) do
        {:error, retry_after} ->
          conn
          |> put_status(429)
          |> json(%{
            error: "Too many login attempts. Please try again later.",
            remainingTime: retry_after
          })

        :ok ->
          # The DB-backed brute-force layer sits alongside the RateLimiter above: once its fast
          # per-IP+username window passes, this checks the durable per-IP block and per-account
          # lockout, with its own 429/403 contract.
          case LoginProtection.check(ip, username) do
            :ok ->
              if Accounts.password_login_allowed?() do
                do_login(conn, ip, username, password, remember_me)
              else
                error(conn, 403, "Password authentication is currently disabled")
              end

            refusal ->
              login_protection_refusal(conn, refusal)
          end
      end
    end
  end

  defp do_login(conn, ip, username, password, remember_me) do
    case Accounts.authenticate(username, password) do
      {:error, :not_found} ->
        RateLimiter.record_login_failure(ip, username)
        LoginProtection.record_failure(ip, username)
        error(conn, 401, "Invalid username or password")

      {:error, :external_auth} ->
        RateLimiter.record_login_failure(ip, username)
        LoginProtection.record_failure(ip, username)
        error(conn, 403, "This user uses external authentication")

      {:error, :invalid} ->
        RateLimiter.record_login_failure(ip, username)
        LoginProtection.record_failure(ip, username)
        error(conn, 401, "Invalid username or password")

      {:ok, %{totpEnabled: true} = user} ->
        # 2FA required (trusted-device bypass not yet ported): return the interim token.
        RateLimiter.reset_login(ip, username)
        LoginProtection.clear(ip, username)
        temp_token = Accounts.pending_totp_token(user)

        json(conn, %{
          success: true,
          requires_totp: true,
          temp_token: temp_token,
          rememberMe: remember_me
        })

      {:ok, user} ->
        RateLimiter.reset_login(ip, username)
        LoginProtection.clear(ip, username)

        if Accounts.totp_enrolment_required?(user),
          do: totp_enrol_response(conn, user, remember_me),
          else: issue_session(conn, user, remember_me)
    end
  end

  defp issue_session(conn, user, remember_me) do
    {conn, token} = start_session(conn, user, remember_me)

    body =
      %{success: true, is_admin: user.isAdmin, username: user.username}
      |> maybe_put_token(conn, token)

    json(conn, body)
  end

  # GET /users/me
  def me(conn, _params) do
    user = conn.assigns.current_user
    reporting = Termelix.ErrorReporting.status()

    json(conn, %{
      userId: user.id,
      username: user.username,
      is_admin: user.isAdmin,
      is_oidc: user.isOidc,
      is_dual_auth: present?(user.passwordHash) and present?(user.oidcIdentifier),
      totp_enabled: user.totpEnabled == true,
      # Ask the first admin who logs in to opt in/out of error reporting; the flag clears
      # for everyone once any admin has decided, and never fires while no Sentry DSN is
      # configured (there would be nothing to opt in to).
      prompt_error_reporting:
        user.isAdmin == true and reporting.available and not reporting.decided
    })
  end

  # POST /users/logout
  def logout(conn, _params) do
    case conn.assigns[:jwt_claims] do
      %{"sessionId" => sid} when is_binary(sid) -> Accounts.revoke_session(sid)
      _ -> Accounts.revoke_all_sessions(conn.assigns.current_user.id)
    end

    # Every step-up grace of the account goes on logout, not only this session's: logging out
    # is a "stop trusting me" signal, and a grace is the cheapest thing to earn back.
    Termelix.StepUp.revoke_user(conn.assigns.current_user.id)

    conn
    |> clear_jwt_cookie()
    |> json(%{success: true, message: "Logged out successfully"})
  end

  # GET /users/me/token
  # Echo the current session JWT back to WebView clients that cannot read the httpOnly
  # cookie themselves. Reads only the `jwt` cookie (bearer clients get null), matching Node.
  def token(conn, _params) do
    conn = fetch_cookies(conn)
    json(conn, %{token: conn.cookies["jwt"] || nil})
  end

  # POST /users/ws-ticket
  # Mint a short-lived, scoped, single-use `Phoenix.Token` for a native WebSocket upgrade (the
  # SSH terminal). The reusable account JWT authenticates this normal POST;
  # the ticket it returns is scoped — via the `"#{scope}_ws"` salt — to a single WS upgrade,
  # expires in 30s, and is consumed on first use (`Termelix.WsTickets`). Unlike the 24h account
  # JWT it replaced, the ticket can therefore ride safely
  # in the `?ticket=` query param the in-WebView WebSocket must use (server access logs, WebView
  # page) without becoming an account-takeover vector — even a logged copy is dead after its one
  # upgrade (or 30s, whichever comes first).
  def ws_ticket(conn, %{"scope" => scope}) when scope in @ws_ticket_scopes do
    ticket = WsTickets.mint(conn.assigns.current_user_id, scope, auth_session_id(conn))
    json(conn, %{ticket: ticket})
  end

  def ws_ticket(conn, _params), do: error(conn, 400, "Invalid or missing ws-ticket scope")

  # --- unauthenticated bootstrap endpoints ---

  # GET /users/setup-required
  def setup_required(conn, _params),
    do: json(conn, %{setup_required: Accounts.user_count() == 0})

  # GET /users/registration-allowed
  def registration_allowed(conn, _params),
    do: json(conn, %{allowed: Accounts.registration_allowed?()})

  # GET /users/password-login-allowed
  # The login screen reads this before anyone signs in, so it also carries the public half of
  # the login rules: whether to show the "remember me" checkbox, and for how many days it holds.
  def password_login_allowed(conn, _params) do
    json(conn, %{
      allowed: Accounts.password_login_allowed?(),
      rememberMeEnabled: Termelix.Settings.remember_me_enabled?(),
      rememberMeDays: Termelix.Settings.remember_me_days()
    })
  end

  # --- helpers ---

  # `TermelixWeb.Plugs.TrustedProxy` has already resolved this: the forwarded client address when
  # a *trusted* proxy sent it, the direct peer otherwise. Reading the raw header here would let an
  # attacker reset their own budget; ignoring it entirely (as this did before the plug existed)
  # collapsed every client behind a reverse proxy onto the proxy's address, which made
  # `{:login, ip, username}` a lockout vector and `{:register, ip}` a single global bucket.
  defp remote_ip_string(conn), do: client_ip(conn)

  defp maybe_put_token(body, conn, token) do
    if native_app?(conn), do: Map.put(body, :token, token), else: body
  end

  defp present?(v) when is_binary(v), do: String.trim(v) != ""
  defp present?(_), do: false

  defp error(conn, status, message) do
    conn |> put_status(status) |> json(%{error: message})
  end
end
