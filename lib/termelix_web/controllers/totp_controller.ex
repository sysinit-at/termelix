defmodule TermelixWeb.TotpController do
  @moduledoc """
  Ports the TOTP 2FA surface (`user-totp-routes.ts`): `POST /users/totp/setup`,
  `/users/totp/enable`, `/users/totp/disable` (all authenticated) and the unauthenticated
  second login step `/users/totp/verify-login`.

  For the authenticated actions the `Authenticate` plug has run, so the acting user is
  `conn.assigns.current_user` — a body `userId` is never trusted. `verify-login` is
  unauthenticated by design: it validates the interim `pendingTOTP` token itself, then mints
  a real session and sets the `jwt` cookie exactly like `UserController.issue_session`
  (response shape per `AUTH_HOST_CONTRACT.md` §3).
  """
  use Phoenix.Controller, formats: [:json]

  import Plug.Conn
  import TermelixWeb.AuthHelpers
  import TermelixWeb.ControllerHelpers, only: [auth_session_id: 1, error: 3, error: 4]

  alias Termelix.{Accounts, RateLimiter, Sessions, Totp}

  # POST /users/totp/setup
  def setup(conn, _params) do
    case Totp.setup(conn.assigns.current_user) do
      {:ok, %{secret: secret, otpauth_url: otpauth_url}} ->
        json(conn, %{secret: secret, qr_code: qr_data_uri(otpauth_url)})

      {:error, :already_enabled} ->
        error(conn, 400, "TOTP is already enabled")
    end
  end

  # POST /users/totp/enable
  #
  # `password` is the step-up: without it, a stolen session cookie was enough to enable 2FA
  # with a secret only an attacker holds, durably locking the real owner out (`Totp.enable/4`
  # moduledoc). On success the user's OTHER sessions are revoked (this one spared) so a
  # takeover attempt is visible rather than silent.
  def enable(conn, params) do
    code = params["totp_code"]

    if blank?(code) do
      error(conn, 400, "TOTP code is required")
    else
      user = conn.assigns.current_user

      case enable_within_budget(user, params["password"], code) do
        {:ok, backup_codes} ->
          Sessions.revoke_all_for_user(user.id, auth_session_id(conn))
          json(conn, %{message: "TOTP enabled successfully", backup_codes: backup_codes})

        error ->
          enable_error(conn, error)
      end
    end
  end

  # `Totp.enable/4` answers a wrong password and a wrong code differently, and reaches its own
  # code budget only after the password passed. Without a budget here the password check was an
  # unthrottled oracle for anyone with a session cookie. It is the `:reauth` budget, shared
  # with `disable/2` and the other password re-confirmations, for the reason given there.
  defp enable_within_budget(user, password, code) do
    case RateLimiter.check_reauth(user.id) do
      {:error, retry_after} ->
        {:error, :rate_limited, retry_after}

      :ok ->
        result = Totp.enable(user, password, code)
        if result == {:error, :incorrect_password}, do: RateLimiter.record_reauth_failure(user.id)
        result
    end
  end

  # The error ladder of `Totp.enable/4`, shared by `enable/2` and `enrol_enable/2`.
  defp enable_error(conn, error) do
    case error do
      {:error, :password_login_disabled} ->
        error(
          conn,
          409,
          "Cannot enable 2FA while password login is disabled. Enable password login first."
        )

      {:error, :already_enabled} ->
        error(conn, 400, "TOTP is already enabled")

      {:error, :not_initiated} ->
        error(conn, 400, "TOTP setup not initiated")

      {:error, :password_required} ->
        error(conn, 400, "Password is required")

      {:error, :incorrect_password} ->
        error(conn, 401, "Incorrect password", "INVALID_PASSWORD")

      {:error, :rate_limited, retry_after} ->
        rate_limited(conn, retry_after)

      {:error, :invalid_code} ->
        error(conn, 401, "Invalid TOTP code", "INVALID_TOTP_CODE")
    end
  end

  # POST /users/totp/enrol/setup
  #
  # Unauthenticated like `verify-login`: the `totp_required` login rule gave this user an
  # enrol-only token instead of a session. Same body and answer as `setup/2`.
  def enrol_setup(conn, params) do
    case Accounts.totp_enrol_user(params["temp_token"]) do
      {:ok, user} ->
        setup(Plug.Conn.assign(conn, :current_user, user), params)

      {:error, :invalid_token} ->
        error(conn, 401, "Invalid temporary token", "INVALID_TEMP_TOKEN")
    end
  end

  # POST /users/totp/enrol/enable
  #
  # Arms TOTP exactly like `enable/2` (password step-up included, LDAP and OIDC accounts are
  # exempt from it there), then finishes the login: a code just used here cannot be replayed at
  # `verify-login`, so this mints the session itself. The answer is the `verify-login` body plus
  # the `backup_codes`. Older sessions of the user are revoked, as `enable/2` does, so a
  # takeover through a leaked password is visible.
  def enrol_enable(conn, params) do
    with {:ok, user} <- Accounts.totp_enrol_user(params["temp_token"]),
         :ok <- require_code(params["totp_code"]),
         {:ok, backup_codes} <-
           enable_within_budget(user, params["password"], params["totp_code"]) do
      user = Accounts.get_user(user.id)
      # No session has the id "", so this revokes every older session row. Like `enable/2`,
      # it leaves the connections of those sessions alone.
      Sessions.revoke_all_for_user(user.id, "")
      issue_session(conn, user, params["rememberMe"] == true, %{backup_codes: backup_codes})
    else
      {:error, :invalid_token} ->
        error(conn, 401, "Invalid temporary token", "INVALID_TEMP_TOKEN")

      {:error, :code_required} ->
        error(conn, 400, "TOTP code is required")

      other ->
        enable_error(conn, other)
    end
  end

  defp require_code(code), do: if(blank?(code), do: {:error, :code_required}, else: :ok)

  # POST /users/totp/disable
  # A budget is checked here, *before* `Totp.disable/4`, because that function only reaches its
  # own `check_totp` after the password comparison (`totp.ex:132-147`) — which left the password
  # check an unthrottled oracle for anyone holding a session cookie.
  #
  # It is the `:reauth` budget, NOT `:totp`: the TOTP bucket gates logging in, so charging a
  # fumbled password here to it would lock the user out of the front door for something they
  # did while already signed in.
  def disable(conn, params) do
    user = conn.assigns.current_user

    case RateLimiter.check_reauth(user.id) do
      {:error, retry_after} -> rate_limited(conn, retry_after)
      :ok -> do_disable(conn, user, params)
    end
  end

  defp do_disable(conn, user, params) do
    case Totp.disable(user, params["password"], params["totp_code"]) do
      :ok ->
        json(conn, %{message: "TOTP disabled successfully"})

      {:error, {:missing_credentials, true}} ->
        error(conn, 400, "A TOTP code is required")

      {:error, {:missing_credentials, false}} ->
        error(conn, 400, "Both password and TOTP code are required")

      {:error, :incorrect_password} ->
        RateLimiter.record_reauth_failure(user.id)
        error(conn, 401, "Incorrect password")

      {:error, :not_enabled} ->
        error(conn, 400, "TOTP is not enabled")

      {:error, :rate_limited, retry_after} ->
        rate_limited(conn, retry_after)

      {:error, :invalid_reauth} ->
        error(conn, 401, "Incorrect password or invalid TOTP code")
    end
  end

  # POST /users/totp/verify-login
  def verify_login(conn, params) do
    temp_token = params["temp_token"]
    code = params["totp_code"]
    remember_me = params["rememberMe"] == true

    cond do
      blank?(temp_token) or blank?(code) ->
        error(conn, 400, "Token and TOTP code are required")

      true ->
        case Totp.verify_login(temp_token, code) do
          {:ok, user} ->
            issue_session(conn, user, remember_me)

          {:error, :invalid_token} ->
            error(conn, 401, "Invalid temporary token")

          {:error, :user_not_found} ->
            error(conn, 404, "User not found")

          {:error, :not_enabled} ->
            error(conn, 400, "TOTP not enabled for this user")

          {:error, :session_expired} ->
            conn
            |> put_status(401)
            |> json(%{error: "Session expired - please log in again", code: "SESSION_EXPIRED"})

          {:error, :rate_limited, retry_after} ->
            rate_limited(conn, retry_after)

          {:error, :invalid_code, remaining} ->
            conn
            |> put_status(401)
            |> json(%{error: "Invalid TOTP code", remainingAttempts: remaining})
        end
    end
  end

  # --- session issuance (mirrors UserController.issue_session) ---------------

  defp issue_session(conn, user, remember_me, extra \\ %{}) do
    {conn, token} = start_session(conn, user, remember_me)

    body =
      %{
        success: true,
        is_admin: user.isAdmin,
        username: user.username,
        userId: user.id,
        is_oidc: user.isOidc == true,
        totp_enabled: user.totpEnabled == true
      }
      |> Map.merge(extra)
      |> maybe_put_token(conn, token)

    json(conn, body)
  end

  # --- helpers ---------------------------------------------------------------

  # Render the otpauth URL to a PNG data URI (the frontend's `qr_code` field), the EQRCode
  # analogue of the Node route's `QRCode.toDataURL`.
  defp qr_data_uri(otpauth_url) do
    png = otpauth_url |> EQRCode.encode() |> EQRCode.png()
    "data:image/png;base64," <> Base.encode64(png)
  end

  defp maybe_put_token(body, conn, token) do
    if native_app?(conn), do: Map.put(body, :token, token), else: body
  end

  defp blank?(nil), do: true
  defp blank?(str) when is_binary(str), do: String.trim(str) == ""
  defp blank?(_), do: false

  # Contract 429 shape for TOTP lockout (`code: "TOTP_RATE_LIMITED"` discriminates it).
  defp rate_limited(conn, retry_after) do
    conn
    |> put_status(429)
    |> json(%{
      error: "Too many TOTP attempts. Please try again later.",
      code: "TOTP_RATE_LIMITED",
      remainingTime: retry_after
    })
  end
end
