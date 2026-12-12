defmodule TermelixWeb.StepUpController do
  @moduledoc """
  The human step-up door of `Termelix.ConnectPolicy` (see `docs/notes/HUMAN_CONNECT_POLICY.md`).

  `POST /users/step-up` runs on a full session only: the `:authenticated` pipeline rejects a
  `pendingTOTP` interim token with 401 `TOTP_REQUIRED`, so the second login factor cannot be
  skipped through here. The caller proves presence with the method the policy named: a TOTP code
  when TOTP is on, else the account password. A password is NOT accepted from a user with TOTP
  on, because the password is exactly what a phished or leaked credential set already holds.

  Brute force uses the budgets the other re-authentication endpoints use: `{:reauth_totp, uid}`
  (shared with `totp/enable` and `totp/disable`) and `{:reauth, uid}` (shared with `unlock-data`
  and `totp/disable`). Keyed on the account, not the IP, because the attacker this exists for
  holds a stolen cookie and can rotate addresses.

  `GET`/`POST /users/human-step-up` read and write the two admin settings.
  """
  use TermelixWeb, :controller

  import TermelixWeb.ControllerHelpers,
    only: [error: 3, error: 4, parse_id: 1, auth_session_id: 1, client_ip: 1]

  alias Termelix.Accounts
  alias Termelix.Audit
  alias Termelix.ConnectPolicy.StepUp, as: Policy
  alias Termelix.Hosts
  alias Termelix.RateLimiter
  alias Termelix.Settings
  alias Termelix.StepUp
  alias Termelix.Totp

  # POST /users/step-up  body {hostId, code} | {hostId, password}
  def create(conn, params) do
    user = conn.assigns.current_user

    with {:ok, host_id} <- parse_id(params["hostId"]),
         %{} = host <- Hosts.get_for_user(host_id, user.id),
         true <- Policy.vault_open?(user.id) do
      verify(conn, user, host, Policy.method(user), params)
    else
      :error -> error(conn, 400, "hostId is required")
      nil -> error(conn, 404, "Host not found")
      # Sealed vault: the TOTP secret and the password hash cannot be read, so no proof can
      # succeed. Answer the doors' "locked" state before any check, and spend no attempt.
      false -> error(conn, 423, "Encrypted data is locked")
    end
  end

  defp verify(conn, _user, _host, {:error, :no_step_up_method}, _params) do
    error(
      conn,
      400,
      "Your account has no step-up method. Turn on TOTP in your profile, then retry."
    )
  end

  defp verify(conn, user, host, {:ok, "totp"}, params) do
    case present(params["code"]) do
      nil ->
        error(conn, 400, "A TOTP code is required")

      code ->
        case Totp.verify_step_up(user, code) do
          :ok ->
            grant(conn, user, host, "totp")

          {:error, :invalid_code, remaining} ->
            audit_failure(conn, user, host, "totp", "invalid code")

            conn
            |> put_status(401)
            |> json(%{
              error: "Invalid TOTP code",
              code: "INVALID_TOTP_CODE",
              remainingAttempts: remaining
            })

          {:error, :rate_limited, retry_after} ->
            audit_failure(conn, user, host, "totp", "rate limited")
            rate_limited(conn, retry_after)

          {:error, :not_enabled} ->
            error(conn, 400, "TOTP is not enabled")
        end
    end
  end

  defp verify(conn, user, host, {:ok, "password"}, params) do
    case present(params["password"]) do
      nil ->
        error(conn, 400, "Password is required")

      password ->
        case RateLimiter.check_reauth(user.id) do
          {:error, retry_after} ->
            audit_failure(conn, user, host, "password", "rate limited")
            rate_limited(conn, retry_after)

          :ok ->
            case Accounts.authenticate(user.username, password) do
              {:ok, _user} ->
                RateLimiter.reset_reauth(user.id)
                grant(conn, user, host, "password")

              {:error, _reason} ->
                RateLimiter.record_reauth_failure(user.id)
                audit_failure(conn, user, host, "password", "invalid password")
                error(conn, 401, "Invalid password", "INVALID_PASSWORD")
            end
        end
    end
  end

  defp grant(conn, user, host, method) do
    minutes = Settings.human_step_up_grace_minutes()
    :ok = StepUp.grant(user.id, auth_session_id(conn), host.id, minutes * 60_000)

    Audit.log(user, "step_up_granted", "host", %{
      resource_id: to_string(host.id),
      resource_name: host.name,
      details: Jason.encode!(%{method: method, graceMinutes: minutes}),
      ip_address: client_ip(conn)
    })

    json(conn, %{success: true, hostId: host.id, expiresInSeconds: minutes * 60})
  end

  defp audit_failure(conn, user, host, method, why) do
    Audit.log(user, "step_up_failed", "host", %{
      resource_id: to_string(host.id),
      resource_name: host.name,
      details: Jason.encode!(%{method: method}),
      ip_address: client_ip(conn),
      success: false,
      error_message: why
    })
  end

  defp rate_limited(conn, retry_after) do
    conn
    |> put_status(429)
    |> json(%{error: "Too many attempts. Please try again later.", remainingTime: retry_after})
  end

  defp present(v) when is_binary(v), do: if(String.trim(v) == "", do: nil, else: v)
  defp present(_), do: nil

  # --- admin settings -----------------------------------------------------------

  # GET /users/human-step-up
  def show_settings(conn, _params), do: json(conn, settings_view())

  # POST /users/human-step-up  body {enabled?, graceMinutes?}
  def update_settings(conn, params) do
    with :ok <- validate_enabled(params),
         :ok <- validate_minutes(params) do
      if is_boolean(params["enabled"]),
        do: Settings.put_value("human_step_up_enabled", to_string(params["enabled"]))

      if is_integer(params["graceMinutes"]),
        do:
          Settings.put_value(
            "human_step_up_grace_minutes",
            Integer.to_string(params["graceMinutes"])
          )

      view = settings_view()

      Audit.log(conn.assigns.current_user, "human_step_up_settings_updated", "setting", %{
        details: Jason.encode!(view),
        ip_address: client_ip(conn)
      })

      json(conn, view)
    else
      {:error, message} -> error(conn, 400, message)
    end
  end

  defp validate_enabled(%{"enabled" => v}) when not is_boolean(v),
    do: {:error, "enabled must be a boolean"}

  defp validate_enabled(_params), do: :ok

  defp validate_minutes(%{"graceMinutes" => v}) do
    bounds = Settings.human_step_up_grace_bounds()

    if is_integer(v) and v in bounds,
      do: :ok,
      else: {:error, "graceMinutes must be an integer from #{bounds.first} to #{bounds.last}"}
  end

  defp validate_minutes(_params), do: :ok

  defp settings_view do
    %{
      enabled: Settings.human_step_up_enabled?(),
      graceMinutes: Settings.human_step_up_grace_minutes()
    }
  end
end
