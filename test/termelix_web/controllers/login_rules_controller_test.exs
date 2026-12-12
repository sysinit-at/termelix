defmodule TermelixWeb.LoginRulesControllerTest do
  @moduledoc """
  `GET` / `PATCH /users/login-rules`: admin only, validation of every field, all-or-nothing
  writes, and the guard that stops an admin without TOTP from requiring TOTP for everyone.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, Settings, Totp}

  @password "correct horse battery staple"

  setup do
    {:ok, admin, true} = Accounts.register_user("admin", @password)
    {:ok, user, false} = Accounts.register_user("user", @password)
    %{admin: admin, user: user}
  end

  test "defaults leave every rule off or unchanged", %{admin: admin} do
    assert get(authed(admin), "/users/login-rules") |> json_response(200) == %{
             "rememberMeEnabled" => true,
             "rememberMeDays" => 30,
             "sessionMaxHours" => 0,
             "sessionIdleMinutes" => 0,
             "totpRequired" => false
           }
  end

  test "non-admins are refused", %{user: user} do
    assert get(authed(user), "/users/login-rules") |> json_response(403)

    assert patch(authed(user), "/users/login-rules", %{rememberMeDays: 7})
           |> json_response(403)

    assert Settings.remember_me_days() == 30
  end

  test "a partial update writes only the given rules", %{admin: admin} do
    body =
      authed(admin)
      |> patch("/users/login-rules", %{
        rememberMeEnabled: false,
        rememberMeDays: 7,
        sessionMaxHours: 12,
        sessionIdleMinutes: 15
      })
      |> json_response(200)

    assert body == %{
             "rememberMeEnabled" => false,
             "rememberMeDays" => 7,
             "sessionMaxHours" => 12,
             "sessionIdleMinutes" => 15,
             "totpRequired" => false
           }

    assert Settings.session_idle_minutes() == 15

    # Back to off.
    body =
      authed(admin) |> patch("/users/login-rules", %{sessionMaxHours: 0}) |> json_response(200)

    assert body["sessionMaxHours"] == 0
    assert body["rememberMeDays"] == 7
  end

  test "invalid values are a 400 and nothing is written", %{admin: admin} do
    cases = [
      {%{rememberMeDays: 0}, "rememberMeDays must be a whole number from 1 to 365"},
      {%{rememberMeDays: 366}, "rememberMeDays must be a whole number from 1 to 365"},
      {%{rememberMeDays: "30"}, "rememberMeDays must be a whole number from 1 to 365"},
      {%{sessionMaxHours: -1}, "sessionMaxHours must be a whole number from 0 to 8760"},
      {%{sessionIdleMinutes: 10_081},
       "sessionIdleMinutes must be a whole number from 0 to 10080"},
      {%{sessionIdleMinutes: 1.5}, "sessionIdleMinutes must be a whole number from 0 to 10080"},
      {%{rememberMeEnabled: "no"}, "rememberMeEnabled must be true or false"},
      {%{totpRequired: 1}, "totpRequired must be true or false"},
      {%{sessionMaxHours: 5, rememberMeDays: 0},
       "rememberMeDays must be a whole number from 1 to 365"}
    ]

    for {params, message} <- cases do
      conn =
        authed(admin)
        |> put_req_header("content-type", "application/json")
        |> patch("/users/login-rules", Jason.encode!(params))

      assert json_response(conn, 400) == %{"error" => message}, inspect(params)
    end

    assert Settings.session_max_hours() == 0
  end

  test "an admin without TOTP cannot turn totpRequired on", %{admin: admin} do
    conn = authed(admin) |> patch("/users/login-rules", %{totpRequired: true})
    assert json_response(conn, 409)["error"] =~ "Enable two-factor authentication"
    refute Settings.totp_required?()
  end

  test "an admin with TOTP can turn totpRequired on", %{admin: admin} do
    admin = enable_totp!(admin)

    body =
      authed(admin) |> patch("/users/login-rules", %{totpRequired: true}) |> json_response(200)

    assert body["totpRequired"] == true
    assert Settings.totp_required?()
  end

  test "once on, an admin without TOTP can still save the other rules", %{admin: admin} do
    Settings.put_value("totp_required", "true")

    body =
      authed(admin)
      |> patch("/users/login-rules", %{totpRequired: true, rememberMeDays: 5})
      |> json_response(200)

    assert body["rememberMeDays"] == 5
  end

  defp authed(user) do
    {:ok, token, _} = Accounts.issue_login_session(user, "web", "test", false)
    build_conn() |> put_req_header("authorization", "Bearer " <> token)
  end

  defp enable_totp!(user) do
    {:ok, %{secret: secret}} = Totp.setup(user)
    past = System.os_time(:second) - 60
    raw = secret |> String.upcase() |> Base.decode32!(padding: false)
    code = NimbleTOTP.verification_code(raw, time: past)
    {:ok, _} = Totp.enable(Accounts.get_user(user.id), @password, code, past)
    Accounts.get_user(user.id)
  end
end
