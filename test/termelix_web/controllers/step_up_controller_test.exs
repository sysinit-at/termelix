defmodule TermelixWeb.StepUpControllerTest do
  @moduledoc """
  `POST /users/step-up` and the admin settings pair, through the real router and a real login
  token, so the `:authenticated` pipeline (and its pendingTOTP refusal) is part of what is tested.
  """
  use TermelixWeb.ConnCase

  import Ecto.Query, only: [from: 2]

  alias Termelix.{Accounts, Hosts, RateLimiter, Repo, StepUp, Totp}
  alias Termelix.Schema.AuditLog

  @password "correct horse battery staple"

  setup do
    RateLimiter.reset_all()
    StepUp.reset_all()
    {token, user} = register_and_login("su-#{System.unique_integer([:positive])}")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "guarded",
        ip: "127.0.0.1",
        port: 22,
        username: "tester",
        authType: "password",
        password: "s3cret",
        connectionType: "ssh",
        requireWebApproval: true
      })

    %{token: token, user: user, host: host, sid: session_id(token)}
  end

  describe "password method" do
    test "the right password writes a grace for this auth session and host", ctx do
      body =
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, password: @password})
        |> json_response(200)

      assert body["success"] == true
      assert body["expiresInSeconds"] == 15 * 60
      assert StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
      refute StepUp.has_grace?(ctx.user.id, "another-session", ctx.host.id)
      assert audited?(ctx.user.id, "step_up_granted", true)
    end

    test "a wrong password is 401, writes no grace, and is audited", ctx do
      body =
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, password: "nope"})
        |> json_response(401)

      # A constant code beside the message, so clients stop matching on the text.
      assert body == %{"error" => "Invalid password", "code" => "INVALID_PASSWORD"}

      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
      assert audited?(ctx.user.id, "step_up_failed", false)
    end

    test "five wrong passwords lock the step-up out, even for the right one", ctx do
      for _ <- 1..5 do
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, password: "nope"})
        |> json_response(401)
      end

      body =
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, password: @password})
        |> json_response(429)

      assert body["remainingTime"] > 0
      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    end

    test "the budget is the one unlock-data spends, so it cannot be doubled", ctx do
      for _ <- 1..5, do: RateLimiter.record_reauth_failure(ctx.user.id)

      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id, password: @password})
      |> json_response(429)
    end

    test "missing password is 400", ctx do
      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id})
      |> json_response(400)
    end
  end

  describe "totp method" do
    setup ctx do
      {user, secret} = enable_totp!(ctx.user)
      Map.merge(ctx, %{user: user, secret: secret})
    end

    test "a current code writes a grace", ctx do
      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id, code: current_code(ctx.secret)})
      |> json_response(200)

      assert StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    end

    test "the same code cannot be replayed", ctx do
      code = current_code(ctx.secret)

      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id, code: code})
      |> json_response(200)

      StepUp.reset_all()

      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id, code: code})
      |> json_response(401)

      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    end

    test "a wrong code is 401 with the attempts left", ctx do
      body =
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, code: "000000x"})
        |> json_response(401)

      assert body["remainingAttempts"] == 4
      assert body["error"] == "Invalid TOTP code"
      assert body["code"] == "INVALID_TOTP_CODE"
      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    end

    test "five wrong codes lock out", ctx do
      for _ <- 1..5 do
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, code: "000000x"})
        |> json_response(401)
      end

      authed(ctx.token)
      |> post_json("/users/step-up", %{hostId: ctx.host.id, code: current_code(ctx.secret)})
      |> json_response(429)
    end

    test "a password is refused when TOTP is on", ctx do
      body =
        authed(ctx.token)
        |> post_json("/users/step-up", %{hostId: ctx.host.id, password: @password})
        |> json_response(400)

      assert body["error"] =~ "TOTP code"
      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    end

    test "a pendingTOTP interim token is refused", ctx do
      login =
        build_conn()
        |> post("/users/login", %{username: ctx.user.username, password: @password})
        |> json_response(200)

      assert login["requires_totp"] == true

      body =
        authed(login["temp_token"])
        |> post_json("/users/step-up", %{hostId: ctx.host.id, code: current_code(ctx.secret)})
        |> json_response(401)

      assert body["code"] == "TOTP_REQUIRED"
    end
  end

  describe "sealed vault" do
    test "answers 423 locked before any check and spends no attempt", ctx do
      seal_vault!(ctx.user.id)

      for body <- List.duplicate(%{password: "nope"}, 6) ++ [%{code: "123456"}] do
        assert %{"error" => "Encrypted data is locked"} =
                 authed(ctx.token)
                 |> post_json("/users/step-up", Map.put(body, :hostId, ctx.host.id))
                 |> json_response(423)
      end

      assert RateLimiter.check_reauth(ctx.user.id) == :ok
      assert RateLimiter.check_reauth_totp(ctx.user.id) == :ok
      refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
      refute audited?(ctx.user.id, "step_up_failed", false)
    end
  end

  test "a host that is not the caller's is 404", ctx do
    {other_token, _other} = register_and_login("su-o-#{System.unique_integer([:positive])}")

    authed(other_token)
    |> post_json("/users/step-up", %{hostId: ctx.host.id, password: @password})
    |> json_response(404)
  end

  test "logout drops the account's graces", ctx do
    StepUp.grant(ctx.user.id, ctx.sid, ctx.host.id, 60_000)
    StepUp.grant(ctx.user.id, "other-device", ctx.host.id, 60_000)

    authed(ctx.token) |> post("/users/logout") |> json_response(200)

    refute StepUp.has_grace?(ctx.user.id, ctx.sid, ctx.host.id)
    refute StepUp.has_grace?(ctx.user.id, "other-device", ctx.host.id)
  end

  describe "admin settings" do
    test "read and write both keys", ctx do
      assert %{"enabled" => false, "graceMinutes" => 15} =
               authed(ctx.token) |> get("/users/human-step-up") |> json_response(200)

      assert %{"enabled" => true, "graceMinutes" => 30} =
               authed(ctx.token)
               |> post_json("/users/human-step-up", %{enabled: true, graceMinutes: 30})
               |> json_response(200)

      assert Termelix.Settings.human_step_up_enabled?()
    end

    test "grace minutes out of bounds or not an integer are 400", ctx do
      for bad <- [0, 481, "15", 1.5] do
        authed(ctx.token)
        |> post_json("/users/human-step-up", %{graceMinutes: bad})
        |> json_response(400)
      end

      authed(ctx.token)
      |> post_json("/users/human-step-up", %{enabled: "yes"})
      |> json_response(400)
    end

    test "a non-admin cannot read or write them", _ctx do
      {token, user} = register_and_login("su-n-#{System.unique_integer([:positive])}")
      refute user.isAdmin

      authed(token) |> get("/users/human-step-up") |> json_response(403)

      authed(token)
      |> post_json("/users/human-step-up", %{enabled: true})
      |> json_response(403)
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp audited?(user_id, action, success) do
    Repo.exists?(
      from(a in AuditLog,
        where: a.userId == ^user_id and a.action == ^action and a.success == ^success
      )
    )
  end

  # A wrapped DEK the master key cannot open: exactly what a sealed vault looks like to
  # `UserKeyManager`, without stopping the key manager the rest of the suite shares.
  defp seal_vault!(user_id) do
    Termelix.Settings.put_value("user_dek_v3_#{user_id}", "sealed")
    Termelix.Crypto.UserKeyManager.invalidate(user_id)
    assert Termelix.Crypto.UserKeyManager.try_get_user_dek(user_id) == nil
  end

  defp session_id(token) do
    {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
    sid
  end

  defp enable_totp!(user) do
    {:ok, %{secret: secret}} = Totp.setup(user)
    past = System.os_time(:second) - 60

    {:ok, _codes} =
      Totp.enable(Accounts.get_user(user.id), @password, code_at(secret, past), past)

    {Accounts.get_user(user.id), secret}
  end

  defp current_code(secret), do: secret |> raw_secret() |> NimbleTOTP.verification_code()
  defp code_at(secret, time), do: NimbleTOTP.verification_code(raw_secret(secret), time: time)
  defp raw_secret(secret), do: secret |> String.upcase() |> Base.decode32!(padding: false)

  defp register_and_login(username) do
    build_conn()
    |> post("/users/create", %{username: username, password: @password})
    |> json_response(200)

    login = post(build_conn(), "/users/login", %{username: username, password: @password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end
end
