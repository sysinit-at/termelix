defmodule TermelixWeb.TotpTest do
  @moduledoc """
  Coverage for the TOTP 2FA surface (`Termelix.Totp` + `TermelixWeb.TotpController`): setup mints
  and DEK-encrypts a base32 secret; enable verifies the initial code and issues backup codes;
  verify-login validates the `pendingTOTP` interim token and completes the second login step
  (TOTP code or a one-time backup code), minting a session + `jwt` cookie; disable requires
  password + code and clears the secret. Also covered: the TOTP rate limiter (5 failures →
  lockout, `remainingAttempts` in the 401 envelope, 429 `TOTP_RATE_LIMITED`) and timestep
  anti-replay protection (an accepted code cannot be reused).

  The context is exercised directly, and the controller actions are invoked directly with a
  conn carrying the authenticated-user assigns (the same pattern as `sftp_test.exs`), so the
  suite does not depend on the TOTP routes being wired into the router. The one routed call is
  `/users/login`, to prove the existing login fold-in returns `requires_totp` + `temp_token`.

  Time is never slept on: `enable_totp!/1` enables at an already-elapsed step (real now − 60s)
  so codes generated for the real current step are strictly newer than the enable-time step
  (the anti-replay rule), and the replay tests inject explicit `now` values.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Id, RateLimiter, Repo, Sessions, Totp}
  alias Termelix.Schema.User
  alias TermelixWeb.TotpController

  @password "correct horse battery staple"

  setup do
    RateLimiter.reset_all()
    {:ok, user, true} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  describe "Totp context" do
    test "setup mints a base32 secret + otpauth url and stores it encrypted", %{user: user} do
      assert {:ok, %{secret: secret, otpauth_url: url}} = Totp.setup(user)
      assert {:ok, _raw} = Base.decode32(secret, padding: false)
      assert String.starts_with?(url, "otpauth://totp/Termelix")
      assert String.contains?(url, "secret=#{secret}")

      # Persisted as a DEK envelope, never as the plaintext base32.
      stored = Accounts.get_user(user.id).totpSecret
      assert String.starts_with?(stored, "{")
      refute stored == secret
    end

    test "setup is rejected once TOTP is enabled", %{user: user} do
      {enabled_user, _secret, _codes} = enable_totp!(user)
      assert {:error, :already_enabled} = Totp.setup(enabled_user)
    end

    test "enable verifies the code, flips totpEnabled, and returns 8 backup codes", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)

      assert {:ok, codes} = Totp.enable(user, @password, current_code(secret))
      assert length(codes) == 8
      assert Enum.all?(codes, &(String.length(&1) == 8))

      reloaded = Accounts.get_user(user.id)
      assert reloaded.totpEnabled == true
      # Backup codes are stored encrypted, not as the plaintext JSON array.
      assert String.starts_with?(reloaded.totpBackupCodes, "{")
    end

    test "enable rejects an invalid code", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)
      assert {:error, :invalid_code} = Totp.enable(user, @password, invalid_code(secret))
    end

    test "enable before setup is not_initiated", %{user: user} do
      assert {:error, :not_initiated} = Totp.enable(user, @password, "123456")
    end

    test "enable without a password is password_required", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)
      assert {:error, :password_required} = Totp.enable(user, nil, current_code(secret))
    end

    test "enable with a wrong password is incorrect_password", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)

      assert {:error, :incorrect_password} =
               Totp.enable(user, "wrong-password", current_code(secret))
    end

    # An admin can link an OIDC identity to a password account. The link sets `isOidc` and
    # keeps the password, so the exemption goes by the stored hash and not by the flag.
    test "enable asks a linked account for its password", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(link_oidc!(user))
      linked = Accounts.get_user(user.id)

      assert {:error, :password_required} = Totp.enable(linked, nil, current_code(secret))
      assert {:error, :incorrect_password} = Totp.enable(linked, "guess", current_code(secret))
      refute Accounts.get_user(user.id).totpEnabled

      assert {:ok, _codes} = Totp.enable(linked, @password, current_code(secret))
    end

    test "disable asks a linked account for its password", %{user: user} do
      {enabled, secret, _backup_codes} = enable_totp!(user)
      linked = link_oidc!(enabled)

      assert {:error, {:missing_credentials, false}} =
               Totp.disable(linked, nil, current_code(secret))

      assert {:error, :incorrect_password} = Totp.disable(linked, "guess", current_code(secret))
      assert Accounts.get_user(user.id).totpEnabled
    end

    test "enable with the code alone is allowed for a user with no password", %{user: _user} do
      oidc_user = insert_oidc_user()
      {:ok, %{secret: secret}} = Totp.setup(oidc_user)
      oidc_user = Accounts.get_user(oidc_user.id)

      assert {:ok, codes} = Totp.enable(oidc_user, nil, current_code(secret))
      assert length(codes) == 8
    end

    test "verify_login accepts a valid pending token + current code", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      temp = Accounts.pending_totp_token(enabled_user)

      assert {:ok, verified} = Totp.verify_login(temp, current_code(secret))
      assert verified.id == enabled_user.id
    end

    test "verify_login accepts a backup code once, then rejects its reuse", %{user: user} do
      {enabled_user, _secret, codes} = enable_totp!(user)
      code = hd(codes)

      assert {:ok, _} = Totp.verify_login(Accounts.pending_totp_token(enabled_user), code)
      # A backup code is single-use — consumed above, it no longer validates.
      assert {:error, :invalid_code, _remaining} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), code)
    end

    test "verify_login rejects a garbage token", %{user: user} do
      {_enabled_user, secret, _codes} = enable_totp!(user)
      assert {:error, :invalid_token} = Totp.verify_login("not-a-jwt", current_code(secret))
    end

    test "verify_login rejects a non-pending (real session) token", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      {:ok, real_token, _session} = Accounts.create_session(enabled_user, "web", "test", 3600)
      assert {:error, :invalid_token} = Totp.verify_login(real_token, current_code(secret))
    end

    # Two requests that both loaded the user before either wrote. The list of codes came from
    # the caller's copy of the row, so the same code passed twice, and two different codes
    # written from the same copy put the first one back.
    test "a backup code is used once, also by callers with an old copy of the user", %{
      user: user
    } do
      {enabled, _secret, [first, second | _]} = enable_totp!(user)

      assert :ok = Totp.verify_step_up(enabled, first)
      assert {:error, :invalid_code, _} = Totp.verify_step_up(enabled, first)

      assert :ok = Totp.verify_step_up(enabled, second)
      assert {:error, :invalid_code, _} = Totp.verify_step_up(Accounts.get_user(user.id), first)
      assert {:error, :invalid_code, _} = Totp.verify_step_up(Accounts.get_user(user.id), second)
    end

    test "disable with password + code clears the secret and backup codes", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)

      assert :ok = Totp.disable(enabled_user, @password, current_code(secret))

      reloaded = Accounts.get_user(user.id)
      assert reloaded.totpEnabled == false
      assert reloaded.totpSecret == nil
      assert reloaded.totpBackupCodes == nil
    end

    test "disable accepts a backup code in place of a TOTP code", %{user: user} do
      {enabled_user, _secret, codes} = enable_totp!(user)
      assert :ok = Totp.disable(enabled_user, @password, hd(codes))
    end

    test "disable rejects a wrong password", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)

      assert {:error, :incorrect_password} =
               Totp.disable(enabled_user, "wrong-password", current_code(secret))
    end

    test "disable without a code is missing_credentials", %{user: user} do
      {enabled_user, _secret, _codes} = enable_totp!(user)
      assert {:error, {:missing_credentials, false}} = Totp.disable(enabled_user, @password, nil)
    end
  end

  describe "TOTP replay protection" do
    test "the same code cannot be used twice at verify-login", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      now = System.os_time(:second)
      code = code_at(secret, now)

      assert {:ok, _} = Totp.verify_login(Accounts.pending_totp_token(enabled_user), code, now)

      assert {:error, :invalid_code, _remaining} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), code, now)
    end

    test "the code consumed at enable cannot be replayed at verify-login", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      now = System.os_time(:second)
      code = code_at(secret, now)

      assert {:ok, _codes} = Totp.enable(Accounts.get_user(user.id), @password, code, now)

      temp = Accounts.pending_totp_token(Accounts.get_user(user.id))
      assert {:error, :invalid_code, _} = Totp.verify_login(temp, code, now)
    end

    test "an older-step code is rejected once a newer step was accepted", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      now = System.os_time(:second)

      assert {:ok, _} =
               Totp.verify_login(
                 Accounts.pending_totp_token(enabled_user),
                 code_at(secret, now),
                 now
               )

      # The previous step's code is inside the acceptance window but older than the
      # last accepted step — a replay.
      assert {:error, :invalid_code, _} =
               Totp.verify_login(
                 Accounts.pending_totp_token(enabled_user),
                 code_at(secret, now - 30),
                 now
               )
    end

    test "codes from successive steps are each accepted once", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      now = System.os_time(:second)

      assert {:ok, _} =
               Totp.verify_login(
                 Accounts.pending_totp_token(enabled_user),
                 code_at(secret, now),
                 now
               )

      assert {:ok, _} =
               Totp.verify_login(
                 Accounts.pending_totp_token(enabled_user),
                 code_at(secret, now + 30),
                 now + 30
               )
    end

    test "re-enabling after disable starts a fresh anti-replay chain", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      now = System.os_time(:second)

      assert :ok = Totp.disable(enabled_user, @password, code_at(secret, now), now)

      # Fresh secret + enable at the same wall-clock step works (no stale marker).
      {:ok, %{secret: new_secret}} = Totp.setup(Accounts.get_user(user.id))

      assert {:ok, _codes} =
               Totp.enable(Accounts.get_user(user.id), @password, code_at(new_secret, now), now)
    end
  end

  describe "TOTP rate limiting" do
    test "verify-login reports remaining attempts, then locks out with retry-after", %{
      user: user
    } do
      {enabled_user, secret, _codes} = enable_totp!(user)
      bad = invalid_code(secret)

      for remaining <- 4..0//-1 do
        assert {:error, :invalid_code, ^remaining} =
                 Totp.verify_login(Accounts.pending_totp_token(enabled_user), bad)
      end

      assert {:error, :rate_limited, retry} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), bad)

      assert is_integer(retry) and retry > 0

      # Even a valid code is refused while locked out.
      assert {:error, :rate_limited, _} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), current_code(secret))
    end

    test "a successful verify-login resets the failure budget", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      bad = invalid_code(secret)

      for _ <- 1..4 do
        assert {:error, :invalid_code, _} =
                 Totp.verify_login(Accounts.pending_totp_token(enabled_user), bad)
      end

      assert {:ok, _} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), current_code(secret))

      # Budget restored: the next failure is a plain 401 with 4 attempts left, not a lockout.
      assert {:error, :invalid_code, 4} =
               Totp.verify_login(Accounts.pending_totp_token(enabled_user), bad)
    end

    test "enable locks out after 5 bad codes", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)
      bad = invalid_code(secret)

      for _ <- 1..5 do
        assert {:error, :invalid_code} = Totp.enable(user, @password, bad)
      end

      assert {:error, :rate_limited, retry} = Totp.enable(user, @password, bad)
      assert is_integer(retry) and retry > 0
    end

    test "exhausting disable's failed-code budget does not touch the login TOTP budget", %{
      user: user
    } do
      {enabled_user, secret, _codes} = enable_totp!(user)
      bad = invalid_code(secret)

      for _ <- 1..5 do
        assert {:error, :invalid_reauth} = Totp.disable(enabled_user, @password, bad)
      end

      assert {:error, :rate_limited, retry} = Totp.disable(enabled_user, @password, bad)
      assert is_integer(retry) and retry > 0

      # A real login's TOTP check is a separate bucket (`{:totp, user_id}` vs
      # `{:reauth_totp, user_id}`) — the owner locked out of the authenticated `disable`
      # action by five fumbled codes can still complete a login with the correct one.
      temp = Accounts.pending_totp_token(enabled_user)
      assert {:ok, verified} = Totp.verify_login(temp, current_code(secret))
      assert verified.id == enabled_user.id
    end
  end

  describe "TotpController rate-limit envelopes" do
    test "verify-login failures carry remainingAttempts; lockout is a 429", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)
      temp = Accounts.pending_totp_token(enabled_user)
      bad = invalid_code(secret)

      resp =
        build_conn()
        |> TotpController.verify_login(%{"temp_token" => temp, "totp_code" => bad})
        |> json_response(401)

      assert resp["error"] == "Invalid TOTP code"
      assert resp["remainingAttempts"] == 4

      for _ <- 1..4 do
        build_conn()
        |> TotpController.verify_login(%{"temp_token" => temp, "totp_code" => bad})
        |> json_response(401)
      end

      resp =
        build_conn()
        |> TotpController.verify_login(%{"temp_token" => temp, "totp_code" => bad})
        |> json_response(429)

      assert resp["code"] == "TOTP_RATE_LIMITED"
      assert is_integer(resp["remainingTime"]) and resp["remainingTime"] > 0
    end

    test "enable lockout is the same 429 contract shape", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)
      bad = invalid_code(secret)

      for _ <- 1..5 do
        user
        |> user_conn()
        |> TotpController.enable(%{"password" => @password, "totp_code" => bad})
        |> json_response(401)
      end

      resp =
        user
        |> user_conn()
        |> TotpController.enable(%{"password" => @password, "totp_code" => bad})
        |> json_response(429)

      assert resp["code"] == "TOTP_RATE_LIMITED"
    end

    # `enable` answers "wrong password" and "wrong code" differently, so without a budget a
    # stolen cookie could guess the account password there, one bcrypt per request.
    test "enable stops answering password guesses after five wrong ones", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)

      for _ <- 1..5 do
        user
        |> user_conn()
        |> TotpController.enable(%{"password" => "guess", "totp_code" => current_code(secret)})
        |> json_response(401)
      end

      # The right password is not tried any more either: the answer would confirm it.
      user
      |> user_conn()
      |> TotpController.enable(%{"password" => @password, "totp_code" => invalid_code(secret)})
      |> json_response(429)

      refute Accounts.get_user(user.id).totpEnabled
    end

    test "password guesses at enable and at disable share one budget", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      user = Accounts.get_user(user.id)

      for _ <- 1..5 do
        user
        |> user_conn()
        |> TotpController.enable(%{"password" => "guess", "totp_code" => current_code(secret)})
        |> json_response(401)
      end

      user
      |> user_conn()
      |> TotpController.disable(%{"password" => "guess", "totp_code" => current_code(secret)})
      |> json_response(429)
    end
  end

  describe "TotpController actions" do
    test "POST setup returns the secret + a PNG data-uri qr_code", %{user: user} do
      resp = user |> user_conn() |> TotpController.setup(%{}) |> json_response(200)

      assert {:ok, _raw} = Base.decode32(resp["secret"], padding: false)
      assert String.starts_with?(resp["qr_code"], "data:image/png;base64,")
    end

    test "POST setup once enabled is a 400", %{user: user} do
      {enabled_user, _secret, _codes} = enable_totp!(user)

      resp = enabled_user |> user_conn() |> TotpController.setup(%{}) |> json_response(400)
      assert resp["error"] == "TOTP is already enabled"
    end

    test "POST enable returns a message + backup codes", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      reloaded = Accounts.get_user(user.id)

      resp =
        reloaded
        |> user_conn()
        |> TotpController.enable(%{"password" => @password, "totp_code" => current_code(secret)})
        |> json_response(200)

      assert resp["message"] == "TOTP enabled successfully"
      assert length(resp["backup_codes"]) == 8
    end

    test "POST enable without a code is a 400", %{user: user} do
      resp = user |> user_conn() |> TotpController.enable(%{}) |> json_response(400)
      assert resp["error"] == "TOTP code is required"
    end

    test "POST enable without a password is a 400", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      reloaded = Accounts.get_user(user.id)

      resp =
        reloaded
        |> user_conn()
        |> TotpController.enable(%{"totp_code" => current_code(secret)})
        |> json_response(400)

      assert resp["error"] == "Password is required"
    end

    test "POST enable with a wrong password is a 401", %{user: user} do
      {:ok, %{secret: secret}} = Totp.setup(user)
      reloaded = Accounts.get_user(user.id)

      resp =
        reloaded
        |> user_conn()
        |> TotpController.enable(%{"password" => "nope", "totp_code" => current_code(secret)})
        |> json_response(401)

      assert resp["error"] == "Incorrect password"
    end

    test "POST enable revokes the user's other sessions but keeps the current one", %{
      user: user
    } do
      {:ok, %{secret: secret}} = Totp.setup(user)
      reloaded = Accounts.get_user(user.id)

      {:ok, _current_token, current_session} =
        Accounts.create_session(reloaded, "web", "current", 3600)

      {:ok, _other_token, other_session} =
        Accounts.create_session(reloaded, "web", "other", 3600)

      conn =
        reloaded
        |> user_conn()
        |> Plug.Conn.assign(:jwt_claims, %{"sessionId" => current_session.id})

      resp =
        conn
        |> TotpController.enable(%{"password" => @password, "totp_code" => current_code(secret)})
        |> json_response(200)

      assert resp["message"] == "TOTP enabled successfully"
      assert Sessions.get(current_session.id).id == current_session.id
      refute Sessions.get(other_session.id)
    end

    test "a user with no password enables with the code alone", %{} do
      oidc_user = insert_oidc_user()
      {:ok, %{secret: secret}} = Totp.setup(oidc_user)
      oidc_user = Accounts.get_user(oidc_user.id)

      resp =
        oidc_user
        |> user_conn()
        |> TotpController.enable(%{"totp_code" => current_code(secret)})
        |> json_response(200)

      assert resp["message"] == "TOTP enabled successfully"
    end

    test "POST disable with a wrong password is a 401", %{user: user} do
      {enabled_user, secret, _codes} = enable_totp!(user)

      resp =
        enabled_user
        |> user_conn()
        |> TotpController.disable(%{"password" => "nope", "totp_code" => current_code(secret)})
        |> json_response(401)

      assert resp["error"] == "Incorrect password"
    end

    test "POST verify-login mints a session (jwt cookie) and returns the auth shape", %{
      user: user
    } do
      {enabled_user, secret, _codes} = enable_totp!(user)
      temp = Accounts.pending_totp_token(enabled_user)

      conn =
        build_conn()
        |> TotpController.verify_login(%{
          "temp_token" => temp,
          "totp_code" => current_code(secret)
        })

      resp = json_response(conn, 200)
      assert resp["success"] == true
      assert resp["userId"] == enabled_user.id
      assert resp["username"] == "alice"
      assert resp["is_admin"] == true
      assert resp["is_oidc"] == false
      assert resp["totp_enabled"] == true
      # Browser clients receive the token via the httpOnly cookie, not the body.
      refute Map.has_key?(resp, "token")
      assert %{"jwt" => %{value: jwt}} = conn.resp_cookies
      assert is_binary(jwt) and jwt != ""
    end

    test "POST verify-login with a bad token is a 401" do
      resp =
        build_conn()
        |> TotpController.verify_login(%{"temp_token" => "nope", "totp_code" => "123456"})
        |> json_response(401)

      assert resp["error"] == "Invalid temporary token"
    end

    test "POST verify-login missing fields is a 400" do
      resp =
        build_conn()
        |> TotpController.verify_login(%{"temp_token" => ""})
        |> json_response(400)

      assert resp["error"] == "Token and TOTP code are required"
    end
  end

  describe "login fold-in → verify-login (end to end)" do
    test "login returns requires_totp + temp_token, and verify-login completes it", %{
      conn: conn,
      user: user
    } do
      {_enabled_user, secret, _codes} = enable_totp!(user)

      login =
        conn
        |> post("/users/login", %{username: "alice", password: @password})
        |> json_response(200)

      assert login["success"] == true
      assert login["requires_totp"] == true
      assert is_binary(login["temp_token"])
      # No session cookie is set at the interim step.
      refute Map.has_key?(login, "is_admin")

      verified =
        build_conn()
        |> TotpController.verify_login(%{
          "temp_token" => login["temp_token"],
          "totp_code" => current_code(secret)
        })
        |> json_response(200)

      assert verified["success"] == true
      assert verified["userId"] == user.id
      assert verified["totp_enabled"] == true
    end
  end

  # --- helpers --------------------------------------------------------------

  # Full setup + enable, returning the reloaded (enabled) user, the base32 secret, and the
  # issued backup codes. Enable runs at an already-elapsed step (real now − 60s) so a code
  # generated for the real current step afterwards is strictly newer than the enable-time
  # step and passes the anti-replay rule without sleeping.
  defp enable_totp!(user) do
    {:ok, %{secret: secret}} = Totp.setup(user)
    past = System.os_time(:second) - 60

    {:ok, backup_codes} =
      Totp.enable(Accounts.get_user(user.id), @password, code_at(secret, past), past)

    {Accounts.get_user(user.id), secret, backup_codes}
  end

  # The current 6-digit code for a base32 secret (the authenticator app's view).
  defp current_code(secret) do
    secret |> raw_secret() |> NimbleTOTP.verification_code()
  end

  # The 6-digit code valid at an explicit time (seconds).
  defp code_at(secret, time) do
    NimbleTOTP.verification_code(raw_secret(secret), time: time)
  end

  # A 6-digit code guaranteed to fall outside the ±2-step acceptance window: pick a repdigit
  # ("000000".."999999") that is none of the (at most 5) in-window valid codes.
  defp invalid_code(secret) do
    raw = raw_secret(secret)
    now = System.os_time(:second)

    valid =
      for s <- -2..2,
          into: MapSet.new(),
          do: NimbleTOTP.verification_code(raw, time: now + s * 30)

    0..9
    |> Enum.map(&String.duplicate(Integer.to_string(&1), 6))
    |> Enum.find(&(&1 not in valid))
  end

  defp raw_secret(secret), do: secret |> String.upcase() |> Base.decode32!(padding: false)

  defp user_conn(user) do
    build_conn()
    |> Plug.Conn.assign(:current_user_id, user.id)
    |> Plug.Conn.assign(:current_user, user)
  end

  # An OIDC/external account: no password to step up with, exempted from `enable/4`'s
  # password check exactly as `disable/4` already exempts one (`totp.ex` moduledoc). Needs
  # its own DEK provisioned (`Oidc.find_or_create_user/2` does this for the real flow) —
  # without one, `Totp.setup/1`'s encrypted write has nothing to seal under.
  # What `OidcController` writes when an admin links an identity to a password account.
  defp link_oidc!(%User{} = user) do
    user
    |> Ecto.Changeset.change(
      isOidc: true,
      oidcIdentifier: "sub-#{System.unique_integer([:positive])}"
    )
    |> Repo.update!()
  end

  defp insert_oidc_user do
    user =
      Repo.insert!(%User{
        id: Id.generate(),
        username: "oidc-#{System.unique_integer([:positive])}",
        passwordHash: "",
        isAdmin: false,
        isOidc: true,
        oidcIdentifier: "sub-#{System.unique_integer([:positive])}",
        scopes: "openid email profile"
      })

    Termelix.Crypto.UserKeyManager.create_user_dek(user.id)
    user
  end
end
