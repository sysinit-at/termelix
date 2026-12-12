defmodule TermelixWeb.OidcControllerTest do
  @moduledoc """
  Coverage for the OIDC login + account-link controller. Routes are returned to the router (not
  registered in this port yet), so the actions are called directly with a prepared conn.

  The authorization-code callback is driven end-to-end with the token + userinfo HTTP calls
  stubbed through `Req.Test` (wired via the `:req_options` app env). The happy path uses an
  access-token/userinfo exchange (no `id_token`), so JWKS verification is out of the loop here —
  it is covered in `Termelix.OidcTest`.
  """
  use TermelixWeb.ConnCase, async: false

  import Plug.Conn

  alias Termelix.{Accounts, Id, Oidc, Repo, SsoProviders}
  alias Termelix.Schema.User
  alias TermelixWeb.OidcController

  @password "correct horse battery staple"
  @stub __MODULE__.ReqStub

  # Isolate the per-IP `RateLimiter.check_oidc/2` budget between tests — every `authorize`/
  # `callback` call below shares one IP (the test conn's default remote_ip), and without this a
  # dedicated 429 test would poison the budget for every test that runs after it.
  setup do
    Termelix.RateLimiter.reset_all()
    :ok
  end

  # --- authorize ------------------------------------------------------------

  describe "authorize" do
    test "returns auth_url/state/nonce and persists the state" do
      provider = create_provider()

      body =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "rememberMe" => "true"
        })
        |> json_response(200)

      assert body["auth_url"] =~ "client_id=cid"
      assert body["auth_url"] =~ "response_type=code"
      assert body["auth_url"] =~ "state=#{body["state"]}"
      assert is_binary(body["state"]) and body["state"] != ""
      assert is_binary(body["nonce"]) and body["nonce"] != ""

      # The flow context lives in a TTL'd ETS table now, not five rows in `settings` — that
      # table also holds every user's wrapped DEK, and authorize is unauthenticated.
      assert {:ok, ctx} = Oidc.fetch_state(body["state"])
      assert ctx.nonce == body["nonce"]
      assert ctx.remember_me == true
      assert ctx.provider_db_id == provider.id
    end

    test "404 when no provider is configured" do
      assert %{"error" => "OIDC not configured"} =
               build_conn() |> OidcController.authorize(%{}) |> json_response(404)
    end

    test "ignores spoofed X-Forwarded-Host: redirect_uri names the configured endpoint" do
      provider = create_provider()

      body =
        build_conn()
        |> put_req_header("x-forwarded-host", "attacker.tld")
        |> put_req_header("x-forwarded-proto", "https")
        |> Map.put(:host, "attacker.tld")
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})
        |> json_response(200)

      # The auth_url's redirect_uri must resolve to the configured endpoint origin,
      # never to a client-supplied host.
      query = body["auth_url"] |> URI.parse() |> Map.get(:query) |> URI.decode_query()
      expected = TermelixWeb.Endpoint.url() <> "/users/oidc/callback"
      assert query["redirect_uri"] == expected
      refute body["auth_url"] =~ "attacker.tld"

      # The same vetted callback is what the flow state hands to the code exchange.
      assert {:ok, ctx} = Oidc.fetch_state(body["state"])
      assert ctx.backend_callback == expected
    end

    test "desktopCallbackPort still yields a loopback frontend origin" do
      provider = create_provider()

      body =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "desktopCallbackPort" => "48721"
        })
        |> json_response(200)

      assert {:ok, ctx} = Oidc.fetch_state(body["state"])
      assert ctx.frontend_origin == "http://localhost:48721/oidc-callback"
    end

    test "429s a single IP after 20 authorize/callback requests" do
      provider = create_provider()

      # 20 requests inside the window are still served normally.
      for _ <- 1..20 do
        assert %{"auth_url" => _} =
                 build_conn()
                 |> OidcController.authorize(%{"providerId" => to_string(provider.id)})
                 |> json_response(200)
      end

      # The 21st, from the same IP, is refused before any provider lookup — the same
      # contract shape `LdapController.login/2` uses for its own per-IP budget.
      limited =
        build_conn()
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})
        |> json_response(429)

      assert limited["error"] == "Too many login attempts. Please try again later."
      assert is_integer(limited["remainingTime"]) and limited["remainingTime"] > 0

      # The budget is shared with `callback/2`, not a second independent one.
      assert %{"error" => "Too many login attempts. Please try again later."} =
               build_conn()
               |> OidcController.callback(%{"code" => "c", "state" => "nope"})
               |> json_response(429)
    end
  end

  # --- callback -------------------------------------------------------------

  describe "callback" do
    setup do
      Application.put_env(:termelix, :req_options, plug: {Req.Test, @stub})
      on_exit(fn -> Application.delete_env(:termelix, :req_options) end)
      :ok
    end

    test "exchanges the code, provisions the first user, sets the jwt cookie, and redirects" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|42", "email" => "u@x.io", "name" => "Ursula"})

      state = seed_state(provider.id, "https://app.test")

      conn = build_conn() |> OidcController.callback(%{"code" => "code-1", "state" => state})

      assert conn.status == 302
      assert [location] = get_resp_header(conn, "location")
      assert location =~ "https://app.test"
      assert location =~ "success=true"
      refute location =~ "token="
      # Browser flow sets the httpOnly jwt cookie.
      assert %{"jwt" => %{value: token}} = conn.resp_cookies
      assert is_binary(token) and token != ""

      # The user now exists (first user → admin), found by the provider-scoped plaintext
      # identifier (generic-OIDC identifiers are keyed by provider — a shared `sub` across two
      # IdPs must not collide).
      user = Oidc.find_by_oidc_identifier("oidc:#{provider.id}:ext|42")
      assert user.isOidc == true
      assert user.isAdmin == true
      assert user.username == "Ursula"
    end

    test "a web login without rememberMe gets the session-timeout cookie" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|50", "email" => "w@x.io", "name" => "Web"})
      state = seed_state(provider.id, "https://app.test")

      conn = build_conn() |> OidcController.callback(%{"code" => "c", "state" => state})

      assert conn.status == 302
      assert conn.resp_cookies["jwt"][:max_age] == 24 * 3600
    end

    test "a web login with rememberMe gets the 30-day cookie" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|51", "email" => "r@x.io", "name" => "Remember"})
      state = seed_state(provider.id, "https://app.test", true)

      conn = build_conn() |> OidcController.callback(%{"code" => "c", "state" => state})

      assert conn.status == 302
      assert conn.resp_cookies["jwt"][:max_age] == 30 * 86_400
    end

    test "a desktop login always gets the 30-day cookie" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|52", "email" => "d@x.io", "name" => "Desktop"})
      state = seed_state(provider.id, "https://app.test")

      conn =
        build_conn()
        |> put_req_header("x-electron-app", "true")
        |> OidcController.callback(%{"code" => "c", "state" => state})

      assert conn.status == 302
      assert conn.resp_cookies["jwt"][:max_age] == 30 * 86_400
    end

    test "a desktop login gets the normal lifetime while remember_me_enabled is off" do
      Termelix.Settings.put_value("remember_me_enabled", "false")
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|53", "email" => "o@x.io", "name" => "Off"})
      state = seed_state(provider.id, "https://app.test", true)

      conn =
        build_conn()
        |> put_req_header("x-electron-app", "true")
        |> OidcController.callback(%{"code" => "c", "state" => state})

      assert conn.status == 302
      assert conn.resp_cookies["jwt"][:max_age] == 24 * 3600
    end

    test "OIDC logins are exempt from totp_required: the IdP owns the second factor" do
      Termelix.Settings.put_value("totp_required", "true")
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|54", "email" => "t@x.io", "name" => "Sso"})
      state = seed_state(provider.id, "https://app.test")

      conn = build_conn() |> OidcController.callback(%{"code" => "c", "state" => state})

      assert conn.status == 302
      assert %{"jwt" => %{value: _}} = conn.resp_cookies
    end

    test "a loopback token-callback appends ?token= instead of setting a cookie" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|77", "email" => "d@x.io", "name" => "Desk"})

      state = seed_state(provider.id, "http://localhost:5173/oidc-callback")

      conn = build_conn() |> OidcController.callback(%{"code" => "code-2", "state" => state})

      assert conn.status == 302
      assert [location] = get_resp_header(conn, "location")
      assert location =~ "token="
      # The token rides in the URL; the cookie is cleared (a deletion, not a real token).
      assert conn.resp_cookies["jwt"][:value] in [nil, ""]
    end

    # Login CSRF. The state proved that SOME browser started a flow. An attacker starts one,
    # signs in at the IdP as themselves, stops at the redirect, and sends the callback link to a
    # victim: the victim's browser ended up signed in to the attacker's account.
    test "a browser flow completes only in the browser that started it" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|90", "email" => "a@x.io", "name" => "Attacker"})

      started =
        build_conn()
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})

      %{"state" => state} = json_response(started, 200)
      assert [{name, binder}] = Enum.to_list(started.resp_cookies)
      assert binder.http_only == true
      assert binder.same_site == "Lax"

      # Another browser opens the callback link: refused, no session, and the state is spent.
      victim = build_conn() |> OidcController.callback(%{"code" => "code-9", "state" => state})
      assert %{"error" => "Invalid state parameter"} = json_response(victim, 400)
      refute Map.has_key?(victim.resp_cookies, "jwt")
      assert Oidc.fetch_state(state) == :error

      # The browser that started a flow completes it.
      again =
        build_conn()
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})

      %{"state" => state2} = json_response(again, 200)
      assert [{name2, binder2}] = Enum.to_list(again.resp_cookies)
      refute name2 == name

      done =
        build_conn()
        |> put_req_cookie(name2, binder2.value)
        |> OidcController.callback(%{"code" => "code-9", "state" => state2})

      assert done.status == 302
      assert %{"jwt" => %{value: token}} = done.resp_cookies
      assert is_binary(token) and token != ""
      # The binder is single use.
      assert done.resp_cookies[name2][:max_age] == 0
    end

    test "a wrong binder value is refused like a missing one" do
      provider = create_provider()

      started =
        build_conn()
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})

      %{"state" => state} = json_response(started, 200)
      [{name, _binder}] = Enum.to_list(started.resp_cookies)

      conn =
        build_conn()
        |> put_req_cookie(name, "not-the-binder")
        |> OidcController.callback(%{"code" => "c", "state" => state})

      assert %{"error" => "Invalid state parameter"} = json_response(conn, 400)
    end

    # The apps fetch `authorize` with their own HTTP client and open the IdP in the system
    # browser, so the callback arrives in a cookie jar that never saw `authorize`. Their flow is
    # bound by the app's own `state` in the callback URL.
    test "an app callback flow sets no binder and needs none" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|91", "email" => "m@x.io", "name" => "Mobile"})

      started =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => "termelix-mobile://oidc-callback?state=app-state",
          "appChallenge" => Termelix.Oidc.app_challenge("a verifier the app keeps")
        })

      %{"state" => state} = json_response(started, 200)
      assert started.resp_cookies == %{}

      conn = build_conn() |> OidcController.callback(%{"code" => "code-m", "state" => state})
      assert conn.status == 302
      assert [location] = get_resp_header(conn, "location")
      assert location =~ "termelix-mobile://oidc-callback"
    end

    # GHSA-26mp-29jf-g3pw. The redirect to the app's custom scheme carried the session token.
    # Any app on the device can register that scheme, so the token could go to the wrong app.
    # An app that sends a challenge gets a one-time code, which only the holder of the verifier
    # can turn into the token.
    test "an app that sent a challenge gets a one-time code, never the token, in the redirect" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|92", "email" => "p@x.io", "name" => "Pkce"})
      verifier = "verifier-" <> Id.generate() <> Id.generate()
      challenge = Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false)

      %{"state" => state} =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => "termelix-mobile://oidc-callback?state=app-state",
          "appChallenge" => challenge
        })
        |> json_response(200)

      conn = build_conn() |> OidcController.callback(%{"code" => "code-p", "state" => state})
      assert [location] = get_resp_header(conn, "location")
      refute location =~ "token="

      %{"code" => code, "state" => "app-state", "success" => "true"} =
        location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

      # A wrong verifier gets nothing, and it spends the code.
      {:ok, other_code} = second_app_code(provider, challenge)

      assert %{"error" => "Invalid or expired code"} =
               build_conn()
               |> OidcController.app_token(%{"code" => other_code, "verifier" => "guess"})
               |> json_response(400)

      assert %{"error" => "Invalid or expired code"} =
               build_conn()
               |> OidcController.app_token(%{"code" => other_code, "verifier" => verifier})
               |> json_response(400)

      # The right verifier gets the token, once.
      assert %{"token" => token} =
               build_conn()
               |> OidcController.app_token(%{"code" => code, "verifier" => verifier})
               |> json_response(200)

      assert {:ok, %{"userId" => _}} = Termelix.Auth.Token.verify(token)

      assert build_conn()
             |> OidcController.app_token(%{"code" => code, "verifier" => verifier})
             |> json_response(400)
    end

    # The other tests call the controller directly. This one goes through the router, so the
    # route, the pipeline and the JSON body parser are part of it.
    test "the app code flow works over HTTP" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|93", "email" => "h@x.io", "name" => "Http"})
      verifier = "verifier-" <> Id.generate() <> Id.generate()

      %{"state" => state} =
        build_conn()
        |> get("/users/oidc/authorize", %{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => "termelix-mobile://oidc-callback?state=app-state",
          "appChallenge" => Termelix.Oidc.app_challenge(verifier)
        })
        |> json_response(200)

      conn = build_conn() |> get("/users/oidc/callback", %{"code" => "code-h", "state" => state})
      assert [location] = get_resp_header(conn, "location")
      refute location =~ "token="
      %{"code" => code} = location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

      assert %{"token" => token} =
               build_conn()
               |> put_req_header("content-type", "application/json")
               |> post("/users/oidc/app-token", Jason.encode!(%{code: code, verifier: verifier}))
               |> json_response(200)

      assert build_conn()
             |> put_req_header("authorization", "Bearer " <> token)
             |> get("/users/me")
             |> json_response(200)

      assert %{"error" => "Invalid or expired code"} =
               build_conn()
               |> put_req_header("content-type", "application/json")
               |> post("/users/oidc/app-token", Jason.encode!(%{code: "nope", verifier: "x"}))
               |> json_response(400)

      # No body at all is the same 400, not a crash.
      assert build_conn() |> post("/users/oidc/app-token") |> json_response(400)
    end

    # The forced half of GHSA-26mp-29jf-g3pw. An app that sends no challenge would get the
    # session token in a URL that any app registered for the scheme can receive. It is refused
    # before anything is stored: no flow state, no session.
    test "an app scheme without a challenge is refused at authorize, and nothing is stored" do
      provider = create_provider()
      Termelix.Oidc.reset_states()
      sessions = Termelix.Repo.aggregate(Termelix.Schema.Session, :count)

      for scheme <- ["termelix-mobile", "termix-mobile"], challenge <- [nil, ""] do
        params =
          %{
            "providerId" => to_string(provider.id),
            "appCallbackUrl" => "#{scheme}://oidc-callback?state=app-state"
          }
          |> then(&if(challenge, do: Map.put(&1, "appChallenge", challenge), else: &1))

        body = build_conn() |> OidcController.authorize(params) |> json_response(400)
        assert body["code"] == "app_update_required"
        assert body["error"] =~ "Update the app"
        refute Map.has_key?(body, "auth_url")
      end

      assert :ets.info(:termelix_oidc_flow_state, :size) == 0
      assert Termelix.Repo.aggregate(Termelix.Schema.Session, :count) == sessions
    end

    # `URI.parse/1` lowers the scheme, so `resolve_app_callback/1` accepts this spelling. The
    # checks after it must see the same thing, or the flow is taken for a browser flow.
    test "a mixed-case app scheme is the same scheme" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|96", "email" => "c@x.io", "name" => "Case"})
      callback = "Termelix-Mobile://oidc-callback?state=app-state"

      refused =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => callback
        })
        |> json_response(400)

      assert refused["code"] == "app_update_required"

      started =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => callback,
          "appChallenge" => Termelix.Oidc.app_challenge("a verifier the app keeps")
        })

      %{"state" => state} = json_response(started, 200)
      assert started.resp_cookies == %{}

      conn = build_conn() |> OidcController.callback(%{"code" => "code-c", "state" => state})
      assert [location] = get_resp_header(conn, "location")
      assert location =~ "code="
      refute location =~ "token="
    end

    test "the refusal also holds over HTTP" do
      provider = create_provider()

      body =
        build_conn()
        |> get("/users/oidc/authorize", %{
          "providerId" => to_string(provider.id),
          "appCallbackUrl" => "termelix-mobile://oidc-callback?state=app-state"
        })
        |> json_response(400)

      assert body["code"] == "app_update_required"
    end

    # A state for the app scheme without a challenge cannot come from `authorize` any more. If
    # one exists all the same, the callback must not make a session and hand out its token.
    test "a callback for an app scheme state without a challenge gives an error, no session" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|94", "email" => "o@x.io", "name" => "Old"})
      state = seed_state(provider.id, "termelix-mobile://oidc-callback?state=app-state")
      sessions = Termelix.Repo.aggregate(Termelix.Schema.Session, :count)

      conn = build_conn() |> OidcController.callback(%{"code" => "code-o", "state" => state})

      assert conn.status == 302
      assert [location] = get_resp_header(conn, "location")
      refute location =~ "token="
      refute location =~ "code="

      assert %{"error" => "app_update_required", "state" => "app-state"} =
               location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()

      assert Termelix.Repo.aggregate(Termelix.Schema.Session, :count) == sessions
      assert Termelix.Oidc.fetch_state(state) == :error
    end

    # The Electron app listens on a loopback port and reads `token` from the redirect. No
    # Electron build sends a challenge, so this flow is not forced and must stay as it was.
    test "a loopback flow without a challenge still gets the token" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|95", "email" => "e@x.io", "name" => "Electron"})

      %{"state" => state} =
        build_conn()
        |> OidcController.authorize(%{
          "providerId" => to_string(provider.id),
          "desktopCallbackPort" => "54321"
        })
        |> json_response(200)

      conn = build_conn() |> OidcController.callback(%{"code" => "code-e", "state" => state})
      assert [location] = get_resp_header(conn, "location")
      assert location =~ "http://localhost:54321/oidc-callback"
      assert location =~ "token="
    end

    test "a malformed app challenge is refused at authorize" do
      provider = create_provider()

      assert %{"error" => "Invalid app challenge"} =
               build_conn()
               |> OidcController.authorize(%{
                 "providerId" => to_string(provider.id),
                 "appCallbackUrl" => "termelix-mobile://oidc-callback",
                 "appChallenge" => "short"
               })
               |> json_response(400)
    end

    test "400 without code/state" do
      assert %{"error" => "Code and state are required"} =
               build_conn() |> OidcController.callback(%{}) |> json_response(400)
    end

    # One atomic row replaced five independent settings keys, so "state exists but its redirect
    # URIs are missing" is no longer reachable and its distinct message is gone with it. An
    # expired state is deliberately indistinguishable from one that was never issued.
    test "400 for an unknown or expired state" do
      assert %{"error" => "Invalid state parameter"} =
               build_conn()
               |> OidcController.callback(%{"code" => "c", "state" => "nope"})
               |> json_response(400)
    end

    # A failed code exchange used to leave the state in the table (only a SUCCESSFUL exchange
    # reached `Oidc.delete_state/1`, inside a `with` chain that short-circuits before it on
    # failure) — replayable for its full 10-minute TTL, each replay driving a fresh POST to the
    # IdP's token endpoint. The state must be consumed on a failed exchange too.
    test "a failed code exchange still consumes the state" do
      provider = create_provider()

      Req.Test.stub(@stub, fn conn ->
        Plug.Conn.send_resp(conn, 401, Jason.encode!(%{"error" => "invalid_grant"}))
      end)

      state = seed_state(provider.id, "https://app.test")

      assert %{"error" => "Failed to exchange authorization code"} =
               build_conn()
               |> OidcController.callback(%{"code" => "bad-code", "state" => state})
               |> json_response(400)

      assert Oidc.fetch_state(state) == :error

      # The replay is not "the same code exchange failing again" — it is a fresh 400 for an
      # unknown state, proof the state itself is gone rather than merely re-rejected.
      assert %{"error" => "Invalid state parameter"} =
               build_conn()
               |> OidcController.callback(%{"code" => "bad-code", "state" => state})
               |> json_response(400)
    end

    # A Referer header is client-supplied — a lure link sets it to whatever page the attacker
    # wants the victim's browser to land on right after a real login. `authorize/2` must not
    # let it become the post-login redirect target unless it names somewhere this deployment
    # already trusts (ALLOWED_ORIGINS or the server's own origin); everything else falls back
    # to the server's own origin.
    test "a non-allowlisted Referer never becomes the post-login redirect target" do
      provider = create_provider()
      stub_token_and_userinfo(%{"sub" => "ext|lure", "email" => "lure@x.io", "name" => "Lure"})

      started =
        build_conn()
        |> put_req_header("referer", "https://attacker.evil/lure")
        |> OidcController.authorize(%{"providerId" => to_string(provider.id)})

      auth_body = json_response(started, 200)
      [{binder_name, binder}] = Enum.to_list(started.resp_cookies)

      # The stored flow context already committed to the server's own origin at authorize
      # time — the Referer never entered it.
      assert {:ok, ctx} = Oidc.fetch_state(auth_body["state"])
      assert ctx.frontend_origin == TermelixWeb.Endpoint.url()

      conn =
        build_conn()
        |> put_req_cookie(binder_name, binder.value)
        |> OidcController.callback(%{"code" => "code-lure", "state" => auth_body["state"]})

      assert conn.status == 302
      assert [location] = get_resp_header(conn, "location")
      refute location =~ "attacker.evil"
      assert String.starts_with?(location, TermelixWeb.Endpoint.url())
    end
  end

  # --- link / unlink --------------------------------------------------------

  describe "link_oidc_to_password" do
    setup do
      {:ok, admin, _} = Accounts.register_user("admin", @password)
      {:ok, target, _} = Accounts.register_user("target", @password)
      oidc_user = insert_oidc_user("oidcguy", "ext|link")
      %{admin: admin, target: target, oidc_user: oidc_user}
    end

    test "merges the OIDC identity into the password account and deletes the OIDC user", ctx do
      params = %{"oidcUserId" => ctx.oidc_user.id, "targetUsername" => "target"}

      assert %{"success" => true, "message" => message} =
               ctx.admin
               |> conn_for()
               |> OidcController.link_oidc_to_password(params)
               |> json_response(200)

      assert message =~ "oidcguy"

      merged = Accounts.get_user(ctx.target.id)
      assert merged.isOidc == true
      assert merged.oidcIdentifier == "ext|link"
      # The source OIDC-only account is removed.
      assert Accounts.get_user(ctx.oidc_user.id) == nil
    end

    # The non-admin 403 that used to live here has moved to
    # `test/termelix_web/admin_pipeline_test.exs`. It has to: authorization is now the router's
    # `:admin_access` pipeline, and these tests call the action FUNCTION directly, which bypasses
    # every plug. Left here it did not fail — it passed while a non-admin successfully performed
    # the account merge, which is worse than no test at all.
    test "requires both ids and a password-based target", ctx do
      assert %{"error" => "OIDC user ID and target username are required"} =
               ctx.admin
               |> conn_for()
               |> OidcController.link_oidc_to_password(%{})
               |> json_response(400)

      # Unknown OIDC user.
      assert %{"error" => "OIDC user not found"} =
               ctx.admin
               |> conn_for()
               |> OidcController.link_oidc_to_password(%{
                 "oidcUserId" => "missing",
                 "targetUsername" => "target"
               })
               |> json_response(404)
    end
  end

  describe "unlink_oidc_from_password" do
    setup do
      {:ok, admin, _} = Accounts.register_user("admin", @password)
      %{admin: admin}
    end

    test "removes OIDC from a dual-auth account", %{admin: admin} do
      dual = insert_dual_auth_user("dual", "ext|dual")

      assert %{"success" => true} =
               admin
               |> conn_for()
               |> OidcController.unlink_oidc_from_password(%{"userId" => dual.id})
               |> json_response(200)

      refreshed = Accounts.get_user(dual.id)
      assert refreshed.isOidc == false
      assert refreshed.oidcIdentifier == nil
    end

    test "rejects a user without a password", %{admin: admin} do
      oidc_only = insert_oidc_user("only", "ext|only")

      assert %{"error" => "Cannot unlink OIDC from a user without password authentication." <> _} =
               admin
               |> conn_for()
               |> OidcController.unlink_oidc_from_password(%{"userId" => oidc_only.id})
               |> json_response(400)
    end

    # Admin gating covered by admin_pipeline_test.exs — see the note above.
    test "requires an id", %{admin: admin} do
      assert %{"error" => "User ID is required"} =
               admin
               |> conn_for()
               |> OidcController.unlink_oidc_from_password(%{})
               |> json_response(400)
    end
  end

  # --- helpers --------------------------------------------------------------

  defp create_provider do
    SsoProviders.create(%{
      name: "Corp",
      type: "oidc",
      config:
        SsoProviders.encrypt_provider_config(%{
          "client_id" => "cid",
          "client_secret" => "sec",
          "issuer_url" => "https://idp.test",
          "authorization_url" => "https://idp.test/authorize",
          "token_url" => "https://idp.test/token",
          "userinfo_url" => "https://idp.test/userinfo"
        })
    })
  end

  # A second app flow with the same challenge, run to its redirect; returns its one-time code.
  defp second_app_code(provider, challenge) do
    %{"state" => state} =
      build_conn()
      |> OidcController.authorize(%{
        "providerId" => to_string(provider.id),
        "appCallbackUrl" => "termelix-mobile://oidc-callback",
        "appChallenge" => challenge
      })
      |> json_response(200)

    conn = build_conn() |> OidcController.callback(%{"code" => "code-q", "state" => state})
    [location] = get_resp_header(conn, "location")

    {:ok,
     location |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query() |> Map.fetch!("code")}
  end

  defp seed_state(provider_db_id, frontend_origin, remember_me \\ false) do
    state = Id.generate()

    Oidc.store_state(state,
      nonce: "nonce-#{state}",
      backend_callback: "https://app.test/users/oidc/callback",
      frontend_origin: frontend_origin,
      remember_me: remember_me,
      provider_db_id: provider_db_id
    )

    state
  end

  defp stub_token_and_userinfo(userinfo) do
    Req.Test.stub(@stub, fn conn ->
      case conn.request_path do
        "/token" ->
          Req.Test.json(conn, %{"access_token" => "access-123", "token_type" => "bearer"})

        "/userinfo" ->
          Req.Test.json(conn, userinfo)

        _ ->
          Plug.Conn.send_resp(conn, 404, "not found")
      end
    end)
  end

  defp insert_oidc_user(username, identifier) do
    Repo.insert!(%User{
      id: Id.generate(),
      username: username,
      passwordHash: "",
      isAdmin: false,
      isOidc: true,
      oidcIdentifier: identifier,
      scopes: "openid email profile"
    })
  end

  defp insert_dual_auth_user(username, identifier) do
    Repo.insert!(%User{
      id: Id.generate(),
      username: username,
      passwordHash: "$2b$10$abcdefghijklmnopqrstuv",
      isAdmin: false,
      isOidc: true,
      oidcIdentifier: identifier,
      scopes: "openid email profile"
    })
  end

  defp conn_for(user) do
    build_conn()
    |> assign(:current_user, user)
    |> assign(:current_user_id, user.id)
  end
end
