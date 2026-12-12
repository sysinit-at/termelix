defmodule TermelixWeb.HookControllerTest do
  @moduledoc """
  The hook door and its plug. A hook token is the narrowest credential in the system — one pane,
  one agent, write-a-lifecycle-event and nothing else — so the tests are about the walls: a bad
  token gets in nowhere, a disabled feature is invisible, a chatty token is throttled without
  touching anyone else, and the untrusted payload never overrides the token's binding.
  """
  use TermelixWeb.ConnCase, async: false

  import Ecto.Query, only: [from: 2]

  alias Termelix.{Accounts, Hosts}
  alias Termelix.AgentHooks.Tokens
  alias Termelix.RateLimiter
  alias Termelix.Repo
  alias Termelix.Schema.AgentHookToken
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Watcher

  defp unique, do: System.unique_integer([:positive])

  setup do
    {:ok, user, _} = Accounts.register_user("hookc-#{unique()}", "password-123-abc")
    {:ok, host} = create_host(user.id)
    {:ok, _row, token} = Tokens.mint(user.id, host.id, "%1", session_name: "work")

    on_exit(fn ->
      # ingest/2 may have started a watcher on the (closed) host port; stop it so it does not
      # churn in the background against the sandbox after the request process is gone.
      Watcher.stop(user.id, host.id)
      HookState.delete_user(user.id)
    end)

    %{user: user, host: host, token: token}
  end

  defp create_host(user_id) do
    Hosts.create_host(user_id, %{
      name: "hc-#{unique()}",
      ip: "127.0.0.1",
      port: closed_port(),
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  defp closed_port do
    {:ok, socket} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  defp enable_hooks do
    Application.put_env(:termelix, :agent_hooks_enabled, true)
    on_exit(fn -> Application.delete_env(:termelix, :agent_hooks_enabled) end)
  end

  defp with_token(token), do: put_req_header(build_conn(), "authorization", "Bearer #{token}")

  # --- the plug ---------------------------------------------------------------

  describe "authentication" do
    test "a valid token is accepted (the plug assigned :hook_auth, so the action ran)", ctx do
      enable_hooks()

      assert with_token(ctx.token)
             |> post("/agent-hooks/events", %{"event" => "SessionStart", "seq" => 1})
             |> json_response(200) == %{"ok" => true}
    end

    test "no token is 401" do
      enable_hooks()

      body =
        build_conn() |> post("/agent-hooks/events", %{"event" => "Stop"}) |> json_response(401)

      assert body["error"] == "Invalid hook token"
    end

    test "a bad token is 401 and says nothing about which part was wrong" do
      enable_hooks()

      body =
        with_token("tmxh_nope")
        |> post("/agent-hooks/events", %{"event" => "Stop"})
        |> json_response(401)

      assert body["error"] == "Invalid hook token"
    end

    test "an expired token SAYS it expired", ctx do
      enable_hooks()

      row = Repo.one(from t in AgentHookToken, where: t.userId == ^ctx.user.id)
      past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()
      Repo.update_all(from(t in AgentHookToken, where: t.id == ^row.id), set: [expiresAt: past])

      body =
        with_token(ctx.token)
        |> post("/agent-hooks/events", %{"event" => "Stop"})
        |> json_response(401)

      assert body["error"] == "Hook token expired"
    end

    test "the X-Api-Key header works too", ctx do
      enable_hooks()

      assert build_conn()
             |> put_req_header("x-api-key", ctx.token)
             |> post("/agent-hooks/events", %{"event" => "SessionStart"})
             |> json_response(200)
    end
  end

  # --- the feature gate -------------------------------------------------------

  describe "the kill switch" do
    test "with the feature off the endpoint is 404 — even for a valid token", ctx do
      # No enable_hooks/0 here: the default is off.
      body =
        with_token(ctx.token)
        |> post("/agent-hooks/events", %{"event" => "Stop"})
        |> json_response(404)

      assert body["error"] == "Not found"
      # And nothing was ingested.
      assert HookState.get(ctx.user.id, ctx.host.id, "%1") == :miss
    end
  end

  # --- ingestion --------------------------------------------------------------

  describe "POST /agent-hooks/events" do
    test "a Stop event is ingested and becomes :ready ground truth", ctx do
      enable_hooks()

      assert with_token(ctx.token)
             |> post("/agent-hooks/events", %{"event" => "Stop", "seq" => 1})
             |> json_response(200) == %{"ok" => true}

      assert {:ok, %{phase: :ready}} = HookState.get(ctx.user.id, ctx.host.id, "%1")
    end

    test "a payload paneId disagreeing with the token binding is applied to the bound pane",
         ctx do
      enable_hooks()

      assert with_token(ctx.token)
             |> post("/agent-hooks/events", %{"event" => "Stop", "paneId" => "%7", "seq" => 1})
             |> json_response(200)

      assert {:ok, %{phase: :ready}} = HookState.get(ctx.user.id, ctx.host.id, "%1")
      assert HookState.get(ctx.user.id, ctx.host.id, "%7") == :miss
    end

    test "an oversized body is rejected", ctx do
      enable_hooks()

      huge = String.duplicate("x", 70_000)

      body =
        with_token(ctx.token)
        |> post("/agent-hooks/events", %{"event" => "Notification", "prompt" => huge})
        |> json_response(413)

      assert body["error"] =~ "too large"
    end
  end

  # --- rate limiting ----------------------------------------------------------

  describe "rate limiting" do
    test "a token over its budget is 429, independently of the login bucket", ctx do
      enable_hooks()

      row = Repo.one(from t in AgentHookToken, where: t.userId == ^ctx.user.id)
      for _ <- 1..600, do: RateLimiter.record_hook(row.id)

      body =
        with_token(ctx.token)
        |> post("/agent-hooks/events", %{"event" => "Stop"})
        |> json_response(429)

      assert body["error"] =~ "Too many"
      # A human login is unaffected.
      assert RateLimiter.check_login("10.9.8.7", "someone") == :ok
    end
  end
end
