defmodule TermelixWeb.WebApprovalControllerTest do
  @moduledoc """
  The human door onto Feature 4 — the SPA's list / approve / deny. The gate, the store, the grace
  and the long-poll are exercised in `Termelix.WebApprovalTest`; here the concern is the door:
  authentication, ownership, and that the code-mismatch / expired / not-found statuses come through
  the one table (`Termelix.Agent.status/1`) every door shares.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, ApiKeys, Hosts, RateLimiter, WebApproval}

  setup do
    WebApproval.reset_all()
    RateLimiter.reset_all()
    Application.put_env(:termelix, :web_approval_enabled, true)

    on_exit(fn ->
      Application.delete_env(:termelix, :web_approval_enabled)
      WebApproval.reset_all()
      RateLimiter.reset_all()
    end)

    {:ok, user, _} = Accounts.register_user("hwa-#{unique()}", "password-123-abc")
    {:ok, other, _} = Accounts.register_user("hwa-o-#{unique()}", "password-123-abc")
    {:ok, host} = create_host(user.id, "wa-host")

    {:ok, key, _} =
      ApiKeys.create(user.id, %{name: "k", scopes: ["tmux:write"], host_ids: [host.id]})

    %{user: user, other: other, host: host, key: key}
  end

  defp unique, do: System.unique_integer([:positive])

  defp create_host(user_id, name) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: 22,
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  defp seed(ctx) do
    {:error, {:approval_required, meta}} = WebApproval.ensure_pending(ctx.key, ctx.host)
    meta
  end

  defp login_conn(user) do
    login =
      post(build_conn(), "/users/login", %{username: user.username, password: "password-123-abc"})

    %{"jwt" => %{value: token}} = login.resp_cookies
    put_req_header(build_conn(), "authorization", "Bearer #{token}")
  end

  test "unauthenticated is refused" do
    assert build_conn() |> get("/web-approvals") |> json_response(401)
  end

  test "lists the caller's pending approvals, code included", ctx do
    meta = seed(ctx)
    body = login_conn(ctx.user) |> get("/web-approvals") |> json_response(200)

    assert [approval] = body["approvals"]
    assert approval["approvalId"] == meta.approvalId
    assert approval["hostId"] == ctx.host.id

    # The owner sees the code — the stream is per-user + authenticated, and the SPA must reproduce it.
    assert approval["code"] == meta.code
    assert approval["agentKeyPrefix"] == ctx.key.keyPrefix
  end

  test "a correct code approves and writes a grace", ctx do
    meta = seed(ctx)

    body =
      login_conn(ctx.user)
      |> post("/web-approvals/#{meta.approvalId}/approve", %{code: meta.code, scope: "this_host"})
      |> json_response(200)

    assert body["ok"] == true
    assert WebApproval.has_grace?(ctx.key, ctx.host)
  end

  test "a wrong code is 403 and writes no grace", ctx do
    meta = seed(ctx)

    body =
      login_conn(ctx.user)
      |> post("/web-approvals/#{meta.approvalId}/approve", %{code: "0000-0000"})
      |> json_response(403)

    assert body["error"]
    refute WebApproval.has_grace?(ctx.key, ctx.host)
  end

  test "another user's approval is a 404 — same answer as missing", ctx do
    meta = seed(ctx)

    assert login_conn(ctx.other)
           |> post("/web-approvals/#{meta.approvalId}/approve", %{code: meta.code})
           |> json_response(404)
  end

  test "deny resolves without a grace", ctx do
    meta = seed(ctx)

    assert login_conn(ctx.user)
           |> post("/web-approvals/#{meta.approvalId}/deny", %{})
           |> json_response(200)

    refute WebApproval.has_grace?(ctx.key, ctx.host)
  end

  test "approve attempts are rate-limited once the bucket is exhausted", ctx do
    meta = seed(ctx)

    # Fill the dedicated {:web_approval, user} bucket (limit 15).
    for _ <- 1..15, do: RateLimiter.record_web_approval_failure(ctx.user.id)

    assert login_conn(ctx.user)
           |> post("/web-approvals/#{meta.approvalId}/approve", %{code: meta.code})
           |> json_response(429)
  end
end
