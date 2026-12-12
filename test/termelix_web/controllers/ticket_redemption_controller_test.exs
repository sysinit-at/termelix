defmodule TermelixWeb.TicketRedemptionControllerTest do
  @moduledoc """
  The redemption door end to end, and the reason the whole design is safe: a redeemed ticket hands
  back a REAL agent key, so every existing agent/mcp path works UNCHANGED — scoped to the one bound
  host, refused on any other. Plus the surrounding wiring: the kill switch, the human `/api-keys`
  listing staying honest, the admin gates, and the off-path admin notification for a new request.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{AccessTickets, Accounts, Alerts, Hosts}

  @stub __MODULE__.ReqStub

  setup do
    {:ok, admin, true} = Accounts.register_user("tr-admin-#{unique()}", "correct horse battery")
    {:ok, owner, false} = Accounts.register_user("tr-owner-#{unique()}", "a good long passphrase")

    {:ok, requester, false} =
      Accounts.register_user("tr-user-#{unique()}", "another passphrase ok")

    {:ok, host} = create_host(owner.id, "prod-db-01")
    {:ok, other_host} = create_host(owner.id, "prod-db-02")

    %{admin: admin, owner: owner, requester: requester, host: host, other_host: other_host}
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

  defp mint_ticket(owner, host, opts \\ []) do
    {:ok, ticket, secret} =
      AccessTickets.mint(owner, %{
        hostId: host.id,
        scopes: Keyword.get(opts, :scopes, ["tmux:read", "tmux:write"]),
        durationSeconds: Keyword.get(opts, :duration, 1800),
        maxUses: Keyword.get(opts, :max_uses, 3)
      })

    {ticket, secret}
  end

  defp enable_tickets do
    Application.put_env(:termelix, :tickets_enabled, true)
    on_exit(fn -> Application.delete_env(:termelix, :tickets_enabled) end)
  end

  defp redeem(secret), do: redeem(build_conn(), secret)

  defp redeem(conn, secret) do
    conn
    |> put_req_header("authorization", "Bearer #{secret}")
    |> post("/agent/tickets/redeem", %{})
  end

  defp with_token(token), do: put_req_header(build_conn(), "authorization", "Bearer #{token}")

  describe "the kill switch" do
    test "redemption is a 404 when tickets are disabled", ctx do
      Application.put_env(:termelix, :tickets_enabled, false)
      on_exit(fn -> Application.delete_env(:termelix, :tickets_enabled) end)

      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)
      # A disabled feature reads as "this door does not exist", so a probe learns nothing.
      assert redeem(secret) |> json_response(404)
    end
  end

  describe "redemption hands back a working, scoped agent key" do
    setup do
      enable_tickets()
      :ok
    end

    test "a valid secret yields a tmxk_ token, shown once", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)

      body = redeem(secret) |> json_response(200)

      assert body["ok"] == true
      assert String.starts_with?(body["token"], "tmxk_")
      assert body["hostId"] == ctx.host.id
      assert Enum.sort(body["scopes"]) == ["tmux:read", "tmux:write"]
      assert body["warning"] =~ "once"
    end

    test "the X-Ticket-Secret header works too", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)

      body =
        build_conn()
        |> put_req_header("x-ticket-secret", secret)
        |> post("/agent/tickets/redeem", %{})
        |> json_response(200)

      assert String.starts_with?(body["token"], "tmxk_")
    end

    test "the derived token drives the /agent verbs, scoped to the one bound host", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)
      token = redeem(secret) |> json_response(200) |> Map.fetch!("token")

      # It works on /agent, and sees ONLY the bound host — not the owner's other host.
      body = with_token(token) |> get("/agent/hosts") |> json_response(200)
      assert [%{"id" => id, "name" => "prod-db-01"}] = body["hosts"]
      assert id == ctx.host.id

      # And it is refused on a host it is not scoped to, the same 403 an out-of-scope key gets.
      assert with_token(token)
             |> get("/agent/hosts/#{ctx.other_host.id}/panes")
             |> json_response(403)
    end

    test "the derived token also drives the /mcp door — it is a real key", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)
      token = redeem(secret) |> json_response(200) |> Map.fetch!("token")

      body =
        build_conn()
        |> put_req_header("authorization", "Bearer #{token}")
        |> put_req_header("content-type", "application/json")
        |> post(
          "/mcp",
          Jason.encode!(%{
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: %{name: "list_hosts", arguments: %{}}
          })
        )
        |> json_response(200)

      refute body["result"]["isError"]
      [%{"text" => text}] = body["result"]["content"]
      payload = Jason.decode!(text)
      assert [%{"name" => "prod-db-01", "id" => id}] = payload["hosts"]
      assert id == ctx.host.id
    end

    test "a nonexistent secret is a 401 that says nothing about which part was wrong" do
      body = redeem("tmxs_nope") |> json_response(401)
      assert body["error"] == "Invalid ticket"
    end

    test "an exhausted ticket is a 401 that names the reason for the holder", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host, max_uses: 1)
      assert redeem(secret) |> json_response(200)

      body = redeem(secret) |> json_response(401)
      assert body["error"] =~ "no uses left"
    end

    test "a revoked ticket is a 401 that names revocation", ctx do
      {ticket, secret} = mint_ticket(ctx.owner, ctx.host)
      {:ok, _} = AccessTickets.revoke(ctx.owner, ticket.id)

      body = redeem(secret) |> json_response(401)
      assert body["error"] =~ "revoked"
    end
  end

  describe "the human /api-keys listing stays honest" do
    setup do
      enable_tickets()
      :ok
    end

    test "a ticket-derived key never appears in the owner's /api-keys index", ctx do
      {_ticket, secret} = mint_ticket(ctx.owner, ctx.host)
      token = redeem(secret) |> json_response(200) |> Map.fetch!("token")
      assert String.starts_with?(token, "tmxk_")

      listed = login_conn(ctx.owner) |> get("/api-keys") |> json_response(200)

      # The derived key is a real row (that is the whole point), but it is not something this human
      # made, so it must not clutter their inventory.
      refute Enum.any?(listed["keys"], &String.starts_with?(&1["keyPrefix"], "tmxk_"))
      refute Enum.any?(listed["keys"], &String.starts_with?(to_string(&1["name"]), "ticket:"))
    end
  end

  describe "the admin surfaces are admin-gated" do
    test "a non-admin is refused the admin ticket surfaces with the shared 403 body", ctx do
      conn = login_conn(ctx.requester)

      body = conn |> get("/admin/ticket-requests") |> json_response(403)
      assert body["error"] == "Admin access required"

      assert login_conn(ctx.requester) |> get("/admin/tickets") |> json_response(403)
    end

    test "an admin reaches the review queue", ctx do
      body = login_conn(ctx.admin) |> get("/admin/ticket-requests") |> json_response(200)
      assert is_list(body["requests"])
    end
  end

  describe "a new break-glass request notifies admins off-path" do
    setup do
      Application.put_env(:termelix, :alerts_req_options, plug: {Req.Test, @stub})
      Req.Test.set_req_test_to_shared()
      on_exit(fn -> Application.delete_env(:termelix, :alerts_req_options) end)
      :ok
    end

    test "the admin's notification channel receives the request", ctx do
      test_pid = self()

      Req.Test.stub(@stub, fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        send(test_pid, {:hit, body})
        Req.Test.json(conn, %{ok: true})
      end)

      {:ok, _channel} =
        Alerts.create_notification_channel(%{
          userId: ctx.admin.id,
          name: "ops",
          type: "webhook",
          config: ~s({"url":"https://example.com/hook"}),
          enabled: true
        })

      # A requester with NO standing access files a request → it is pending → admins are notified.
      assert login_conn(ctx.requester)
             |> post("/ticket-requests", %{
               hostId: ctx.host.id,
               scopes: ["tmux:read"],
               durationSeconds: 1800,
               reason: "incident 42"
             })
             |> json_response(200)

      assert_receive {:hit, body}, 2_000
      payload = Jason.decode!(body)
      assert payload["triggerType"] == "ticket_request"
      assert payload["hostName"] == "prod-db-01"
    end

    test "an auto-approved request does NOT notify", ctx do
      Req.Test.stub(@stub, fn conn ->
        send(self(), :should_not_happen)
        Req.Test.json(conn, %{ok: true})
      end)

      {:ok, _channel} =
        Alerts.create_notification_channel(%{
          userId: ctx.admin.id,
          name: "ops",
          type: "webhook",
          config: ~s({"url":"https://example.com/hook"}),
          enabled: true
        })

      # The OWNER can manage the host, so the request auto-approves — no admin, no notification.
      assert login_conn(ctx.owner)
             |> post("/ticket-requests", %{
               hostId: ctx.host.id,
               scopes: ["tmux:read"],
               durationSeconds: 1800
             })
             |> json_response(200)

      refute_receive :should_not_happen, 300
    end
  end

  # A real login, because these paths sit behind `:authenticated` and a hand-minted token would not
  # exercise the boundary.
  defp login_conn(user) do
    login =
      post(build_conn(), "/users/login", %{username: user.username, password: password_for(user)})

    %{"jwt" => %{value: token}} = login.resp_cookies
    put_req_header(build_conn(), "authorization", "Bearer #{token}")
  end

  defp password_for(%{username: "tr-admin" <> _}), do: "correct horse battery"
  defp password_for(%{username: "tr-owner" <> _}), do: "a good long passphrase"
  defp password_for(%{username: "tr-user" <> _}), do: "another passphrase ok"
end
