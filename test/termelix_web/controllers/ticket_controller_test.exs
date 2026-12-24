defmodule TermelixWeb.TicketControllerTest do
  @moduledoc """
  A use limit that is not a positive number is the caller's mistake, so both routes that take one
  answer 400. They used to accept it as "no limit".
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, Hosts, TicketRequests}

  setup do
    {:ok, admin, true} = Accounts.register_user("tktc-admin-#{unique()}", "password-123-abc")
    {:ok, user, false} = Accounts.register_user("tktc-user-#{unique()}", "password-123-abc")
    {:ok, token, _} = Accounts.issue_login_session(admin, "web", "ticket-test", false)

    {:ok, host} =
      Hosts.create_host(admin.id, %{
        name: "tickets",
        ip: "127.0.0.1",
        port: 22,
        username: "tester",
        authType: "password",
        password: "secret"
      })

    %{token: token, user: user, host: host}
  end

  defp unique, do: System.unique_integer([:positive])

  defp authed(token), do: put_req_header(build_conn(), "authorization", "Bearer #{token}")

  test "POST /tickets", ctx do
    body = %{hostId: ctx.host.id, scopes: ["tmux:read"], durationSeconds: 600}

    refused = ctx.token |> authed() |> post("/tickets", Map.put(body, :maxUses, 0))
    assert json_response(refused, 400)["error"] =~ "maxUses"

    accepted = ctx.token |> authed() |> post("/tickets", Map.put(body, :maxUses, 2))
    assert json_response(accepted, 200)["ticket"]["maxUses"] == 2
  end

  test "POST /admin/ticket-requests/:id/approve", ctx do
    {:ok, request} =
      TicketRequests.request(ctx.user, ctx.host.id, %{scopes: ["tmux:read"], durationSeconds: 600})

    path = "/admin/ticket-requests/#{request.id}/approve"

    refused = ctx.token |> authed() |> post(path, %{grantedUses: "3x"})
    assert json_response(refused, 400)["error"] =~ "grantedUses"

    accepted = ctx.token |> authed() |> post(path, %{grantedUses: 3})
    assert json_response(accepted, 200)["request"]["grantedUses"] == 3
  end
end
