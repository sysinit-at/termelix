defmodule TermelixWeb.TicketRedemptionController do
  @moduledoc """
  The door a ticket holder redeems a secret at, exchanging it for a ticket-derived agent key.

  Behind `:api`, NOT `:api_key`: the ticket secret IS the credential being presented, so there is
  no prior key to authenticate. The secret is pulled from `Authorization: Bearer` or
  `X-Ticket-Secret` (mirroring `ApiKeyAuth.token/1`), and the caller context (IP, user-agent) from
  the connection (mirroring `AgentController.caller/1`).

  Gated behind `tickets_enabled` inside the action — off ⇒ 404, a kill switch that reads as
  "this door does not exist" rather than "you are not allowed", so a probe learns nothing.

  Everything that decides anything — the no-oracle gate order, the atomic use-decrement, the mint —
  lives in `Termelix.AccessTickets.redeem/2`. This is a thin renderer.
  """
  use TermelixWeb, :controller

  alias Termelix.AccessTickets

  def redeem(conn, _params) do
    if AccessTickets.enabled?() do
      ctx = %{ip: client_ip(conn), user_agent: user_agent(conn)}

      case AccessTickets.redeem(secret(conn), ctx) do
        {:ok, result} ->
          json(conn, %{
            ok: true,
            token: result.token,
            expiresAt: result.expiresAt,
            hostId: result.hostId,
            scopes: result.scopes,
            warning: "This token is shown once and cannot be recovered."
          })

        {:error, reason} ->
          conn
          |> put_status(status(reason))
          |> json(%{error: message(reason)})
      end
    else
      # Kill switch: the endpoint does not exist when the feature is off.
      conn |> put_status(404) |> json(%{error: "Not found"})
    end
  end

  # 401 for the four post-possession/lookup refusals — the body distinguishes them for the holder,
  # who has proved the secret, without giving an unauthenticated prober an oracle. 429 for rate/IP
  # block, 409 for a host/owner that is momentarily unavailable, 423 for a locked owner.
  defp status(:invalid), do: 401
  defp status(:expired), do: 401
  defp status(:revoked), do: 401
  defp status(:exhausted), do: 401
  defp status(:rate_limited), do: 429
  defp status({:blocked, _}), do: 429
  defp status(:host_unavailable), do: 409
  defp status(:owner_unavailable), do: 409
  defp status(:locked), do: 423
  defp status(_reason), do: 500

  defp message(:invalid), do: "Invalid ticket"
  defp message(:expired), do: "This ticket has expired"
  defp message(:revoked), do: "This ticket has been revoked"
  defp message(:exhausted), do: "This ticket has no uses left"
  defp message(:rate_limited), do: "Too many redemption attempts"
  defp message({:blocked, _}), do: "Too many redemption attempts from this address"
  defp message(:host_unavailable), do: "The host is no longer available"
  defp message(:owner_unavailable), do: "The ticket's owner is no longer available"
  defp message(:locked), do: "The ticket's owner account is locked"
  defp message(_reason), do: "Could not redeem the ticket"

  # `Authorization: Bearer tmxs_...`, or `X-Ticket-Secret`. Mirrors `ApiKeyAuth.token/1`.
  defp secret(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token | _] -> String.trim(token)
      _ -> header(conn, "x-ticket-secret")
    end
  end

  defp header(conn, name) do
    case get_req_header(conn, name) do
      [value | _] when is_binary(value) and value != "" -> String.trim(value)
      _ -> nil
    end
  end

  defp client_ip(conn), do: conn.remote_ip |> :inet.ntoa() |> to_string()

  defp user_agent(conn) do
    case get_req_header(conn, "user-agent") do
      [value | _] when is_binary(value) and value != "" -> value
      _ -> "ticket"
    end
  end
end
