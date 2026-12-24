defmodule TermelixWeb.TicketController do
  @moduledoc """
  Human-facing management of access tickets.

  Behind `:authenticated`. Minting a ticket is authorized in `Termelix.AccessTickets.mint/2`
  (owner, a `manage` grant, or admin bypass on the bound host) — never by a ticket or an agent key,
  or the scoping would be decorative. The `admin_*` actions serve the `:admin_access` scope: an
  operator's view over every ticket, and the power to revoke any.

  Listings expose `secretPrefix` only, never the secret or its hash (mirroring
  `ApiKeys.to_public/1`).
  """
  use TermelixWeb, :controller

  alias Termelix.AccessTickets

  # GET /tickets — tickets the caller owns or created.
  def index(conn, _params) do
    json(conn, %{tickets: AccessTickets.list_for_owner(conn.assigns.current_user_id)})
  end

  # POST /tickets — mint a ticket for a host the caller may manage.
  def create(conn, params) do
    case AccessTickets.mint(conn.assigns.current_user, params) do
      {:ok, ticket, secret} ->
        json(conn, %{
          ticket: AccessTickets.to_public(ticket),
          secret: secret,
          warning: "This secret is shown once and cannot be recovered."
        })

      {:error, :host_not_found} ->
        error(conn, 404, "No such host")

      {:error, :forbidden} ->
        error(conn, 403, "You cannot mint tickets for that host")

      {:error, :invalid_host_id} ->
        error(conn, 400, "A valid host id is required")

      {:error, :scopes_required} ->
        error(conn, 400, "At least one scope is required")

      {:error, {:unknown_scopes, unknown}} ->
        error(conn, 400, "Unknown scopes: #{Enum.join(unknown, ", ")}")

      {:error, :duration_required} ->
        error(conn, 400, "A positive durationSeconds is required")

      {:error, :invalid_uses} ->
        error(conn, 400, "maxUses must be a positive number. Leave it out for no limit")

      {:error, _reason} ->
        error(conn, 500, "Could not mint the ticket")
    end
  end

  # POST /tickets/:id/revoke — revoke a ticket the caller owns or created.
  def revoke(conn, %{"id" => id}) do
    render_revoke(conn, AccessTickets.revoke(conn.assigns.current_user, id))
  end

  # GET /admin/tickets — every ticket.
  def admin_index(conn, _params) do
    json(conn, %{tickets: AccessTickets.list_all()})
  end

  # POST /admin/tickets/:id/revoke — revoke any ticket (admin bypass in the context).
  def admin_revoke(conn, %{"id" => id}) do
    render_revoke(conn, AccessTickets.revoke(conn.assigns.current_user, id))
  end

  defp render_revoke(conn, {:ok, result}), do: json(conn, Map.put(result, :ok, true))
  defp render_revoke(conn, {:error, :not_found}), do: error(conn, 404, "No such ticket")
  defp render_revoke(conn, {:error, :forbidden}), do: error(conn, 403, "Not your ticket")

  defp error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})
end
