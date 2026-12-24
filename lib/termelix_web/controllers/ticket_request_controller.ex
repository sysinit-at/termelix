defmodule TermelixWeb.TicketRequestController do
  @moduledoc """
  The break-glass workflow's HTTP surface.

  The requester actions (`index`, `create`, `activate`) sit behind `:authenticated`; the review
  actions (`admin_index`, `approve`, `deny`) behind `:admin_access`. All the state-machine rules —
  auto-approve, one-pending-per-target, the pending cap, approve≠activate, the activation re-cap —
  live in `Termelix.TicketRequests`. This is a thin renderer.

  Wire shapes are flat camelCase. `activate` returns the minted secret ONCE; nothing else exposes a
  secret (there is none before activation).
  """
  use TermelixWeb, :controller

  alias Termelix.TicketRequests

  # GET /ticket-requests — the caller's own requests.
  def index(conn, _params) do
    json(conn, %{requests: TicketRequests.list_for_requester(conn.assigns.current_user_id)})
  end

  # POST /ticket-requests — file a request.
  def create(conn, params) do
    host_id = params["hostId"] || params["host_id"]

    case TicketRequests.request(conn.assigns.current_user, host_id, params) do
      {:ok, request} ->
        json(conn, %{request: TicketRequests.to_public(request)})

      {:error, :host_not_found} ->
        error(conn, 404, "No such host")

      {:error, :invalid_host_id} ->
        error(conn, 400, "A valid host id is required")

      {:error, :scopes_required} ->
        error(conn, 400, "At least one scope is required")

      {:error, {:unknown_scopes, unknown}} ->
        error(conn, 400, "Unknown scopes: #{Enum.join(unknown, ", ")}")

      {:error, :duration_required} ->
        error(conn, 400, "A positive durationSeconds is required")

      {:error, :too_many_pending} ->
        error(conn, 429, "You have too many pending requests")

      {:error, :already_pending} ->
        error(conn, 409, "You already have a pending request for that host")

      {:error, _reason} ->
        error(conn, 500, "Could not file the request")
    end
  end

  # POST /ticket-requests/:id/activate — start the clock, mint the ticket.
  def activate(conn, %{"id" => id}) do
    case TicketRequests.activate(conn.assigns.current_user, id) do
      {:ok, request, secret} ->
        json(conn, %{
          request: TicketRequests.to_public(request),
          secret: secret,
          warning: "This secret is shown once and cannot be recovered."
        })

      {:error, :not_found} ->
        error(conn, 404, "No such request")

      {:error, :forbidden} ->
        error(conn, 403, "Not your request")

      {:error, :access_ended} ->
        error(conn, 403, "You no longer have access to this host")

      {:error, :not_approved} ->
        error(conn, 409, "This request is not approved")

      {:error, :host_not_found} ->
        error(conn, 404, "The host is no longer available")

      {:error, _reason} ->
        error(conn, 500, "Could not activate the request")
    end
  end

  # GET /admin/ticket-requests — the pending review queue.
  def admin_index(conn, _params) do
    json(conn, %{requests: TicketRequests.list_pending()})
  end

  # POST /admin/ticket-requests/:id/approve
  def approve(conn, %{"id" => id} = params) do
    case TicketRequests.approve(conn.assigns.current_user, id, params) do
      {:ok, request} ->
        json(conn, %{request: TicketRequests.to_public(request)})

      {:error, :not_found} ->
        error(conn, 404, "No such request")

      {:error, :not_pending} ->
        error(conn, 409, "This request is not pending")

      {:error, :invalid_uses} ->
        error(conn, 400, "grantedUses must be a positive number. Leave it out for no limit")

      {:error, _reason} ->
        error(conn, 500, "Could not approve the request")
    end
  end

  # POST /admin/ticket-requests/:id/deny
  def deny(conn, %{"id" => id} = params) do
    case TicketRequests.deny(conn.assigns.current_user, id, params["reason"]) do
      {:ok, request} -> json(conn, %{request: TicketRequests.to_public(request)})
      {:error, :not_found} -> error(conn, 404, "No such request")
      {:error, :not_pending} -> error(conn, 409, "This request is not pending")
      {:error, _reason} -> error(conn, 500, "Could not deny the request")
    end
  end

  defp error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})
end
