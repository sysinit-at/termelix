defmodule Termelix.Schema.TicketRequest do
  @moduledoc """
  The `ticket_requests` table — a break-glass request for temporary access to a host.

  Struct keys are camelCase over snake_case `source:` columns. `state` walks
  `pending → approved → activated` (or `→ denied`, or `→ expired` by sweep); approval records the
  grant, activation starts the clock and mints the `access_tickets` row `ticketId` points at.

  The partial UNIQUE index on `(requester_id, host_id) WHERE state='pending'` is surfaced through a
  `unique_constraint` so a concurrent duplicate insert maps to `{:error, :already_pending}` instead
  of a crash or a second pending row.
  """
  use Ecto.Schema

  import Ecto.Changeset

  @type t :: %__MODULE__{}

  @primary_key {:id, :string, autogenerate: false}

  schema "ticket_requests" do
    field :requesterId, :string, source: :requester_id
    field :hostId, :integer, source: :host_id
    field :scopes, :string
    field :requestedDurationSeconds, :integer, source: :requested_duration_seconds
    field :grantedDurationSeconds, :integer, source: :granted_duration_seconds
    field :grantedUses, :integer, source: :granted_uses
    field :reason, :string
    field :state, :string, default: "pending"
    field :denyReason, :string, source: :deny_reason
    field :reviewedBy, :string, source: :reviewed_by
    field :reviewedAt, :string, source: :reviewed_at
    field :activatedAt, :string, source: :activated_at
    field :ticketId, :string, source: :ticket_id
    field :createdAt, :string, source: :created_at
    field :expiresAt, :string, source: :expires_at
  end

  @doc false
  def changeset(request, attrs) do
    request
    |> cast(attrs, [
      # `id` is a caller-supplied TEXT nanoid (autogenerate: false), and SQLite does NOT imply
      # NOT NULL for a non-integer PRIMARY KEY — so it MUST be cast, or inserts silently land a NULL
      # id that later `Repo.get/2` and `COUNT(id)` both choke on.
      :id,
      :requesterId,
      :hostId,
      :scopes,
      :requestedDurationSeconds,
      :grantedDurationSeconds,
      :grantedUses,
      :reason,
      :state,
      :denyReason,
      :reviewedBy,
      :reviewedAt,
      :activatedAt,
      :ticketId,
      :createdAt,
      :expiresAt
    ])
    |> validate_required([
      :id,
      :requesterId,
      :hostId,
      :scopes,
      :requestedDurationSeconds,
      :state,
      :createdAt,
      :expiresAt
    ])
    # Default name computes to "ticket_requests_requester_id_host_id_index" — the same name the
    # migration gives the partial index, so the pending-uniqueness violation maps here.
    |> unique_constraint([:requesterId, :hostId])
  end
end
