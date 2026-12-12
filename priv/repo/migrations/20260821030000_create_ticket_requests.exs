defmodule Termelix.Repo.Migrations.CreateTicketRequests do
  @moduledoc """
  Break-glass: an on-call engineer REQUESTS temporary access to a host, an admin APPROVES (or the
  request auto-approves when the requester already has standing access), and the requester
  ACTIVATES when ready — which is the moment the clock starts and an `access_tickets` row (plus its
  secret) is minted.

    * `requester_id` is a real FK to `users(id)` with `ON DELETE CASCADE` — a request is
      meaningless once the requester is gone.
    * `state` walks `pending → approved → activated` (or `→ denied`, or `→ expired` by sweep).
      Approve is NOT activate: approval records the grant, activation starts the clock.
    * `requested_duration_seconds` is what the requester asked for; `granted_duration_seconds` /
      `granted_uses` are admin-controlled (nil until set) and re-capped against live policy at
      activation.
    * `ticket_id` links to the minted `access_tickets` row once activated.

  The **partial UNIQUE INDEX on (requester_id, host_id) WHERE state='pending'** enforces
  one-pending-request-per-target atomically: a concurrent duplicate insert loses to the index and
  is mapped to `{:error, :already_pending}` rather than producing a second pending row. It is
  partial so that approved/denied/activated/expired history does not block a fresh request.

  Additive and guarded so it is safe to re-run at container boot. Reversible.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE TABLE IF NOT EXISTS ticket_requests (
      id TEXT PRIMARY KEY,
      requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      host_id INTEGER NOT NULL,
      scopes TEXT NOT NULL,
      requested_duration_seconds INTEGER NOT NULL,
      granted_duration_seconds INTEGER,
      granted_uses INTEGER,
      reason TEXT,
      state TEXT NOT NULL DEFAULT 'pending',
      deny_reason TEXT,
      reviewed_by TEXT,
      reviewed_at TEXT,
      activated_at TEXT,
      ticket_id TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )
    """)

    # Named to match Ecto's default `unique_constraint([:requesterId, :hostId])` name AND the
    # column-based name ecto_sqlite3 derives from a "table.col, table.col" error, so the
    # constraint maps to `:already_pending` whichever form SQLite reports for a partial index.
    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS ticket_requests_requester_id_host_id_index
      ON ticket_requests(requester_id, host_id)
      WHERE state = 'pending'
    """)

    execute("CREATE INDEX IF NOT EXISTS idx_ticket_requests_state ON ticket_requests(state)")
  end

  def down do
    execute("DROP INDEX IF EXISTS idx_ticket_requests_state")
    execute("DROP INDEX IF EXISTS ticket_requests_requester_id_host_id_index")
    execute("DROP TABLE IF EXISTS ticket_requests")
  end
end
