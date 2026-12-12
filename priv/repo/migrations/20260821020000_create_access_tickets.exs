defmodule Termelix.Repo.Migrations.CreateAccessTickets do
  @moduledoc """
  A ticket is a scoped, EXPIRING, USE-LIMITED credential binding ONE user to ONE host,
  redeemable by whoever holds the secret. Redemption mints a real, ephemeral `api_keys` row
  (a "ticket-derived key", prefix `tmxk_`) so every existing key seam — authenticate,
  Agent.authorize, reauthorize, the usage buffer, the revocation sweep — works unchanged.

    * `owner_id` is the authority the ticket acts AS: ALWAYS the host owner, so the derived key
      passes `ApiKeys.allows_host?`. A real FK to `users(id)` with `ON DELETE CASCADE`, since a
      ticket is meaningless once its authority is gone.
    * `created_by` is the minter or approver — WHO issued it, distinct from whose authority it
      carries.
    * `host_id` binds by id (rename-proof — the host table's name is legacy-frozen).
    * `secret_hash` is SHA-256 of the plaintext (scheme `tmxs_…`, distinct from `tmx_`/`tmxh_`),
      returned once at mint and never recoverable — same discipline as `api_keys`.
    * `uses_left` NULL means UNLIMITED (bounded only by `expires_at`); a real integer is
      decremented atomically at each redemption. `redeemed_count` only ever grows.
    * `expires_at` is MANDATORY — there are no immortal tickets. Expiry is authoritative at
      redeem (fail-closed on an unparseable value) and again in the derived key's own expiry.
    * `request_id` links a break-glass ticket back to the `ticket_requests` row that activated it.

  Additive and guarded (`CREATE TABLE IF NOT EXISTS`, `IF NOT EXISTS` indexes) so it is safe to
  re-run unattended at container boot. Reversible: `down/0` drops the indexes then the table.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE TABLE IF NOT EXISTS access_tickets (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_by TEXT,
      host_id INTEGER NOT NULL,
      scopes TEXT NOT NULL,
      secret_hash TEXT NOT NULL,
      secret_prefix TEXT NOT NULL,
      uses_left INTEGER,
      max_uses INTEGER,
      redeemed_count INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      request_id TEXT,
      label TEXT,
      created_at TEXT NOT NULL,
      last_used_at TEXT
    )
    """)

    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS access_tickets_secret_hash_index
      ON access_tickets(secret_hash)
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_access_tickets_owner_active
      ON access_tickets(owner_id, is_active)
    """)

    execute("CREATE INDEX IF NOT EXISTS idx_access_tickets_host ON access_tickets(host_id)")

    execute("CREATE INDEX IF NOT EXISTS idx_access_tickets_expires ON access_tickets(expires_at)")
  end

  def down do
    execute("DROP INDEX IF EXISTS idx_access_tickets_expires")
    execute("DROP INDEX IF EXISTS idx_access_tickets_host")
    execute("DROP INDEX IF EXISTS idx_access_tickets_owner_active")
    execute("DROP INDEX IF EXISTS access_tickets_secret_hash_index")
    execute("DROP TABLE IF EXISTS access_tickets")
  end
end
