defmodule Termelix.Repo.Migrations.AddLoginProtectionTables do
  @moduledoc """
  The durable half of the DB-backed brute-force login protection layer that sits ALONGSIDE the
  fast in-memory `Termelix.RateLimiter`: a log of failed attempts (feeding a per-IP count), a
  one-row-per-IP block table with escalating backoff, and a one-row-per-username lockout table.

  Three additive tables, all guarded with `IF NOT EXISTS` so this migration is safe to re-run
  unattended at container boot (`lib/termelix/application.ex`, the `Ecto.Migrator` child). None
  of them touches an existing table.

    * `failed_login_attempts` — one row per failed login (any protocol, any credential type).
      It is the counting substrate: the IP block reads a window of rows by `remote_ip`, the user
      lockout a window by `username_lower`. The two composite indexes serve exactly those two
      window scans and nothing else. A row is always written (even for a nonexistent username),
      because the per-IP count must see spray across usernames.

    * `ip_blocks` — at most ONE row per `remote_ip` (the UNIQUE index makes the
      `INSERT ... ON CONFLICT(remote_ip)` upsert an atomic create-or-escalate rather than a
      check-then-insert race). `block_count` drives the exponential backoff; `expires_at` is the
      wall-clock the block lifts at.

    * `user_lockouts` — at most ONE row per `username_lower` (same UNIQUE-index rationale).
      `expires_at` is NULLABLE on purpose: a NULL means "manual admin unlock" (either the
      operator set a manual policy or the configured duration is 0), which a timed expiry cannot
      represent.

  Timestamps are `TEXT` ISO-8601 UTC (the port's convention — the context always writes them
  explicitly via `DateTime.to_iso8601/1`); the `CURRENT_TIMESTAMP` defaults are only a backstop.
  Booleans are not needed here. Reversible: `down/0` drops indexes then tables, all `IF EXISTS`.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE TABLE IF NOT EXISTS failed_login_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT,
      username_lower TEXT,
      remote_ip TEXT NOT NULL,
      protocol TEXT NOT NULL DEFAULT 'http',
      credential_type TEXT NOT NULL DEFAULT 'password',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_failed_login_attempts_ip_created
      ON failed_login_attempts(remote_ip, created_at)
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_failed_login_attempts_user_created
      ON failed_login_attempts(username_lower, created_at)
    """)

    execute("""
    CREATE TABLE IF NOT EXISTS ip_blocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      remote_ip TEXT NOT NULL,
      block_count INTEGER NOT NULL DEFAULT 1,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """)

    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_remote_ip ON ip_blocks(remote_ip)
    """)

    execute("""
    CREATE TABLE IF NOT EXISTS user_lockouts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT,
      username_lower TEXT NOT NULL,
      expires_at TEXT,
      block_count INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """)

    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS idx_user_lockouts_username_lower
      ON user_lockouts(username_lower)
    """)
  end

  def down do
    execute("DROP INDEX IF EXISTS idx_user_lockouts_username_lower")
    execute("DROP TABLE IF EXISTS user_lockouts")

    execute("DROP INDEX IF EXISTS idx_ip_blocks_remote_ip")
    execute("DROP TABLE IF EXISTS ip_blocks")

    execute("DROP INDEX IF EXISTS idx_failed_login_attempts_user_created")
    execute("DROP INDEX IF EXISTS idx_failed_login_attempts_ip_created")
    execute("DROP TABLE IF EXISTS failed_login_attempts")
  end
end
