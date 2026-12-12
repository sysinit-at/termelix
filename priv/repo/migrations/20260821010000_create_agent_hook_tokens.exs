defmodule Termelix.Repo.Migrations.CreateAgentHookTokens do
  @moduledoc """
  Per-pane credentials the agent CLI's OWN hooks present when they POST lifecycle events.

  These are NOT `api_keys`. An API key is a human-issued, broadly-scoped agent credential; a
  hook token is minted by the SERVER for exactly one `(user, host, pane)` and one agent CLI,
  carries no scopes, and does one thing — authenticate a lifecycle event for the pane it is
  bound to. Keeping them in their own table means a chatty hook feed can never touch the
  `api_keys` write path, and revoking a pane's token cannot widen or narrow an API key.

    * `user_id` is a real FK to `users(id)` with `ON DELETE CASCADE` — a token is meaningless
      once its owner is gone, and account deletion already sweeps the connections it bought.
    * `host_id` / `pane_id` are the binding: the token authorises events for THIS pane only, and
      the payload's own `paneId` is never trusted over it.
    * `token_hash` is SHA-256 of the plaintext (scheme `tmxh_…`, distinct from the `tmx_` API
      key scheme so the two credential kinds can never collide). The plaintext is returned once,
      at mint, and cannot be recovered — same discipline as `api_keys`.
    * `last_seen_at` is written by a deferred buffer (`Termelix.AgentHooks.Tokens.Usage`), never
      per event: hooks are high-frequency and SQLite has a single writer.
    * `expires_at` is a capped horizon (default 24h) — a hook token outlives one agent session,
      not the installation.

  Additive and guarded (`CREATE TABLE IF NOT EXISTS`, `IF NOT EXISTS` indexes) so it is safe to
  re-run unattended at container boot. Reversible: `down/0` drops the indexes then the table.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE TABLE IF NOT EXISTS agent_hook_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      host_id INTEGER NOT NULL,
      pane_id TEXT NOT NULL,
      session_name TEXT,
      agent_kind TEXT NOT NULL DEFAULT 'claude',
      token_hash TEXT NOT NULL,
      token_prefix TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      last_seen_at TEXT,
      expires_at TEXT
    )
    """)

    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_hook_tokens_hash
      ON agent_hook_tokens(token_hash)
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_agent_hook_tokens_host_pane
      ON agent_hook_tokens(host_id, pane_id)
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_agent_hook_tokens_user_active
      ON agent_hook_tokens(user_id, is_active)
    """)
  end

  def down do
    execute("DROP INDEX IF EXISTS idx_agent_hook_tokens_user_active")
    execute("DROP INDEX IF EXISTS idx_agent_hook_tokens_host_pane")
    execute("DROP INDEX IF EXISTS idx_agent_hook_tokens_hash")
    execute("DROP TABLE IF EXISTS agent_hook_tokens")
  end
end
