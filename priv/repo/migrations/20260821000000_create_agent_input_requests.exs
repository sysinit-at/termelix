defmodule Termelix.Repo.Migrations.CreateAgentInputRequests do
  @moduledoc """
  The durable half of the awaiting-input inbox: one row per "a pane is blocked waiting for a
  human or an agent to answer a prompt". The tmux classifier already produces `:awaiting_input`
  and the watcher already publishes the transition; this table is what turns that fleeting
  event into an item somebody can list, answer, acknowledge and dismiss — from a browser, from
  the agent API, and from a notification.

  Additive and guarded (`CREATE TABLE IF NOT EXISTS`, `IF NOT EXISTS` indexes) so it is safe to
  re-run unattended at container boot (`lib/termelix/application.ex`, the `Ecto.Migrator`
  child). It touches no existing table.

    * `user_id` is a real FK to `users(id)` with `ON DELETE CASCADE` — an item is meaningless
      once its owner is gone, and the account delete already sweeps the connections it bought.
    * `host_id` / `pane_id` are a plain integer + text, matching the tmux tables (session tags,
      recordings): a pane id is `%N` and outlives no host row worth an FK here.
    * `options` is a JSON array of the parsed menu options (`[{"n":1,"label":"Yes"}, …]`) or
      `'[]'` when the prompt is free-text / unparseable — the answer path falls back to
      text/escape in that case.
    * `status` moves through `pending -> acknowledged -> answered` on the happy path, or to
      `superseded` (a newer prompt replaced this one), `resolved_in_terminal` (a human answered
      it at the keyboard, caught by the answer-time re-capture), `dismissed`, or `expired`
      (the 12h TTL sweep).

  Timestamps are TEXT ISO-8601 (the port's convention; the context writes them explicitly via
  `DateTime.to_iso8601/1`) with `CURRENT_TIMESTAMP` defaults only as a backstop. Reversible:
  `down/0` drops the indexes then the table, all `IF EXISTS`.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE TABLE IF NOT EXISTS agent_input_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      host_id INTEGER NOT NULL,
      pane_id TEXT NOT NULL,
      session_name TEXT,
      window TEXT,
      prompt_text TEXT,
      options TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'pending',
      acknowledged_at TEXT,
      answered_at TEXT,
      answered_choice TEXT,
      resolution TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_agent_input_requests_user_status
      ON agent_input_requests(user_id, status)
    """)

    execute("""
    CREATE INDEX IF NOT EXISTS idx_agent_input_requests_host_pane
      ON agent_input_requests(host_id, pane_id)
    """)
  end

  def down do
    execute("DROP INDEX IF EXISTS idx_agent_input_requests_host_pane")
    execute("DROP INDEX IF EXISTS idx_agent_input_requests_user_status")
    execute("DROP TABLE IF EXISTS agent_input_requests")
  end
end
