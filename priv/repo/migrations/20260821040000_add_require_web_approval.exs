defmodule Termelix.Repo.Migrations.AddRequireWebApproval do
  @moduledoc """
  Feature 4's durable half: a per-host opt-in for out-of-band web approval of agent write/wait
  verbs. One additive, nullable column on `ssh_data` — no existing column is dropped or rewritten,
  so this runs unattended at container boot (`lib/termelix/application.ex`) alongside the others.

  `require_web_approval` is **tri-state, no DEFAULT** — NULL for every existing and newly created
  row, exactly like `enable_tmux_shell` (20260726000001):

    * `nil`   — not decided: fall back to the global `web_approval_default_on?` setting.
    * `true`  — always require web approval for a write/wait verb on this host.
    * `false` — never require it, even when the global default is on.

  A DEFAULT of 0 or 1 would be wrong: it would silently decide the policy for every host that a
  human never touched, and could not be told apart from a deliberate choice.
  """
  use Ecto.Migration

  @column "require_web_approval"

  def up do
    if not column_exists?(), do: execute("ALTER TABLE ssh_data ADD COLUMN #{@column} INTEGER")
  end

  def down do
    if column_exists?(), do: execute("ALTER TABLE ssh_data DROP COLUMN #{@column}")
  end

  # SQLite has no `ADD COLUMN IF NOT EXISTS`, and a duplicate-column error inside the boot-time
  # `{Ecto.Migrator, ...}` child aborts startup with no operator at the keyboard, so the column is
  # probed first — the same stance as `20260726000001_add_tmux_session_binding.exs`.
  defp column_exists? do
    %{rows: rows} = repo().query!("PRAGMA table_info(ssh_data)", [])
    Enum.any?(rows, fn [_cid, name | _rest] -> name == @column end)
  end
end
