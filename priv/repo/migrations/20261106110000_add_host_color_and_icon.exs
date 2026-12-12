defmodule Termelix.Repo.Migrations.AddHostColorAndIcon do
  @moduledoc """
  A host's look: a hex `color` and an `icon` name, the same two fields folders already have
  (`ssh_folders.color` / `ssh_folders.icon`). Upstream added them in 26.10.6 with the same column
  names. Both nullable, no DEFAULT: a host without them looks as it did before.
  """
  use Ecto.Migration

  @columns ~w(color icon)

  def up do
    existing = columns()

    for column <- @columns, column not in existing do
      execute("ALTER TABLE ssh_data ADD COLUMN #{column} TEXT")
    end
  end

  def down do
    existing = columns()

    for column <- @columns, column in existing do
      execute("ALTER TABLE ssh_data DROP COLUMN #{column}")
    end
  end

  # SQLite has no `ADD COLUMN IF NOT EXISTS`. Same probe as `20260821040000_add_require_web_approval.exs`.
  defp columns do
    %{rows: rows} = repo().query!("PRAGMA table_info(ssh_data)", [])
    Enum.map(rows, fn [_cid, name | _rest] -> name end)
  end
end
