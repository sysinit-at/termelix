defmodule Termelix.Repo.Migrations.AddSocks5ProxyChainSecrets do
  @moduledoc """
  An encrypted home for the SOCKS5 proxy chain's node passwords.

  The chain was one plain TEXT column with each node's password inside, returned verbatim by the
  host GET. `socks5_proxy_chain_secrets` holds the passwords instead, field-encrypted under the
  owner's DEK like every other host secret (`Termelix.Hosts.ProxyChain`).

  This migration only adds the nullable column. Moving the existing clear-text passwords needs
  the DEKs, which migrations do not unlock, so `Termelix.Hosts.ChainSecretMigration` does it at
  boot.
  """
  use Ecto.Migration

  @column "socks5_proxy_chain_secrets"

  def up do
    if not column_exists?(), do: execute("ALTER TABLE ssh_data ADD COLUMN #{@column} TEXT")
  end

  def down do
    if column_exists?(), do: execute("ALTER TABLE ssh_data DROP COLUMN #{@column}")
  end

  # SQLite has no `ADD COLUMN IF NOT EXISTS`, and a duplicate-column error in the boot-time
  # migrator aborts startup. Same probe as `20260821040000_add_require_web_approval.exs`.
  defp column_exists? do
    %{rows: rows} = repo().query!("PRAGMA table_info(ssh_data)", [])
    Enum.any?(rows, fn [_cid, name | _rest] -> name == @column end)
  end
end
