defmodule Termelix.Repo.Migrations.ClearStoredSessionTokens do
  @moduledoc """
  Empties `sessions.jwt_token`. The column held the signed login token of every live session, so
  a copy of the database (each backup is one) held working logins, and nothing ever read it. A
  token is verified by its signature and by the row with its session id, so every session stays
  valid. The column is NOT NULL and stays, with an empty string, so that an older release still
  runs on this database.
  """
  use Ecto.Migration

  def up, do: execute("UPDATE sessions SET jwt_token = '' WHERE jwt_token <> ''")

  # The tokens are gone, and no release needs them.
  def down, do: :ok
end
