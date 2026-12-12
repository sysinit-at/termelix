defmodule Termelix.Schema.UserLockout do
  @moduledoc """
  At most one row per `usernameLower` (UNIQUE index) — an active or lapsed account lockout for
  `Termelix.LoginProtection`. `expiresAt` is NULLABLE: a `nil` means manual admin unlock (a
  manual policy, or a configured duration of 0), which a timed expiry cannot represent.
  """
  use Ecto.Schema

  @primary_key {:id, :id, autogenerate: true}
  schema "user_lockouts" do
    field :username, :string
    field :usernameLower, :string, source: :username_lower
    field :expiresAt, :string, source: :expires_at
    field :blockCount, :integer, source: :block_count
    field :createdAt, :string, source: :created_at
    field :updatedAt, :string, source: :updated_at
  end
end
