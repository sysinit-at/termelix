defmodule Termelix.Schema.IpBlock do
  @moduledoc """
  At most one row per `remoteIp` (UNIQUE index) — an active or lapsed IP block for
  `Termelix.LoginProtection`. `blockCount` drives the exponential backoff; `expiresAt` is the
  ISO-8601 wall-clock the block lifts at.
  """
  use Ecto.Schema

  @primary_key {:id, :id, autogenerate: true}
  schema "ip_blocks" do
    field :remoteIp, :string, source: :remote_ip
    field :blockCount, :integer, source: :block_count
    field :expiresAt, :string, source: :expires_at
    field :createdAt, :string, source: :created_at
    field :updatedAt, :string, source: :updated_at
  end
end
