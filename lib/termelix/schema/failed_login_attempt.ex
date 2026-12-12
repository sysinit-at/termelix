defmodule Termelix.Schema.FailedLoginAttempt do
  @moduledoc """
  One row per failed login, the counting substrate for `Termelix.LoginProtection`.

  Autoincrement integer PK; struct keys are camelCase with snake_case `source:`. `createdAt` is
  a plain ISO-8601 string (the port's timestamp convention), always written by the context.
  """
  use Ecto.Schema

  @primary_key {:id, :id, autogenerate: true}
  schema "failed_login_attempts" do
    field :username, :string
    field :usernameLower, :string, source: :username_lower
    field :remoteIp, :string, source: :remote_ip
    field :protocol, :string
    field :credentialType, :string, source: :credential_type
    field :createdAt, :string, source: :created_at
  end
end
