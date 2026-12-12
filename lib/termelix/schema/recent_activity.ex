defmodule Termelix.Schema.RecentActivity do
  @moduledoc """
  The `recent_activity` table: a user's recent host interactions (terminal, file manager, …).
  Struct keys use schema.ts camelCase; no field is encrypted at rest.
  """
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :id, autogenerate: true}
  schema "recent_activity" do
    field :userId, :string, source: :user_id
    field :type, :string
    field :hostId, :integer, source: :host_id
    field :hostName, :string, source: :host_name
    field :timestamp, :string
  end

  def changeset(activity, attrs) do
    activity
    |> cast(attrs, [:type, :hostName])
    |> validate_required([:type, :hostName])
    |> validate_inclusion(:type, ~w(terminal file_manager server_stats tunnel))
    |> require_host_id(attrs["hostId"])
  end

  # A missing id is a 400. A supplied but unparsable id goes through the
  # same 404 path as an unknown host.
  defp require_host_id(changeset, id) when id in [nil, false, 0, ""],
    do: add_error(changeset, :hostId, "is required")

  defp require_host_id(changeset, _id), do: changeset
end
