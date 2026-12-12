defmodule TermelixWeb.HostTagController do
  @moduledoc """
  The predefined host tags (`Termelix.HostTags`): `GET /host/tags` for every signed-in user (the
  host editor's suggestions), `PUT /host/tags` for admins (the admin settings panel). Both answer
  `{tags: [string]}`, the shape upstream uses.
  """
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers

  alias Termelix.HostTags

  # GET /host/tags
  def index(conn, _params), do: json(conn, %{tags: HostTags.list()})

  # PUT /host/tags (admin)
  def update(conn, params) do
    case HostTags.replace(params["tags"]) do
      {:ok, tags} -> json(conn, %{tags: tags})
      {:error, message} -> error(conn, 400, message)
    end
  end
end
