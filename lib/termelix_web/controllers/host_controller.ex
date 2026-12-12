defmodule TermelixWeb.HostController do
  @moduledoc "Ports the `/host` surface (owned-host listing + CRUD) the frontend uses."
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers

  alias Termelix.{Hosts, WakeOnLan}
  alias TermelixWeb.{HostNormalizer, HostParams}

  # Caps the batch so one request cannot rewrite an entire host table (same limit as Node).
  @bulk_limit 1000

  # GET /host/db/host
  def index(conn, _params) do
    user_id = conn.assigns.current_user_id

    hosts =
      user_id
      # The normalizer only reads non-secret fields plus secret *presence* (computable
      # from the stored values), so the DEK decryption pass is skipped here.
      |> Hosts.list_for_user(decrypt: false)
      |> Enum.map(&HostNormalizer.transform/1)

    json(conn, hosts)
  end

  # GET /host/db/host/:id
  def show(conn, %{"id" => id}) do
    user_id = conn.assigns.current_user_id

    # An unparsable id was never a valid host id — answer like a nonexistent one (404),
    # so probing can't distinguish the two.
    with {:ok, host_id} <- parse_id(id),
         %{} = host <- Hosts.get_for_user(host_id, user_id) do
      json(conn, HostNormalizer.transform(host))
    else
      _ -> error(conn, 404, "Host not found")
    end
  end

  # POST /host/db/host
  def create(conn, params) do
    user_id = conn.assigns.current_user_id

    with :ok <- HostParams.validate(params),
         {:ok, host} <- Hosts.create_host(user_id, HostParams.build_create_attrs(params, user_id)) do
      json(conn, HostNormalizer.transform(host))
    else
      {:error, :invalid} -> error(conn, 400, "Invalid SSH data")
      {:error, %Ecto.Changeset{} = cs} -> error(conn, 400, HostParams.changeset_message(cs))
      {:error, _} -> error(conn, 500, "Failed to save SSH data")
    end
  end

  # PUT /host/db/host/:id
  def update(conn, %{"id" => id} = params) do
    user_id = conn.assigns.current_user_id

    with :ok <- HostParams.validate(params),
         {:ok, host_id} <- parse_id(id),
         {:ok, host} <- Hosts.update_host(user_id, host_id, HostParams.build_update_attrs(params)) do
      json(conn, HostNormalizer.transform(host))
    else
      {:error, :invalid} -> error(conn, 400, "Invalid SSH data")
      :error -> error(conn, 404, "Host not found")
      {:error, :not_found} -> error(conn, 404, "Host not found")
      {:error, %Ecto.Changeset{}} -> error(conn, 400, "Invalid SSH data")
      {:error, _} -> error(conn, 500, "Failed to update SSH data")
    end
  end

  # PATCH /host/bulk-update
  def bulk_update(conn, params) do
    host_ids = params["hostIds"]
    updates = params["updates"]

    cond do
      not is_list(host_ids) or host_ids == [] ->
        error(conn, 400, "hostIds array is required and must not be empty")

      length(host_ids) > @bulk_limit ->
        error(conn, 400, "Maximum #{@bulk_limit} hosts allowed per bulk update")

      not is_map(updates) or updates == %{} ->
        error(conn, 400, "updates object is required and must contain at least one field")

      true ->
        case Hosts.bulk_update_hosts(conn.assigns.current_user_id, host_ids, updates) do
          {:ok, result} -> json(conn, result)
          {:error, :none_owned} -> error(conn, 404, "No matching hosts found")
        end
    end
  end

  # DELETE /host/db/host/:id
  def delete(conn, %{"id" => id}) do
    user_id = conn.assigns.current_user_id

    with {:ok, host_id} <- parse_id(id),
         {:ok, _host} <- Hosts.delete_host(user_id, host_id) do
      json(conn, %{message: "SSH host deleted"})
    else
      _ -> error(conn, 404, "SSH host not found")
    end
  end

  # POST /host/db/host/:id/wake
  #
  # Broadcasts a Wake-on-LAN magic packet for the host's stored MAC (set in the host editor's
  # General tab). Mirrors the Node route: 404 for a host the caller does not own, 400 when no
  # valid MAC is configured, 500 when the datagram cannot be sent.
  def wake(conn, %{"id" => id}) do
    user_id = conn.assigns.current_user_id

    with {:ok, host_id} <- parse_id(id),
         %{} = host <- Hosts.get_for_user(host_id, user_id) do
      cond do
        not WakeOnLan.valid_mac?(host.macAddress) ->
          error(conn, 400, "No valid MAC address configured")

        WakeOnLan.send(host.macAddress, host.wolBroadcastAddress) == :ok ->
          json(conn, %{success: true})

        true ->
          error(conn, 500, "Failed to send WoL packet")
      end
    else
      _ -> error(conn, 404, "Host not found")
    end
  end
end
