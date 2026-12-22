defmodule TermelixWeb.TunnelController do
  @moduledoc """
  Ports the tunnel control plane the frontend drives via `tunnelApi` (base `/ssh`, port 30003
  in the Node split — see `docs/AUTH_HOST_CONTRACT.md`). Callers in `src/ui/api/tunnel-api.ts`:
  `getTunnelStatuses` (`GET /ssh/tunnel/status`), `subscribeTunnelStatuses`
  (`GET /ssh/tunnel/status/stream`, an `EventSource`), `connectTunnel`
  (`POST /ssh/tunnel/connect`), `disconnectTunnel` (`POST /ssh/tunnel/disconnect`), and
  `cancelTunnel` (`POST /ssh/tunnel/cancel`). `GET /ssh/tunnel/status/:tunnel_name` is exposed
  for parity with the Node route (the frontend indexes the map client-side).

  The `Authenticate` plug has run, so the owning user is `conn.assigns.current_user_id`; a body
  `userId` is never trusted and source credentials are resolved server-side by
  `Termelix.Tunnels`. Status is scoped to the requesting user (see the context moduledoc).

  The status stream is a real SSE endpoint: it subscribes to the caller's own
  `Termelix.Tunnels.user_topic/1`, emits the same `event: statuses\\ndata: <json>\\n\\n` frames
  Node did, and heartbeats. `connect`/`disconnect`/`cancel` are fire-and-broadcast like the Node
  routes — the HTTP reply just acknowledges the request; the real outcome arrives over the
  stream.

  ## What a held connection costs

  This endpoint is the sibling of `TermelixWeb.EventController`, and it spent a while getting
  the three things that make a held HTTP stream safe wrong, all of which that module documents:

    * **Revocation.** A stream blocked in `receive` is the one resource `Termelix.Revocation`
      cannot reach — it stops sessions, tunnels, pooled connections, watchers and API keys, and
      this socket kept publishing the (now unauthorized) user's tunnel topology until *they*
      chose to disconnect. It now subscribes to `Termelix.Revocation.topic()` and ends itself.
    * **A cap.** Each stream pins a Bandit process and a PubSub subscription for as long as the
      client likes. Uncapped, one browser tab loop is a node-wide resource leak; past the cap a
      client falls back to the `GET /ssh/tunnel/status` poll it already has.
    * **Scope.** It subscribed to the GLOBAL topic and re-queried the Registry and re-sent this
      user's *entire* snapshot on any tunnel event of any user — O(events × streams) wakeups to
      resend bytes the client already had. Per-user topic; the subscription is the filter.
  """
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers, only: [auth_session_id: 1]

  alias Termelix.ConnectPolicy
  alias Termelix.Hosts
  alias Termelix.Settings
  alias Termelix.Tunnels
  alias TermelixWeb.EventController

  # GET /ssh/tunnel/status
  def status(conn, _params) do
    json(conn, Tunnels.statuses_for_user(conn.assigns.current_user_id))
  end

  # GET /ssh/tunnel/status/stream  (Server-Sent Events)
  def status_stream(conn, _params) do
    user_id = conn.assigns.current_user_id

    case claim_stream(user_id) do
      :ok ->
        try do
          run_stream(conn, user_id)
        after
          release_stream(user_id)
        end

      :error ->
        error(conn, 429, "Too many open tunnel status streams")
    end
  end

  defp run_stream(conn, user_id) do
    Phoenix.PubSub.subscribe(Termelix.PubSub, Tunnels.user_topic(user_id))
    Phoenix.PubSub.subscribe(Termelix.PubSub, Termelix.Revocation.topic())

    conn =
      conn
      |> put_resp_header("cache-control", "no-store, no-transform")
      |> put_resp_header("x-accel-buffering", "no")
      # One response per connection; `close` makes the drain exit prompt — see `EventController`.
      |> put_resp_header("connection", "close")
      |> put_resp_content_type("text/event-stream")
      |> Plug.Conn.send_chunked(200)

    case Plug.Conn.chunk(conn, snapshot_frame(user_id)) do
      {:ok, conn} -> stream_loop(conn, user_id)
      {:error, _} -> conn
    end
  end

  # GET /ssh/tunnel/status/:tunnel_name
  def status_by_name(conn, %{"tunnel_name" => name}) do
    case Tunnels.status_for(conn.assigns.current_user_id, name) do
      nil -> error(conn, 404, "Tunnel not found")
      status -> json(conn, %{name: name, status: status})
    end
  end

  # POST /ssh/tunnel/connect  body = TunnelConfig
  def connect(conn, params) do
    user_id = conn.assigns.current_user_id
    name = params["name"]

    cond do
      not present?(name) ->
        error(conn, 400, "Invalid tunnel configuration")

      # One strict reading of the source host id, shared with `Tunnels.connect/3`. The gate
      # below once read "5 " as no host of the caller while the context dialled host 5.
      source_host_id(params["sourceHostId"]) == :error ->
        error(conn, 400, "Invalid tunnel configuration")

      not valid_tunnel_config?(name, params) ->
        error(conn, 400, "Tunnel configuration does not match tunnel name")

      true ->
        case connect_policy(conn, params) do
          :ok ->
            do_connect(conn, user_id, params)

          answer ->
            conn
            |> put_status(ConnectPolicy.status(answer))
            |> json(ConnectPolicy.error_body(answer))
        end
    end
  end

  # The human connect policy on the tunnel's SOURCE host, the one this node dials. Here and not in
  # `Tunnels.connect/3`: `Termelix.Tunnels.Resumer` calls that at boot for autostart tunnels, and
  # there is no human there to step up. A source host that is not the caller's is left to
  # `Tunnels.connect/3`, which answers `:access_denied` as before.
  defp connect_policy(conn, params) do
    with true <- Settings.human_step_up_enabled?(),
         {:ok, host_id} <- source_host_id(params["sourceHostId"]),
         %{} = host <- Hosts.get_for_user(host_id, conn.assigns.current_user_id) do
      ConnectPolicy.check(conn.assigns.current_user, host, :tunnel,
        auth_session_id: auth_session_id(conn)
      )
    else
      _ -> :ok
    end
  end

  defp source_host_id(id) when is_integer(id), do: {:ok, id}

  defp source_host_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {n, ""} -> {:ok, n}
      _ -> :error
    end
  end

  defp source_host_id(_id), do: :error

  defp do_connect(conn, user_id, params) do
    case Tunnels.connect(user_id, params, auth_session_id(conn)) do
      {:ok, tunnel_name} ->
        json(conn, %{message: "Connection request received", tunnelName: tunnel_name})

      {:error, :access_denied} ->
        error(conn, 403, "Access denied to this host")

      {:error, :invalid} ->
        error(conn, 400, "Invalid tunnel configuration")

      # Rejecting rather than silently rewriting the bind host only helps if the caller is
      # told why; falling into the catch-all made it a generic 500.
      {:error, :bind_host_not_allowed} ->
        error(
          conn,
          400,
          "bindHost must be a loopback address unless an admin enables non-loopback binds"
        )

      {:error, _} ->
        error(conn, 500, "Failed to connect tunnel")
    end
  end

  # POST /ssh/tunnel/disconnect  body {tunnelName}
  def disconnect(conn, params) do
    with_tunnel_name(conn, params, fn name ->
      Tunnels.disconnect(conn.assigns.current_user_id, name)
      json(conn, %{message: "Disconnect request received", tunnelName: name})
    end)
  end

  # POST /ssh/tunnel/cancel  body {tunnelName}
  # Cancelling a retrying/failed tunnel is a stop, same as disconnect (Node parity).
  def cancel(conn, params) do
    with_tunnel_name(conn, params, fn name ->
      Tunnels.disconnect(conn.assigns.current_user_id, name)
      json(conn, %{message: "Cancel request received", tunnelName: name})
    end)
  end

  # --- SSE loop -------------------------------------------------------------

  defp stream_loop(conn, user_id) do
    receive do
      # Only this user's tunnels arrive here — the topic is the scope, so there is no filtering
      # step in which a future publisher could get one user's snapshot sent to another.
      {:tunnel_status, _name, _status} ->
        case Plug.Conn.chunk(conn, snapshot_frame(user_id)) do
          {:ok, conn} -> stream_loop(conn, user_id)
          {:error, _} -> conn
        end

      {:revoked, ^user_id, reason} ->
        # Access is gone and the tunnels themselves were just stopped by `Termelix.Revocation`;
        # this connection would otherwise keep reporting on them (and on any later ones) to
        # whoever still holds the socket. A named event the SPA does not listen for, so it reads
        # as a plain stream end there — `subscribeTunnelStatuses` reconnects and gets a 401.
        case Plug.Conn.chunk(conn, revoked_frame(reason)) do
          {:ok, conn} -> conn
          {:error, _} -> conn
        end

      # One sign-in ended: only the stream it opened ends with it.
      {:session_revoked, ^user_id, sid} ->
        if sid == auth_session_id(conn) do
          case Plug.Conn.chunk(conn, revoked_frame(:session_revoked)) do
            {:ok, conn} -> conn
            {:error, _} -> conn
          end
        else
          stream_loop(conn, user_id)
        end

      # The revocation topic is node-wide, so other users' revocations land here too. Drained
      # rather than left in the mailbox, and explicitly NOT treated as a status change: matching
      # them loosely is how this endpoint would silently go back to recomputing on every event.
      # The endpoint is draining — see `EventController`'s loop for the mechanism (a trapped
      # supervisor exit arriving as a message while this process is blocked here).
      {:EXIT, _pid, :shutdown} ->
        conn

      {:EXIT, _pid, {:shutdown, _}} ->
        conn

      _other ->
        stream_loop(conn, user_id)
    after
      heartbeat_ms() ->
        case Plug.Conn.chunk(conn, ": keepalive\n\n") do
          {:ok, conn} -> stream_loop(conn, user_id)
          {:error, _} -> conn
        end
    end
  end

  # The frame `subscribeTunnelStatuses` parses — `event: statuses` with the same `%{name =>
  # TunnelStatus}` body `GET /ssh/tunnel/status` returns. Unchanged by any of the above.
  defp snapshot_frame(user_id) do
    data = Jason.encode!(Tunnels.statuses_for_user(user_id))
    "event: statuses\ndata: #{data}\n\n"
  end

  defp revoked_frame(reason), do: "event: revoked\ndata: #{Jason.encode!(%{reason: reason})}\n\n"

  # --- stream accounting ----------------------------------------------------

  # Deliberately the same knob `/events` uses. It is not only proxy hygiene: blocked in
  # `receive`, this process is never told the client went away, so the failing `chunk/2` on the
  # next heartbeat is the ONLY thing that frees the slot claimed below. An operator tuning it
  # for one held-connection endpoint means it for both.
  @heartbeat_ms 15_000
  defp heartbeat_ms, do: Application.get_env(:termelix, :sse_heartbeat_ms, @heartbeat_ms)

  # The counter table belongs to `EventController` and is created for the node's lifetime by
  # `Termelix.EtsOwner`; a second table would mean a second lifetime to get right for no gain.
  # The key is tagged, so tunnel streams and event streams get separate budgets out of it —
  # sharing one counter would let a dashboard with `/events` open lock the user out of tunnel
  # status, two features failing as one.
  @counter_table :termelix_event_streams
  @max_streams_per_user 8

  defp claim_stream(user_id) do
    key = counter_key(user_id)
    EventController.ensure_counter_table()

    # One atomic increment decides it: two simultaneous requests cannot both read 8 and both
    # proceed. Over the cap it is immediately given back, so a refusal costs no slot.
    if :ets.update_counter(@counter_table, key, {2, 1}, {key, 0}) > @max_streams_per_user do
      :ets.update_counter(@counter_table, key, {2, -1}, {key, 0})
      :error
    else
      :ok
    end
  end

  defp release_stream(user_id) do
    key = counter_key(user_id)
    EventController.ensure_counter_table()
    # Floored at 0: a decrement that outlived its increment (table recreated under us) must not
    # leave a negative counter that hands out unlimited slots.
    :ets.update_counter(@counter_table, key, {2, -1, 0, 0}, {key, 0})
    :ok
  rescue
    _ -> :ok
  end

  defp counter_key(user_id), do: {:tunnel_status, user_id}

  # --- tunnel-name validation (port of routes.ts `validateTunnelConfig`) -----

  # tunnelName = `hostId::tunnelIndex::displayName::sourcePort::endpointHost::endpointPort`.
  # A legacy (non-6-part) name is accepted as-is; a modern name must agree with the config.
  defp valid_tunnel_config?(name, params) do
    case String.split(name, "::") do
      [host_id, tunnel_index, _display, source_port, endpoint_host, endpoint_port] ->
        same?(host_id, params["sourceHostId"]) and
          same?(tunnel_index, params["tunnelIndex"]) and
          same?(source_port, params["sourcePort"]) and
          same?(endpoint_host, params["endpointHost"] || "") and
          same?(endpoint_port, params["endpointPort"])

      _ ->
        true
    end
  end

  # A JSON object or array equals no part of a name (and `to_string/1` would raise on it).
  defp same?(str, value) when is_binary(value) or is_number(value) or is_nil(value),
    do: str == to_string(value)

  defp same?(_str, _value), do: false

  # --- helpers --------------------------------------------------------------

  defp with_tunnel_name(conn, params, fun) do
    case params["tunnelName"] do
      name when is_binary(name) and name != "" -> fun.(name)
      _ -> error(conn, 400, "Tunnel name required")
    end
  end

  defp present?(v), do: is_binary(v) and String.trim(v) != ""

  defp error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})
end
