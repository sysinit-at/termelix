defmodule TermelixWeb.MetricsController do
  @moduledoc """
  Host reachability status — what powers the sidebar's per-host online/offline indicators.
  Callers live in `host-metrics-status-api.ts` (`getAllServerStatuses`, `getServerStatusById`).

  The `Authenticate` plug has run, so the owning user is `conn.assigns.current_user_id` — a
  body/route `userId` is never trusted. When the user's data key is locked we return the same
  `SESSION_EXPIRED` 401 the Node service did.

  ## These endpoints are a cache read, not a probe

  Status used to be a live `Metrics.ping_all/1` fan-out **per request**, so every open browser
  tab TCP-probed the whole fleet on its own timer and two tabs did the work twice. The loop
  belongs on the server: `Termelix.Metrics.Reachability` runs one prober per user and mirrors
  its last observation into ETS, which is what these actions read.

  The live probe remains as the cold-start fallback — a first request before the prober has
  ticked must answer with something true rather than an empty map — and asking for status is
  itself the interest that starts the prober. So the first poll after a redeploy behaves
  exactly as it always did, and every poll after that is a table read.

  A `lastChecked` that is minutes old would be a lie the SPA cannot detect, so the cached
  observation's own timestamp is what gets reported, never `now()`.

  The former Host Metrics dashboard (CPU/mem/disk collection, `/metrics/:id`, history, and
  the viewer lifecycle) was removed as low-value for the SRE/sysadmin audience; only the
  reachability status the online indicators need remains. `/refresh`, `/host-updated`, and
  `/host-deleted` stay as acknowledgement stubs the SPA fires after host mutations to nudge a
  status refresh.
  """
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers, only: [error: 3]

  alias Termelix.Crypto.UserKeyManager
  alias Termelix.Metrics
  alias Termelix.Metrics.Reachability

  # GET /status/:id
  def status(conn, %{"id" => id}) do
    user_id = conn.assigns.current_user_id

    if unlocked?(user_id) do
      Reachability.ensure_started(user_id)

      with {:ok, host_id} <- parse_id(id),
           {:ok, status, checked} <- host_status(host_id, user_id) do
        json(conn, %{status: to_string(status), lastChecked: checked})
      else
        {:error, :invalid_id} -> error(conn, 400, "Invalid host ID")
        {:error, :not_found} -> error(conn, 404, "Status not available")
      end
    else
      session_expired(conn)
    end
  end

  # GET /status
  def status_all(conn, _params) do
    user_id = conn.assigns.current_user_id

    if unlocked?(user_id) do
      # Asking for status IS the interest that keeps the prober alive — the same arrangement
      # the tmux monitor's poll uses. A user who never opens the `/events` stream still gets a
      # server-side loop for as long as they keep looking.
      Reachability.ensure_started(user_id)

      {statuses, checked} =
        case Reachability.snapshot(user_id) do
          {:ok, statuses, age_ms} -> {statuses, iso_at(now_ms() - age_ms)}
          :miss -> {Metrics.ping_all(user_id), now_iso()}
        end

      json(
        conn,
        Map.new(statuses, fn {id, status} ->
          {id, %{status: to_string(status), lastChecked: checked}}
        end)
      )
    else
      session_expired(conn)
    end
  end

  # POST /refresh, /host-updated, /host-deleted — poller notifications the SPA fires after
  # host mutations (fire-and-forget). Now that a prober owns the loop these are worth more
  # than an acknowledgement: a host that was just added or edited should be probed at once
  # rather than at the next 30-second tick, which is exactly what the SPA is asking for.
  def poller_ack(conn, _params) do
    Reachability.poll_now(conn.assigns.current_user_id)
    json(conn, %{success: true})
  end

  # --- helpers ----------------------------------------------------------------

  # Prefer the prober's observation; fall back to a live probe only when it has no answer for
  # this host yet. `Metrics.ping/2` is also what enforces ownership (it resolves the host
  # through the user-scoped reader), so a cache hit must still be for a host in the user's own
  # snapshot — which it is by construction, the prober only ever probes their hosts.
  defp host_status(host_id, user_id) do
    case Reachability.snapshot(user_id) do
      {:ok, %{^host_id => status}, age_ms} ->
        {:ok, status, iso_at(now_ms() - age_ms)}

      _no_cached_answer ->
        case Metrics.ping(host_id, user_id) do
          {:ok, status} -> {:ok, status, now_iso()}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  # The user's DEK must be unsealed to resolve their hosts. Mirrors Node's
  # `DataCrypto.getUserDataKey === null` gate.
  defp unlocked?(user_id), do: UserKeyManager.try_get_user_dek(user_id) != nil

  defp session_expired(conn) do
    conn
    |> put_status(401)
    |> json(%{error: "Session expired - please log in again", code: "SESSION_EXPIRED"})
  end

  # Node `validateHostId`: a positive integer.
  defp parse_id(id) when is_integer(id) and id > 0, do: {:ok, id}

  defp parse_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {n, ""} when n > 0 -> {:ok, n}
      _ -> {:error, :invalid_id}
    end
  end

  defp parse_id(_), do: {:error, :invalid_id}

  # Millisecond-precision ISO-8601, matching JS `new Date().toISOString()`.
  defp now_iso, do: DateTime.utc_now() |> DateTime.truncate(:millisecond) |> DateTime.to_iso8601()

  defp now_ms, do: System.system_time(:millisecond)

  defp iso_at(ms) do
    ms
    |> DateTime.from_unix!(:millisecond)
    |> DateTime.truncate(:millisecond)
    |> DateTime.to_iso8601()
  end
end
