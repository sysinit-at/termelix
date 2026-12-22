defmodule TermelixWeb.EventController do
  @moduledoc """
  `GET /events` — the server-to-client push channel, and the piece that makes the whole agent
  loop possible from a browser.

  Everything before this was pull: the monitor polled, the terminal polled, and a state change
  reached a human only when their browser next happened to ask. "Dispatch a command, walk away,
  get told when it needs you" cannot be built on that at all — a client that has to ask cannot
  be told.

  ## Why SSE and not a WebSocket

  One direction, text, and it must survive an idle proxy. SSE is HTTP: it inherits the JWT
  cookie, the `:authenticated` pipeline and the reverse proxy's existing configuration, and it
  reconnects with `Last-Event-ID` without a line of client code. A WebSocket would need its own
  auth handshake and its own reconnect logic to deliver strictly less.

  ## Scoping

  Per user, with one deliberate exception. Every topic carrying *data* is per-user —
  `tmux:<user_id>` and `reachability:<user_id>` — so for those the subscription itself is the
  boundary and there is no filtering step in which a future subsystem could publish to the
  wrong topic and have it forwarded. `Termelix.Revocation.topic()` is the exception: it is
  node-wide and every user's revocations pass through it, so that one message is matched on
  `^user_id` in the receive below and carries nothing but a reason string. The invariant is
  therefore "data topics are per-user; the one node-wide topic is control and is filtered by
  user id" — not "everything subscribed to is already scoped".

  `Termelix.Metrics.Reachability` publishes transitions to a node-wide
  `reachability:transitions` topic as well as the per-user one. This stream subscribes to the
  per-user copy only; anything added here must keep it that way.

  ## What rides this channel

  `tmux_state` / `tmux_transition` from `Termelix.Tmux.Watcher`, and `host_status` /
  `host_status_transition` from `Termelix.Metrics.Reachability`. Host reachability is the
  state users glance at most, and until it moved here every open tab TCP-probed the whole
  fleet on its own 30-second timer to learn something the server already knew.

  ## Backfill

  A reconnect passes `Last-Event-ID` (or `?lastEventId=`), and the stream answers with a
  current snapshot of every host it can serve from cache before resuming live events. It is
  deliberately a SNAPSHOT rather than a replay of missed events: replay needs a durable buffer
  and gives the client a history it has to fold, while the client only ever wanted the current
  state. This costs the client nothing and cannot get out of step.

  ## Heartbeat

  A comment frame every `@heartbeat_ms`. Idle proxies close silent connections, and without it
  the failure mode is the worst kind: a stream that looks connected and delivers nothing.

  **The existing poll stays.** This is an addition, not a replacement: a client that never
  subscribes keeps working exactly as it did.
  """
  use TermelixWeb, :controller

  import TermelixWeb.ControllerHelpers, only: [auth_session_id: 1]

  require Logger

  alias Termelix.AgentInbox
  alias Termelix.Hosts
  alias Termelix.Metrics.Reachability
  alias Termelix.Tmux.Watcher
  alias Termelix.WebApproval

  # Also the liveness probe: blocked in `receive`, this process cannot be told the client went
  # away, so the failing `chunk/2` on the next heartbeat is how an abandoned stream is noticed
  # and its slot released. That makes the interval a detection window, not just proxy hygiene —
  # 25 s meant a user reloading their page five times inside it locked themselves out.
  @heartbeat_ms 15_000

  # Configurable because it is two things at once, and an operator may need to tune either: a
  # proxy in front with a short idle timeout needs it lower, and it is also how fast an
  # abandoned stream is reclaimed.
  defp heartbeat_ms, do: Application.get_env(:termelix, :sse_heartbeat_ms, @heartbeat_ms)

  # A stream is a held connection, so this is a real resource limit, not a rate limit. Past it a
  # client falls back to the poll it already has.
  @max_streams_per_user 8

  @doc """
  Open the stream. Does not return until the client disconnects or the user is revoked.
  """
  def stream(conn, params) do
    user_id = conn.assigns.current_user_id

    case claim_stream(user_id) do
      :ok ->
        try do
          run_stream(conn, user_id, params)
        after
          release_stream(user_id)
        end

      :error ->
        conn
        |> put_status(429)
        |> json(%{error: "Too many open event streams"})
    end
  end

  defp run_stream(conn, user_id, params) do
    Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(user_id))
    Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user_id))
    # The awaiting-input inbox: `agent_input_needed` / `agent_input_resolved`. A per-user data
    # topic, so the subscription itself is the boundary (see the moduledoc's scoping note).
    Phoenix.PubSub.subscribe(Termelix.PubSub, AgentInbox.topic(user_id))
    # Feature 4's out-of-band approvals: `approval_requested` / `approval_resolved`. Per-user data
    # topic, same boundary reasoning — and the owner is meant to see the code, so it rides here.
    Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(user_id))
    # Also the revocation topic. Without this the stream is the ONE thing `Termelix.Revocation`
    # cannot reach: sessions, tunnels and pooled connections all stop, and a held HTTP
    # connection keeps delivering this user's fleet state to whoever still has the socket.
    Phoenix.PubSub.subscribe(Termelix.PubSub, Termelix.Revocation.topic())

    conn =
      conn
      |> put_resp_header("content-type", "text/event-stream")
      |> put_resp_header("cache-control", "no-cache, no-store")
      # Proxies that buffer will hold every event until the connection closes, which is
      # indistinguishable from a broken stream. nginx honours this header.
      |> put_resp_header("x-accel-buffering", "no")
      # A stream is one response per connection — the client reconnects fresh when it ends —
      # so keep-alive buys nothing. What `close` buys is a prompt exit: when the loop below
      # returns during an endpoint drain, Bandit closes the socket and this process ends,
      # instead of idling in keep-alive until the drain timeout brutally kills it.
      |> put_resp_header("connection", "close")
      |> send_chunked(200)

    host_ids = user_id |> watchable_hosts() |> Enum.map(& &1.id)

    with {:ok, conn} <- send_event(conn, "ready", %{userId: user_id}),
         {:ok, conn} <- backfill(conn, user_id, last_event_id(conn, params)) do
      loop(conn, user_id, 0, host_ids)
    else
      {:error, _reason} -> conn
    end
  end

  # Start every watcher and the reachability prober the user has an interest in, then send what
  # each already knows. A subscriber arriving is exactly the "interest" that justifies the
  # server-side loops existing.
  defp backfill(conn, user_id, _last_event_id) do
    Reachability.ensure_started(user_id)
    # A subscriber arriving is the interest that starts the inbox consumer, exactly as it starts
    # the watchers and prober.
    AgentInbox.Consumer.ensure_started(user_id)

    with {:ok, conn} <- backfill_reachability(conn, user_id),
         {:ok, conn} <- backfill_inbox(conn, user_id),
         {:ok, conn} <- backfill_web_approvals(conn, user_id) do
      user_id
      |> watchable_hosts()
      |> Enum.reduce_while({:ok, conn}, fn host, {:ok, conn} ->
        Watcher.ensure_started(user_id, host.id)

        case Watcher.snapshot(user_id, host.id) do
          {:ok, snapshot} ->
            case send_event(conn, "tmux_state", encode_snapshot(host.id, snapshot)) do
              {:ok, conn} -> {:cont, {:ok, conn}}
              error -> {:halt, error}
            end

          :miss ->
            {:cont, {:ok, conn}}
        end
      end)
    end
  end

  # A SNAPSHOT of the currently-blocked panes, sent as `agent_input_needed`, so a client that
  # reconnects sees every item still waiting on it without a separate REST fetch — the same
  # snapshot-not-replay stance as the tmux state above.
  defp backfill_inbox(conn, user_id) do
    user_id
    |> AgentInbox.list_pending()
    |> Enum.reduce_while({:ok, conn}, fn item, {:ok, conn} ->
      case send_event(conn, "agent_input_needed", AgentInbox.to_event(item)) do
        {:ok, conn} -> {:cont, {:ok, conn}}
        error -> {:halt, error}
      end
    end)
  end

  # A SNAPSHOT of the currently-pending approvals, sent as `approval_requested`, so a reconnecting
  # owner sees every approval still waiting on them (with its code) without a separate REST fetch —
  # the same snapshot-not-replay stance as the tmux state and inbox above.
  defp backfill_web_approvals(conn, user_id) do
    user_id
    |> WebApproval.list_pending()
    |> Enum.reduce_while({:ok, conn}, fn view, {:ok, conn} ->
      case send_event(conn, "approval_requested", view) do
        {:ok, conn} -> {:cont, {:ok, conn}}
        error -> {:halt, error}
      end
    end)
  end

  # A cold prober has nothing to say yet; the client keeps the status it polled for and the
  # first tick arrives within the probe interval. Sending an empty map instead would tell the
  # sidebar every host is unknown, which is worse than saying nothing.
  defp backfill_reachability(conn, user_id) do
    case Reachability.snapshot(user_id) do
      {:ok, statuses, age_ms} ->
        send_event(conn, "host_status", encode_statuses(statuses, age_ms))

      :miss ->
        {:ok, conn}
    end
  end

  defp watchable_hosts(user_id) do
    user_id
    |> Hosts.list_for_user(decrypt: false)
    |> Enum.filter(&(&1.enableTmuxMonitor == true and &1.enableSsh != false))
  end

  defp loop(conn, user_id, event_id, host_ids) do
    receive do
      {:tmux_state, host_id, snapshot} ->
        continue(
          conn,
          user_id,
          event_id,
          host_ids,
          "tmux_state",
          encode_snapshot(host_id, snapshot)
        )

      {:tmux_transition, host_id, transition} ->
        continue(conn, user_id, event_id, host_ids, "tmux_transition", %{
          hostId: host_id,
          paneId: transition.pane_id,
          from: transition.from,
          to: transition.to
        })

      {:reachability_snapshot, ^user_id, statuses, observed_at} ->
        continue(
          conn,
          user_id,
          event_id,
          host_ids,
          "host_status",
          encode_statuses(statuses, now_ms() - observed_at)
        )

      {:reachability_transition, transition} ->
        continue(conn, user_id, event_id, host_ids, "host_status_transition", %{
          hostId: transition.host_id,
          hostName: transition.host_name,
          from: to_string(transition.from),
          to: to_string(transition.to)
        })

      {:agent_input_needed, payload} ->
        continue(conn, user_id, event_id, host_ids, "agent_input_needed", payload)

      {:agent_input_resolved, payload} ->
        continue(conn, user_id, event_id, host_ids, "agent_input_resolved", payload)

      {:approval_requested, view} ->
        continue(conn, user_id, event_id, host_ids, "approval_requested", view)

      {:approval_resolved, approval_id, decision} ->
        continue(conn, user_id, event_id, host_ids, "approval_resolved", %{
          approvalId: approval_id,
          decision: to_string(decision)
        })

      {:revoked, ^user_id, reason} ->
        # Access is gone; the stream must not outlive it. Everything else this user held was
        # already torn down by `Termelix.Revocation` — a held HTTP connection would be the one
        # survivor, and it is the one that keeps delivering their data.
        #
        # The frame is best-effort: revocation often races the client going away, and a strict
        # match here turned "the socket was already dead" — the ordinary case — into a
        # MatchError in the request process. Ending the stream is what matters; telling the
        # client why is a courtesy that cannot be owed to a socket that is gone.
        case send_event(conn, "revoked", %{reason: reason}) do
          {:ok, conn} -> conn
          {:error, _reason} -> conn
        end

      # One sign-in ended. The stream it opened ends with it, the streams of the user's other
      # sign-ins stay.
      {:session_revoked, ^user_id, sid} ->
        if sid == auth_session_id(conn) do
          case send_event(conn, "revoked", %{reason: :session_revoked}) do
            {:ok, conn} -> conn
            {:error, _reason} -> conn
          end
        else
          loop(conn, user_id, event_id, host_ids)
        end

      # The endpoint is draining. ThousandIsland's handler traps exits, so its supervisor's
      # shutdown arrives here as a message — and this process is blocked in the plug, inside
      # this very `receive`, so the handler's own loop never sees it. Left unmatched (or
      # swallowed by the catch-all below) the stream lives until the drain timeout brutally
      # kills it: 15 s per redeploy, measured, during which the node keeps serving. Ending the
      # response is the whole fix; the `connection: close` header above turns that into the
      # socket closing and this process exiting, which is what the supervisor is waiting for.
      {:EXIT, _pid, :shutdown} ->
        conn

      {:EXIT, _pid, {:shutdown, _}} ->
        conn

      _other ->
        loop(conn, user_id, event_id, host_ids)
    after
      heartbeat_ms() ->
        # Interest is refreshed HERE, not only when an event is forwarded.
        #
        # `touch` used to run only on the forwarding path, so a stream watching hosts whose
        # state happened not to change went 120 s without touching anything and its watchers
        # idle-stopped underneath it. The stream then kept heartbeating — looking perfectly
        # healthy — and delivered nothing until the client reconnected and re-ran backfill.
        # A quiet host is exactly the case where "still connected" must keep meaning "still
        # being observed".
        refresh_interest(user_id, host_ids)

        # A comment frame: valid SSE, ignored by every client, and the only thing that keeps an
        # idle proxy from closing a stream that is working perfectly well.
        case chunk(conn, ": heartbeat\n\n") do
          {:ok, conn} -> loop(conn, user_id, event_id, host_ids)
          {:error, _reason} -> conn
        end
    end
  end

  defp continue(conn, user_id, event_id, host_ids, type, payload) do
    # Keeps the watchers alive: an open stream IS the interest that justifies them.
    touch_all(user_id, payload)

    case send_event(conn, type, payload, event_id + 1) do
      {:ok, conn} -> loop(conn, user_id, event_id + 1, host_ids)
      {:error, _reason} -> conn
    end
  end

  defp refresh_interest(user_id, host_ids) do
    Reachability.touch(user_id)
    AgentInbox.Consumer.touch(user_id)
    Enum.each(host_ids, &Watcher.touch(user_id, &1))
  end

  defp touch_all(user_id, %{hostId: host_id}) when is_integer(host_id) do
    Reachability.touch(user_id)
    Watcher.touch(user_id, host_id)
  end

  defp touch_all(user_id, _payload), do: Reachability.touch(user_id)

  defp send_event(conn, type, payload, id \\ 0) do
    frame = "id: #{id}\nevent: #{type}\ndata: #{Jason.encode!(payload)}\n\n"
    chunk(conn, frame)
  rescue
    # An unencodable payload must not kill the stream — drop the event, keep the channel.
    error ->
      Logger.warning("SSE: dropping #{type}: #{Exception.message(error)}")
      {:ok, conn}
  end

  # Keys are host ids; JSON object keys must be strings, and the SPA already indexes its status
  # store by the same stringified id the `GET /status` map uses.
  defp encode_statuses(statuses, age_ms) do
    %{
      ageMs: max(age_ms, 0),
      statuses: Map.new(statuses, fn {host_id, status} -> {host_id, to_string(status)} end)
    }
  end

  defp now_ms, do: System.system_time(:millisecond)

  defp encode_snapshot(host_id, snapshot) do
    %{
      hostId: host_id,
      ageMs: Map.get(snapshot, :age_ms, 0),
      available: Map.get(snapshot, :available, false),
      unwatchable: Map.get(snapshot, :unwatchable),
      sessions: Map.get(snapshot, :sessions, [])
    }
  end

  defp last_event_id(conn, params) do
    case get_req_header(conn, "last-event-id") do
      [id | _] -> id
      [] -> params["lastEventId"]
    end
  end

  # --- stream accounting ------------------------------------------------------

  @counter_table :termelix_event_streams

  defp claim_stream(user_id) do
    ensure_counter_table()

    if :ets.update_counter(@counter_table, user_id, {2, 1}, {user_id, 0}) >
         @max_streams_per_user do
      :ets.update_counter(@counter_table, user_id, {2, -1}, {user_id, 0})
      :error
    else
      :ok
    end
  end

  defp release_stream(user_id) do
    ensure_counter_table()
    :ets.update_counter(@counter_table, user_id, {2, -1, 0, 0}, {user_id, 0})
    :ok
  rescue
    _ -> :ok
  end

  @doc false
  @spec ensure_counter_table() :: :ok
  def ensure_counter_table do
    case :ets.whereis(@counter_table) do
      :undefined ->
        :ets.new(
          @counter_table,
          [:named_table, :public, :set, {:write_concurrency, true}] ++
            Termelix.EtsOwner.heir_opt()
        )

        :ok

      _tid ->
        :ok
    end
  rescue
    # Another process created it between the `whereis` and here.
    ArgumentError -> :ok
  end
end
