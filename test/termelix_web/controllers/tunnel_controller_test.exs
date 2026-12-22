defmodule TermelixWeb.TunnelControllerTest do
  @moduledoc """
  `GET /ssh/tunnel/status/stream` over a REAL socket, for the same reason
  `TermelixWeb.EventControllerTest` does it: `Plug.Test`'s adapter only accumulates chunks into
  state the caller reads when the conn returns, and for a held stream that never happens. The
  three properties this suite exists for — that a revoked user's stream ends, that the ninth
  concurrent one is refused, and that another tenant's tunnel event does NOT wake this one — are
  all invisible from a `ConnCase` conn.

  The tunnel processes themselves are not needed here (`test/termelix/tunnels/tunnel_test.exs`
  drives the real `:ssh` ones): a stream reads `Termelix.Tunnels.statuses_for_user/1` straight
  out of the Registry, so a registered stand-in entry plus a broadcast reproduces exactly what
  the stream sees, without a 15s connect in the way.
  """
  use Termelix.DataCase, async: false

  alias Termelix.Accounts
  alias Termelix.Tunnels

  @moduletag :sse

  setup_all do
    # `config/test.exs` runs the endpoint with `server: false`. Same plug, second listener on a
    # random port — no global state touched (see `EventControllerTest`).
    {:ok, server} =
      Bandit.start_link(plug: TermelixWeb.Endpoint, scheme: :http, ip: {127, 0, 0, 1}, port: 0)

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)

    # Blocked in `receive`, the handler is never told the client went away: the failing write on
    # the next heartbeat is the only thing that frees the stream's slot. 200ms keeps teardown
    # fast and makes that reclaim observable inside a test's patience.
    Application.put_env(:termelix, :sse_heartbeat_ms, 200)

    on_exit(fn ->
      # Kill, not stop: ThousandIsland's graceful shutdown waits for in-flight connections, and
      # a stream is in-flight by design.
      if Process.alive?(server), do: Process.exit(server, :kill)
      Application.delete_env(:termelix, :sse_heartbeat_ms)
    end)

    %{port: port}
  end

  setup %{port: port} do
    # No sandbox call: `Termelix.DataCase` already starts a SHARED owner for a non-async module,
    # which is what lets the Bandit connection processes see this transaction.
    username = "tun-sse-#{System.unique_integer([:positive])}"
    {:ok, user, _} = Accounts.register_user(username, "password-123-abc")
    %{user: user, token: login(port, username, "password-123-abc"), port: port}
  end

  test "unauthenticated is refused", %{port: port} do
    {:ok, socket} = connect(port, nil)
    assert read_until(socket, ~r/HTTP\/1.1 (401|403)/, 5_000)
    :gen_tcp.close(socket)
  end

  test "the stream opens with the frame shape `subscribeTunnelStatuses` parses", ctx do
    {:ok, socket} = connect(ctx.port, ctx.token)

    assert head = read_until(socket, ~r/event: statuses/, 5_000)
    assert head =~ "HTTP/1.1 200"
    assert head =~ "text/event-stream"
    # nginx would otherwise hold every frame until close — indistinguishable from a dead stream.
    assert head =~ "x-accel-buffering: no"
    # The SPA does `addEventListener("statuses", ...)` and `JSON.parse`s the data line; an empty
    # fleet is an empty object, not an omitted frame.
    assert head =~ "data: {}"

    :gen_tcp.close(socket)
  end

  test "the caller's own tunnel event re-sends the snapshot, shape unchanged", ctx do
    name = "own-#{System.unique_integer([:positive])}::0::x::1::y::2"
    fake_tunnel(ctx.user.id, name, %{connected: true, status: "connected"})

    {:ok, socket} = connect(ctx.port, ctx.token)
    assert seen = read_until(socket, ~r/event: statuses/, 5_000)

    Tunnels.broadcast_status(ctx.user.id, name, :connected)

    assert frame = read_until(socket, ~r/event: statuses[\s\S]*event: statuses/, 5_000, seen)
    assert frame =~ ~s("#{name}")
    assert frame =~ ~s("status":"connected")
    assert frame =~ ~s("connected":true)

    :gen_tcp.close(socket)
  end

  test "another user's tunnel event does not wake this stream", ctx do
    {:ok, other, _} =
      Accounts.register_user("tun-o-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, socket} = connect(ctx.port, ctx.token)
    assert seen = read_until(socket, ~r/event: statuses/, 5_000)

    # Pre-fix this landed on the global topic every stream was subscribed to, and each of them
    # re-queried the Registry and re-sent its own full snapshot — byte-identical to the one the
    # client already had, once per event per stream.
    Tunnels.broadcast_status(other.id, "theirs::0::x::1::y::2", :connected)
    Tunnels.disconnect(other.id, "theirs::0::x::1::y::2")

    refute read_until(socket, ~r/event: statuses[\s\S]*event: statuses/, 800, seen),
           "a foreign tunnel event recomputed and re-sent this user's snapshot"

    :gen_tcp.close(socket)
  end

  test "another user's revocation neither ends nor wakes this stream", ctx do
    {:ok, other, _} =
      Accounts.register_user("tun-r-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, socket} = connect(ctx.port, ctx.token)
    assert seen = read_until(socket, ~r/event: statuses/, 5_000)

    # The revocation topic is node-wide: subscribing to it must not turn every other user's
    # revocation into a resend, and must certainly not close this connection.
    Termelix.Revocation.revoke_user(other.id, :test)

    refute read_until(socket, ~r/event: (statuses[\s\S]*event: statuses|revoked)/, 800, seen)
    # Still alive: the keepalive proves the loop kept running rather than merely staying silent.
    assert read_until(socket, ~r/: keepalive/, 2_000, seen)

    :gen_tcp.close(socket)
  end

  test "revocation ends the stream — a held connection must not outlive the access", ctx do
    {:ok, socket} = connect(ctx.port, ctx.token)
    assert seen = read_until(socket, ~r/event: statuses/, 5_000)

    Termelix.Revocation.revoke_user(ctx.user.id, :test)

    assert seen = read_until(socket, ~r/event: revoked/, 5_000, seen)

    # The RESPONSE must end, which under HTTP/1.1 chunked encoding is the zero-length chunk —
    # not a TCP close, which Bandit correctly keeps open for keep-alive.
    assert read_until(socket, ~r/\r\n0\r\n\r\n/, 5_000, seen), "the stream never terminated"
    :gen_tcp.close(socket)
  end

  test "ending one sign-in closes the stream it opened and no other", ctx do
    other_token = login(ctx.port, ctx.user.username, "password-123-abc")
    {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(ctx.token)

    {:ok, mine} = connect(ctx.port, ctx.token)
    assert seen = read_until(mine, ~r/event: statuses/, 5_000)
    {:ok, other} = connect(ctx.port, other_token)
    assert other_seen = read_until(other, ~r/event: statuses/, 5_000)

    Accounts.revoke_session(sid)
    Termelix.Revocation.revoke_session(ctx.user.id, sid)

    assert read_until(mine, ~r/event: revoked[\s\S]*\r\n0\r\n\r\n/, 5_000, seen)
    refute read_until(other, ~r/event: revoked/, 800, other_seen)

    :gen_tcp.close(mine)
    :gen_tcp.close(other)
  end

  test "the ninth concurrent stream is refused, and a released slot is reusable", ctx do
    # A stream pins a Bandit process and a PubSub subscription for as long as the client likes;
    # uncapped, one looping tab is a node-wide leak. Past the cap the SPA still has its poll.
    sockets =
      for _ <- 1..8 do
        {:ok, socket} = connect(ctx.port, ctx.token)
        assert read_until(socket, ~r/event: statuses/, 5_000)
        socket
      end

    {:ok, ninth} = connect(ctx.port, ctx.token)
    assert refusal = read_until(ninth, ~r/HTTP\/1.1 429/, 5_000)
    assert refusal =~ "Too many open tunnel status streams"
    :gen_tcp.close(ninth)

    # The refusal must not have consumed a slot either: closing exactly one of the eight has to
    # be enough to get back in. Retried against a deadline rather than slept past, because the
    # slot comes back only when the abandoned stream's next heartbeat write fails.
    [released | held] = sockets
    :gen_tcp.close(released)

    assert eventually(5_000, fn ->
             {:ok, socket} = connect(ctx.port, ctx.token)
             got = read_until(socket, ~r/event: statuses/, 400)
             :gen_tcp.close(socket)
             got != nil
           end),
           "the slot was never released"

    Enum.each(held, &:gen_tcp.close/1)
  end

  test "an endpoint drain ends the stream promptly, not at the drain timeout", ctx do
    # The listener from `setup_all` is shared by every test here, so this one drains a listener
    # of its own — same plug, same code path, same defaults.
    {:ok, server} =
      Bandit.start_link(plug: TermelixWeb.Endpoint, scheme: :http, ip: {127, 0, 0, 1}, port: 0)

    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    on_exit(fn -> if Process.alive?(server), do: Process.exit(server, :kill) end)

    {:ok, socket} = connect(port, ctx.token)
    assert read_until(socket, ~r/event: statuses/, 5_000)

    # `ThousandIsland.stop/2` is the path a SIGTERM takes: acceptors first, then every connection
    # is told to shut down and given `connection_wait` before it is killed. That wait was the
    # pre-fix cost of every redeploy: a stream blocked in `receive` never saw the shutdown
    # message, so it was killed at the deadline — 15 s during which the node kept serving.
    started = System.monotonic_time(:millisecond)
    drain = Task.async(fn -> ThousandIsland.stop(server, 15_000) end)

    assert stream_ended?(socket, 3_000), "the stream outlived the drain"
    assert System.monotonic_time(:millisecond) - started < 3_000
    Task.await(drain, 20_000)
    :gen_tcp.close(socket)
  end

  # --- helpers ---------------------------------------------------------------

  # A Registry entry shaped exactly like a live `Termelix.Tunnels.Tunnel`'s, owned by a process
  # that does nothing but stay alive (the Registry unregisters on its death).
  defp fake_tunnel(user_id, name, status) do
    test = self()

    pid =
      spawn(fn ->
        {:ok, _} =
          Registry.register(Termelix.Tunnels.Registry, {user_id, name}, %{
            user_id: user_id,
            host_id: nil,
            status: status
          })

        send(test, :registered)

        receive do
          :stop -> :ok
        end
      end)

    assert_receive :registered, 1_000
    on_exit(fn -> if Process.alive?(pid), do: Process.exit(pid, :kill) end)
    pid
  end

  defp eventually(timeout, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_eventually(deadline, fun)
  end

  defp do_eventually(deadline, fun) do
    cond do
      fun.() -> true
      System.monotonic_time(:millisecond) >= deadline -> false
      true -> do_eventually(deadline, fun)
    end
  end

  defp login(port, username, password) do
    body = Jason.encode!(%{username: username, password: password})

    request =
      "POST /users/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n" <>
        "Content-Length: #{byte_size(body)}\r\nConnection: close\r\n\r\n" <> body

    {:ok, socket} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 5_000)
    :ok = :gen_tcp.send(socket, request)
    response = read_all(socket, 5_000)
    :gen_tcp.close(socket)

    [_, token] = Regex.run(~r/jwt=([^;]+);/, response)
    token
  end

  # No `Accept: text/event-stream` — deliberately, and it is not cosmetic. This route sits on the
  # router's `:api` pipeline (`plug :accepts, ["json"]`), which answers that header with a 406
  # before the controller runs; the `:sse` pipeline next to it exists precisely because a
  # browser's `new EventSource(...)` sends exactly that. Moving the route is the integrator's
  # (router.ex is not editable from this slice), so these tests omit the header rather than
  # assert either side of a bug they cannot fix — see the note returned with this change.
  defp connect(port, token) do
    {:ok, socket} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 5_000)
    auth = if token, do: "Authorization: Bearer #{token}\r\n", else: ""

    request =
      "GET /ssh/tunnel/status/stream HTTP/1.1\r\nHost: 127.0.0.1\r\n" <> auth <> "\r\n"

    :ok = :gen_tcp.send(socket, request)
    {:ok, socket}
  end

  # Read until `pattern` matches everything seen so far, or the deadline passes. Returns the
  # WHOLE accumulated buffer on a match and `nil` on timeout, so a `refute` reads naturally. The
  # buffer is threaded between calls on purpose: the terminating chunk routinely arrives in the
  # same TCP segment as the last event, and a second assertion would otherwise wait forever for
  # bytes the first one discarded.
  defp read_until(socket, pattern, timeout, acc \\ "") do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_read_until(socket, pattern, deadline, acc)
  end

  defp do_read_until(socket, pattern, deadline, acc) do
    remaining = deadline - System.monotonic_time(:millisecond)

    cond do
      Regex.match?(pattern, acc) ->
        acc

      remaining <= 0 ->
        nil

      true ->
        case :gen_tcp.recv(socket, 0, min(remaining, 250)) do
          {:ok, data} -> do_read_until(socket, pattern, deadline, acc <> data)
          {:error, :timeout} -> do_read_until(socket, pattern, deadline, acc)
          {:error, _closed} -> if Regex.match?(pattern, acc), do: acc, else: nil
        end
    end
  end

  defp read_all(socket, timeout, acc \\ "") do
    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, data} -> read_all(socket, timeout, acc <> data)
      {:error, _} -> acc
    end
  end

  # The terminating chunk or a plain close — either ends the client's stream.
  defp stream_ended?(socket, timeout, acc \\ "") do
    deadline = System.monotonic_time(:millisecond) + timeout

    case :gen_tcp.recv(socket, 0, max(timeout, 1)) do
      {:ok, data} ->
        acc = acc <> data

        cond do
          acc =~ ~r/\r\n0\r\n\r\n/ -> true
          System.monotonic_time(:millisecond) >= deadline -> false
          true -> stream_ended?(socket, deadline - System.monotonic_time(:millisecond), acc)
        end

      {:error, :closed} ->
        true

      {:error, _} ->
        false
    end
  end
end
