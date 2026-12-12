defmodule TermelixWeb.SessionIdleTest do
  @moduledoc """
  The `session_idle_minutes` login rule and the activity it is measured against: every
  authenticated request and terminal input frame touch `lastActiveAt`, throttled to one write
  per `Termelix.Sessions.touch_interval_seconds/0`, and a session idle for longer than the
  limit is revoked on its next request with a 401 the SPA already treats as a sign-out.

  Time is never slept on: each test moves `lastActiveAt` into the past directly.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, RateLimiter, Repo, Settings}
  alias Termelix.Schema.Session
  alias TermelixWeb.TerminalSocket

  setup do
    RateLimiter.reset_all()
    {:ok, user, true} = Accounts.register_user("alice", "correct horse battery staple")
    {:ok, token, _ttl} = Accounts.issue_login_session(user, "web", "test", false)
    {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
    %{user: user, token: token, sid: sid}
  end

  describe "activity touch" do
    test "a request does not write lastActiveAt again within the interval", ctx do
      stamp = set_last_active(ctx.sid, -30)
      assert me(ctx.token).status == 200
      assert last_active(ctx.sid) == stamp
    end

    test "a request after the interval writes lastActiveAt", ctx do
      stamp = set_last_active(ctx.sid, -90)
      assert me(ctx.token).status == 200
      assert last_active(ctx.sid) > stamp
      assert seconds_ago(last_active(ctx.sid)) < 5
    end

    test "activity is recorded while the rule is off", ctx do
      set_last_active(ctx.sid, -10 * 86_400)
      assert me(ctx.token).status == 200
      assert seconds_ago(last_active(ctx.sid)) < 5
    end
  end

  describe "session_idle_minutes" do
    setup do
      Settings.put_value("session_idle_minutes", "15")
      :ok
    end

    test "a session active within the limit stays signed in", ctx do
      set_last_active(ctx.sid, -14 * 60)
      assert me(ctx.token).status == 200
    end

    test "an idle session is revoked and answered with SESSION_EXPIRED", ctx do
      ref = attach_revocation_probe()
      set_last_active(ctx.sid, -(15 + 2) * 60)

      conn = me(ctx.token)

      assert json_response(conn, 401) == %{
               "error" => "Session ended after inactivity",
               "code" => "SESSION_EXPIRED",
               "reason" => "idle"
             }

      assert Repo.get(Session, ctx.sid) == nil
      sid = ctx.sid
      assert_receive {^ref, %{auth_session_id: ^sid}}

      # Revoked, so the token stays dead after the clock question is gone.
      assert json_response(me(ctx.token), 401)["code"] == "SESSION_NOT_FOUND"
    end

    test "the throttle lag is allowed for, so a just-over-limit stamp still passes", ctx do
      set_last_active(ctx.sid, -(15 * 60 + 30))
      assert me(ctx.token).status == 200
    end

    test "API keys are not sessions and are not affected", ctx do
      {:ok, _key, plaintext} =
        Termelix.ApiKeys.create(ctx.user.id, %{"name" => "agent", "scopes" => ["tmux:read"]})

      set_last_active(ctx.sid, -(15 + 2) * 60)

      conn =
        build_conn()
        |> put_req_header("authorization", "Bearer " <> plaintext)
        |> get("/agent/hosts")

      assert conn.status == 200
    end
  end

  describe "terminal WebSocket input" do
    test "input counts as activity, throttled per socket", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      set_last_active(ctx.sid, -90)
      {:ok, state} = TerminalSocket.handle_in({frame("input"), [opcode: :text]}, state)
      assert seconds_ago(last_active(ctx.sid)) < 5

      # Inside the socket's own interval nothing is written, even with a stale row.
      stamp = set_last_active(ctx.sid, -90)
      {:ok, _state} = TerminalSocket.handle_in({frame("resize"), [opcode: :text]}, state)
      assert last_active(ctx.sid) == stamp
    end

    test "a ping keepalive does not count as activity", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})
      stamp = set_last_active(ctx.sid, -90)

      {:push, _pong, _state} = TerminalSocket.handle_in({frame("ping"), [opcode: :text]}, state)
      assert last_active(ctx.sid) == stamp
    end

    test "input on a session already past the idle limit does not revive it", ctx do
      Settings.put_value("session_idle_minutes", "15")
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      stamp = set_last_active(ctx.sid, -(15 + 2) * 60)
      {:ok, _state} = TerminalSocket.handle_in({frame("input"), [opcode: :text]}, state)
      assert last_active(ctx.sid) == stamp

      assert json_response(me(ctx.token), 401)["reason"] == "idle"
    end

    test "a typing user is not signed out by the idle rule", ctx do
      Settings.put_value("session_idle_minutes", "15")
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      set_last_active(ctx.sid, -14 * 60)
      {:ok, _state} = TerminalSocket.handle_in({frame("input"), [opcode: :text]}, state)

      assert me(ctx.token).status == 200
    end
  end

  # --- helpers --------------------------------------------------------------

  defp me(token) do
    build_conn() |> put_req_header("authorization", "Bearer " <> token) |> get("/users/me")
  end

  defp frame(type), do: Jason.encode!(%{type: type, data: %{input: "ls\r", cols: 80, rows: 24}})

  defp set_last_active(sid, offset_seconds) do
    stamp = DateTime.utc_now() |> DateTime.add(offset_seconds, :second) |> DateTime.to_iso8601()
    Repo.get!(Session, sid) |> Ecto.Changeset.change(lastActiveAt: stamp) |> Repo.update!()
    stamp
  end

  defp last_active(sid), do: Repo.get!(Session, sid).lastActiveAt

  defp seconds_ago(iso) do
    {:ok, at, _} = DateTime.from_iso8601(iso)
    DateTime.diff(DateTime.utc_now(), at, :second)
  end

  defp attach_revocation_probe do
    ref = make_ref()
    test_pid = self()
    id = "idle-test-#{inspect(ref)}"

    :telemetry.attach(
      id,
      [:termelix, :revocation, :session_swept],
      fn _event, _measurements, meta, _ -> send(test_pid, {ref, meta}) end,
      nil
    )

    on_exit(fn -> :telemetry.detach(id) end)
    ref
  end
end
