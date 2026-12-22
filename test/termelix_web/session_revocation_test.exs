defmodule TermelixWeb.SessionRevocationTest do
  @moduledoc """
  A sign-in that ends takes the connections it opened with it, whichever way it ends: logout,
  "log out other devices", or an admin. The terminal WebSocket is part of that. It was
  authorized once, at the upgrade, so without these checks a signed-out browser that kept its
  socket could open a new shell on any host of the user.

  The WebSock callbacks are invoked directly, as in `TermelixWeb.TerminalSocketTest`.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, RateLimiter}
  alias TermelixWeb.TerminalSocket

  @password "correct horse battery staple"

  setup do
    RateLimiter.reset_all()
    {:ok, user, true} = Accounts.register_user("alice", @password)
    {token, sid} = sign_in(user)
    {other_token, other_sid} = sign_in(user)
    %{user: user, token: token, sid: sid, other_token: other_token, other_sid: other_sid}
  end

  describe "the terminal sessions of a sign-in" do
    test "logout stops the ones it opened and spares another device's", ctx do
      mine = watched_session(ctx.user.id, ctx.sid)
      theirs = watched_session(ctx.user.id, ctx.other_sid)

      assert ctx.token |> authed() |> post("/users/logout") |> json_response(200)

      assert_stopped(mine)
      refute_received {:DOWN, _ref, :process, ^theirs, _reason}
    end

    test "logging out the other devices stops theirs and spares the current one", ctx do
      mine = watched_session(ctx.user.id, ctx.sid)
      theirs = watched_session(ctx.user.id, ctx.other_sid)

      assert %{"count" => 1} =
               ctx.token
               |> authed()
               |> post("/users/sessions/revoke-all", %{exceptCurrent: true})
               |> json_response(200)

      assert_stopped(theirs)
      refute_received {:DOWN, _ref, :process, ^mine, _reason}
    end
  end

  describe "the terminal WebSocket" do
    test "closes when its own sign-in is revoked", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      assert ctx.other_token |> authed() |> delete("/users/sessions/#{ctx.sid}")

      assert {:stop, :normal, {1008, _reason}, _state} = deliver_revocation(state)
    end

    test "stays open when another sign-in of the user is revoked", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      assert ctx.token |> authed() |> delete("/users/sessions/#{ctx.other_sid}")

      assert {:ok, ^state} = deliver_revocation(state)
    end

    test "closes when the whole account is revoked", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})

      Termelix.Revocation.revoke_user(ctx.user.id, :test)

      assert {:stop, :normal, {1008, _reason}, _state} = deliver_revocation(state)
    end

    # The row is what decides, so a frame that arrives before the broadcast is refused too.
    test "opens nothing once the row is gone", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})
      Accounts.revoke_session(ctx.sid)

      # A host given in the frame itself, which has no row and no owner to check.
      ad_hoc = %{ip: "127.0.0.1", port: 1, username: "x", password: "x"}

      for frame <- [
            %{type: "connectToHost", data: %{hostConfig: ad_hoc}},
            %{type: "attachSession", data: %{sessionId: "any"}},
            %{type: "resumeBinding", data: %{hostId: 1}}
          ] do
        assert {:stop, :normal, {1008, _reason}, _state} =
                 TerminalSocket.handle_in({Jason.encode!(frame), [opcode: :text]}, state),
               "#{frame.type} was accepted on a revoked sign-in"
      end
    end

    test "a live sign-in still reaches the connect path", ctx do
      {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: ctx.sid})
      frame = Jason.encode!(%{type: "connectToHost", data: %{hostConfig: %{}}})

      assert {:push, {:text, reply}, _state} =
               TerminalSocket.handle_in({frame, [opcode: :text]}, state)

      assert Jason.decode!(reply)["message"] == "Missing host configuration"
    end
  end

  # --- helpers --------------------------------------------------------------

  defp sign_in(user) do
    {:ok, token, _ttl} = Accounts.issue_login_session(user, "web", "test", false)
    {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
    {token, sid}
  end

  defp authed(token),
    do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  # `TerminalSocket.init/1` subscribed this process, so the broadcast arrives here.
  defp deliver_revocation(state) do
    receive do
      {kind, _user_id, _detail} = message when kind in [:revoked, :session_revoked] ->
        TerminalSocket.handle_info(message, state)
    after
      2_000 -> flunk("no revocation reached the socket")
    end
  end

  # A registry entry like a real terminal session's, held by a process `Session.stop/1` can stop.
  defp watched_session(user_id, auth_session_id) do
    pid =
      start_supervised!(
        {Agent,
         fn ->
           {:ok, _} =
             Registry.register(Termelix.Terminal.Registry, Termelix.Id.generate(), %{
               user_id: user_id,
               host_id: 1,
               host_name: "h",
               auth_session_id: auth_session_id,
               created_at: System.system_time(:millisecond),
               ready: true,
               last_detached_at: nil
             })
         end},
        id: auth_session_id,
        restart: :temporary
      )

    Process.monitor(pid)
    pid
  end

  defp assert_stopped(pid), do: assert_receive({:DOWN, _ref, :process, ^pid, _reason}, 5_000)
end
