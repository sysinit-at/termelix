defmodule TermelixWeb.TerminalSocketStepUpTest do
  @moduledoc """
  The terminal socket's door of the human connect policy. `connectToHost` and `resumeBinding`
  are gated before anything dials, `attachSession` and `listSessions` are not, the
  `stepUpRequired` frame goes only to a client that advertised it, and a grace earned by this
  auth session opens the host.

  The WebSock callbacks are invoked directly, as in `TermelixWeb.TerminalSocketTest`. A blocked
  open never dials, so only the tests that must connect use the in-VM SSH daemon.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts, Repo, Settings, StepUp}
  alias Termelix.Schema.Session
  alias Termelix.Terminal.SessionManager
  alias TermelixWeb.TerminalSocket

  setup do
    StepUp.reset_all()
    {:ok, _} = Application.ensure_all_started(:ssh)

    dir = Path.join(System.tmp_dir!(), "termelix_stepup_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    {_, 0} =
      System.cmd("ssh-keygen", [
        "-t",
        "ed25519",
        "-f",
        Path.join(dir, "ssh_host_ed25519_key"),
        "-N",
        "",
        "-q"
      ])

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        shell: fn _user, _peer -> spawn(fn -> idle() end) end
      )

    {:ok, info} = :ssh.daemon_info(daemon)
    port = if is_map(info), do: info.port, else: :proplists.get_value(:port, info)

    on_exit(fn ->
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    {:ok, user, _} = Accounts.register_user("su-term", "password-123-abc")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "guarded",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        connectionType: "ssh",
        enableTmuxShell: false,
        requireWebApproval: true
      })

    # The sign-ins the tests connect as. The socket checks the row before it opens a shell.
    now = DateTime.utc_now()

    for sid <- ["s1", "laptop", "stolen", "phone"] do
      Repo.insert!(%Session{
        id: sid,
        userId: user.id,
        jwtToken: "",
        deviceType: "web",
        deviceInfo: "test",
        createdAt: DateTime.to_iso8601(now),
        expiresAt: now |> DateTime.add(3600, :second) |> DateTime.to_iso8601(),
        lastActiveAt: DateTime.to_iso8601(now)
      })
    end

    Settings.put_value("human_step_up_enabled", "true")
    %{user: user, host: host}
  end

  test "connectToHost on a guarded host answers stepUpRequired and opens nothing", ctx do
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    {:push, [{:text, reply}], state} = send_frame(state, connect(ctx.host, ["stepUpRequired"]))

    assert Jason.decode!(reply) == %{
             "type" => "stepUpRequired",
             "hostId" => ctx.host.id,
             "method" => "password"
           }

    assert state.session == nil
    assert SessionManager.list_user_sessions(ctx.user.id) == []
  end

  test "a client that did not advertise the frame gets a readable error instead", ctx do
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    {:push, [{:text, reply}], _state} = send_frame(state, connect(ctx.host, []))

    assert %{"type" => "error", "message" => message} = Jason.decode!(reply)
    assert message =~ "second check"
  end

  test "resumeBinding is gated like connectToHost", ctx do
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    resume =
      %{
        type: "resumeBinding",
        data: %{
          hostId: ctx.host.id,
          tmuxSession: "termelix-x",
          cols: 80,
          rows: 24,
          supports: ["stepUpRequired"]
        }
      }

    {:push, [{:text, reply}], _state} = send_frame(state, resume)
    assert %{"type" => "stepUpRequired"} = Jason.decode!(reply)
  end

  test "listSessions is never gated", ctx do
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    {:push, {:text, reply}, _} = send_frame(state, %{type: "listSessions"})
    assert %{"type" => "sessionList"} = Jason.decode!(reply)
  end

  test "a grace opens the host, and attachSession later needs none", ctx do
    StepUp.grant(ctx.user.id, "s1", ctx.host.id, 60_000)
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    {:push, frames, state} = send_frame(state, connect(ctx.host, ["stepUpRequired"]))
    assert text(frames) =~ ~s("type":"sessionCreated")
    session_id = state.session_id

    # The grace is gone; a reconnecting socket re-binds to the session it already opened.
    StepUp.reset_all()
    {:ok, state2} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "s1"})

    attach = %{type: "attachSession", data: %{sessionId: session_id, cols: 80, rows: 24}}
    {:push, frames2, state2} = send_frame(state2, attach)
    assert text(frames2) =~ ~s("type":"sessionAttached")

    # But a NEW open on the same socket is gated again.
    {:push, [{:text, reply}], _} = send_frame(state2, connect(ctx.host, ["stepUpRequired"]))
    assert %{"type" => "stepUpRequired"} = Jason.decode!(reply)

    send_frame(state2, %{type: "disconnect"})
  end

  # `attachSession` looked the session up by user. A second login of the same user (a stolen
  # cookie is one) read the id from `listSessions`, took the session over, and got its
  # scrollback and its keyboard.
  test "attachSession from another auth session is gated, and takes nothing over", ctx do
    StepUp.grant(ctx.user.id, "laptop", ctx.host.id, 60_000)
    {:ok, owner} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "laptop"})
    {:push, frames, owner} = send_frame(owner, connect(ctx.host, ["stepUpRequired"]))
    assert text(frames) =~ ~s("type":"sessionCreated")

    {:ok, other} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "stolen"})

    attach = %{
      type: "attachSession",
      data: %{sessionId: owner.session_id, cols: 80, rows: 24, supports: ["stepUpRequired"]}
    }

    {:push, [{:text, reply}], other} = send_frame(other, attach)

    assert Jason.decode!(reply) == %{
             "type" => "stepUpRequired",
             "hostId" => ctx.host.id,
             "method" => "password"
           }

    assert other.session == nil

    # With a grace of its own, the second auth session attaches.
    StepUp.grant(ctx.user.id, "stolen", ctx.host.id, 60_000)
    {:push, frames2, _other} = send_frame(other, attach)
    assert text(frames2) =~ ~s("type":"sessionAttached")

    send_frame(owner, %{type: "disconnect"})
  end

  # A deleted host leaves its terminal session alive. The attach gate then found no host row,
  # and the policy allows "no host" because that is what an ad-hoc connect looks like. The
  # second sign-in got the scrollback and the keyboard of a host that was protected.
  test "attachSession from another auth session is refused when the host row is gone", ctx do
    StepUp.grant(ctx.user.id, "laptop", ctx.host.id, 60_000)
    {:ok, owner} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "laptop"})
    {:push, frames, owner} = send_frame(owner, connect(ctx.host, ["stepUpRequired"]))
    assert text(frames) =~ ~s("type":"sessionCreated")

    {:ok, _} = Termelix.Hosts.delete_host(ctx.user.id, ctx.host.id)

    {:ok, other} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "stolen"})

    attach = %{
      type: "attachSession",
      data: %{sessionId: owner.session_id, cols: 80, rows: 24, supports: ["stepUpRequired"]}
    }

    {:push, [{:text, reply}], other} = send_frame(other, attach)
    assert %{"type" => "error"} = Jason.decode!(reply)
    assert other.session == nil

    # The sign-in that opened the session still attaches.
    {:ok, again} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "laptop"})
    {:push, frames2, _again} = send_frame(again, attach)
    assert text(frames2) =~ ~s("type":"sessionAttached")

    send_frame(owner, %{type: "disconnect"})
  end

  test "with step-up off, another auth session of the user attaches as before", ctx do
    Settings.put_value("human_step_up_enabled", "false")
    {:ok, first} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "laptop"})
    {:push, frames, first} = send_frame(first, connect(ctx.host, []))
    assert text(frames) =~ ~s("type":"sessionCreated")

    {:ok, second} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "phone"})
    attach = %{type: "attachSession", data: %{sessionId: first.session_id, cols: 80, rows: 24}}
    {:push, frames2, second} = send_frame(second, attach)
    assert text(frames2) =~ ~s("type":"sessionAttached")

    send_frame(second, %{type: "disconnect"})
  end

  test "a grace of another auth session does not open the host", ctx do
    StepUp.grant(ctx.user.id, "laptop", ctx.host.id, 60_000)
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id, auth_session_id: "stolen"})

    {:push, [{:text, reply}], _} = send_frame(state, connect(ctx.host, ["stepUpRequired"]))
    assert %{"type" => "stepUpRequired"} = Jason.decode!(reply)
  end

  test "the server advertises stepUpRequired on sessionExpired", ctx do
    {:ok, state} = TerminalSocket.init(%{user_id: ctx.user.id})

    attach = %{type: "attachSession", data: %{sessionId: "gone"}}
    {:push, {:text, reply}, _} = send_frame(state, attach)
    assert "stepUpRequired" in Jason.decode!(reply)["serverSupports"]
  end

  defp connect(host, supports) do
    %{
      type: "connectToHost",
      data: %{cols: 80, rows: 24, hostConfig: %{id: host.id}, supports: supports}
    }
  end

  defp send_frame(state, map),
    do: TerminalSocket.handle_in({Jason.encode!(map), [opcode: :text]}, state)

  defp text(frames),
    do: frames |> List.wrap() |> Enum.map_join("\n", fn {:text, t} -> t end)

  defp idle do
    receive do
      _ -> idle()
    end
  end
end
