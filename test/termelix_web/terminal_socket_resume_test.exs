defmodule TermelixWeb.TerminalSocketResumeTest do
  @moduledoc """
  `resumeBinding` checks with an SSH exec that the tmux session still exists before it opens a
  shell. That exec ran inside the socket process, so on a slow or dead host the socket answered
  nothing, `ping` included, for up to the whole exec budget (about 105 s).

  The fake sshd below holds every exec until the test releases it (or 5 s pass), and answers
  with a non-zero exit, which `Tmux.session_exists?/2` reads as "no such session". So the probe
  never needs a real tmux, and the resume ends in the "no longer running" error frame.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts}
  alias Termelix.Terminal.Bindings
  alias TermelixWeb.TerminalSocket

  setup do
    {:ok, _} = Application.ensure_all_started(:ssh)
    test_pid = self()
    dir = Path.join(System.tmp_dir!(), "termelix_resume_#{System.unique_integer([:positive])}")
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

    exec = fn _command ->
      send(test_pid, {:exec_blocked, self()})

      receive do
        :release -> :ok
      after
        5_000 -> :ok
      end

      {:error, "no such session"}
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, exec}
      )

    port = daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port)

    on_exit(fn ->
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    {:ok, user, _} =
      Accounts.register_user("resume-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "slow-probe",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        connectionType: "ssh"
      })

    {:ok, _binding} = Bindings.upsert(user.id, host.id, "termelix-gone")
    {:ok, state} = TerminalSocket.init(%{user_id: user.id})
    %{user: user, host: host, state: state}
  end

  defp send_frame(state, frame),
    do: TerminalSocket.handle_in({Jason.encode!(frame), [opcode: :text]}, state)

  defp resume(host),
    do: %{
      type: "resumeBinding",
      data: %{hostId: host.id, tmuxSession: "termelix-gone", cols: 80, rows: 24}
    }

  test "resume returns at once while its probe is stuck, and ping still answers", ctx do
    {elapsed_us, result} = :timer.tc(fn -> send_frame(ctx.state, resume(ctx.host)) end)

    assert {:ok, pending} = result,
           "resumeBinding answered #{inspect(result)} after #{div(elapsed_us, 1000)} ms"

    assert elapsed_us < 1_000_000, "resumeBinding took #{div(elapsed_us, 1000)} ms"
    assert_receive {:exec_blocked, exec_pid}, 10_000

    # The socket keeps the host id, never the decrypted host (password, key) while it waits.
    refute inspect(pending, limit: :infinity) =~ "secret"
    assert pending.pending_resume.host_id == ctx.host.id

    assert {:push, {:text, pong}, pending} = send_frame(pending, %{type: "ping"})
    assert %{"type" => "pong"} = Jason.decode!(pong)

    send(exec_pid, :release)
    ref = pending.pending_resume.ref
    assert_receive {^ref, {:ok, false}} = reply, 10_000

    assert {:push, {:text, error}, done} = TerminalSocket.handle_info(reply, pending)
    assert Jason.decode!(error)["message"] =~ "no longer running"
    refute Map.has_key?(done, :pending_resume)
    # The host said the session is gone, so the binding goes, as before.
    refute Bindings.get(ctx.user.id, ctx.host.id, "termelix-gone")
  end

  test "a newer request supersedes the waiting resume", ctx do
    {:ok, pending} = send_frame(ctx.state, resume(ctx.host))
    assert_receive {:exec_blocked, exec_pid}, 10_000
    ref = pending.pending_resume.ref

    assert {:push, _frames, moved_on} =
             send_frame(pending, %{type: "attachSession", data: %{sessionId: "nope"}})

    refute Map.has_key?(moved_on, :pending_resume)

    # The late answer is ignored and touches nothing.
    send(exec_pid, :release)
    send(self(), {ref, {:ok, false}})
    assert_receive {^ref, _} = late
    assert {:ok, ^moved_on} = TerminalSocket.handle_info(late, moved_on)
    assert Bindings.get(ctx.user.id, ctx.host.id, "termelix-gone")
  end
end
