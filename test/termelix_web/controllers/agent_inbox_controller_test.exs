defmodule TermelixWeb.AgentInboxControllerTest do
  @moduledoc """
  The human door onto the awaiting-input inbox — the SPA's list/answer/acknowledge/dismiss.

  The deterministic answer logic is exercised in depth in `Termelix.AgentInboxTest`; here the
  concern is the door itself: authentication, that a mutation reaches the shared core, and that
  the 409 / 404 statuses come through the same table the agent door uses.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, AgentInbox, Hosts}
  alias Termelix.Tmux.Watcher

  setup do
    {:ok, user, _} = Accounts.register_user("hinbox-#{unique()}", "password-123-abc")

    {port, daemon, sink, capture} = recording_tmux_host()
    on_exit(fn -> :ssh.stop_daemon(daemon) end)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "inbox-host",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    on_exit(fn -> Watcher.stop(user.id, host.id) end)
    %{user: user, host: host, sink: sink, capture: capture}
  end

  defp unique, do: System.unique_integer([:positive])

  defp seed(ctx) do
    {:ok, item, :created} =
      AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{
        prompt_text: "Choose an option",
        options: [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
      })

    item
  end

  test "unauthenticated is refused" do
    assert build_conn() |> get("/agent-inbox") |> json_response(401)
  end

  test "lists the caller's pending items", ctx do
    item = seed(ctx)
    body = login_conn(ctx.user) |> get("/agent-inbox") |> json_response(200)
    assert [req] = body["requests"]
    assert req["id"] == item.id
    assert req["paneId"] == "%1"
  end

  test "acknowledge keeps the item answerable", ctx do
    item = seed(ctx)

    body =
      login_conn(ctx.user)
      |> post("/agent-inbox/#{item.id}/acknowledge")
      |> json_response(200)

    assert body["request"]["status"] == "acknowledged"
    # Still listed.
    listed = login_conn(ctx.user) |> get("/agent-inbox") |> json_response(200)
    assert Enum.any?(listed["requests"], &(&1["id"] == item.id))
  end

  test "dismiss removes it from the list", ctx do
    item = seed(ctx)

    assert login_conn(ctx.user)
           |> post("/agent-inbox/#{item.id}/dismiss")
           |> json_response(200)

    listed = login_conn(ctx.user) |> get("/agent-inbox") |> json_response(200)
    refute Enum.any?(listed["requests"], &(&1["id"] == item.id))
  end

  test "a matching option answer succeeds", ctx do
    Agent.update(ctx.capture, fn _ -> "Choose an option\n❯ 1. Yes\n  2. No\n" end)
    item = seed(ctx)

    body =
      login_conn(ctx.user)
      |> post("/agent-inbox/#{item.id}/answer", %{option: 2})
      |> json_response(200)

    assert body["request"]["status"] == "answered"

    assert ctx.sink
           |> Agent.get(& &1)
           |> Enum.map(&unwrap_script/1)
           |> Enum.any?(&String.contains?(&1, "-l '2'"))
  end

  test "answering a changed prompt is a 409 and sends nothing", ctx do
    Agent.update(ctx.capture, fn _ -> "user@host:~$ \n" end)
    item = seed(ctx)

    assert login_conn(ctx.user)
           |> post("/agent-inbox/#{item.id}/answer", %{option: 2})
           |> json_response(409)

    refute Enum.any?(Agent.get(ctx.sink, & &1), &String.contains?(&1, "send-keys"))
  end

  test "an unknown item is a 404", ctx do
    assert login_conn(ctx.user)
           |> post("/agent-inbox/999999/answer", %{option: 1})
           |> json_response(404)
  end

  test "one user cannot see or answer another's items", ctx do
    {:ok, other, _} = Accounts.register_user("hinbox-o-#{unique()}", "password-123-abc")
    item = seed(ctx)

    # Other user's list is empty, and answering ctx.user's item is a 404 (not found for them).
    assert %{"requests" => []} = login_conn(other) |> get("/agent-inbox") |> json_response(200)

    assert login_conn(other)
           |> post("/agent-inbox/#{item.id}/answer", %{text: "no"})
           |> json_response(404)
  end

  # --- helpers ---------------------------------------------------------------

  defp login_conn(user) do
    login =
      post(build_conn(), "/users/login", %{username: user.username, password: "password-123-abc"})

    %{"jwt" => %{value: token}} = login.resp_cookies
    put_req_header(build_conn(), "authorization", "Bearer #{token}")
  end

  defp unwrap_script("/bin/sh -c " <> quoted) do
    quoted
    |> binary_part(1, byte_size(quoted) - 2)
    |> String.replace("'\\''", "'")
  end

  defp unwrap_script(other), do: other

  defp recording_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_hibx_#{unique()}")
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

    sink = start_supervised!({Agent, fn -> [] end}, id: {:sink, unique()})

    capture =
      start_supervised!({Agent, fn -> "Do you want to proceed? [y/N]" end}, id: {:cap, unique()})

    handler = fn command ->
      cmd = to_string(command)
      Agent.update(sink, &[cmd | &1])

      cond do
        String.contains?(cmd, "TERMELIX-TMUX:version") -> {:ok, overview_fixture()}
        String.contains?(cmd, "capture-pane -p -J -t") -> {:ok, Agent.get(capture, & &1)}
        true -> {:ok, ""}
      end
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler}
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, sink, capture}
  end

  defp overview_fixture do
    sep = Termelix.Tmux.sep()
    line = fn fields -> Enum.join(fields, sep) <> "\n" end

    "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
      "===TERMELIX-TMUX:sessions===\n" <>
      line.(["work", "1710000000", "1710000500", "1"]) <>
      "===TERMELIX-TMUX:windows===\n" <>
      line.(["work", "0", "1", "editor"]) <>
      "===TERMELIX-TMUX:panes===\n" <>
      line.(["work", "0", "%1", "1", "1250", "0", "80", "24", "bash", "/home/t", "s"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1250     1  0.0  0.1  1000 bash\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%1===\nDo you want to proceed? [y/N]\n"
  end
end
