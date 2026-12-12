defmodule Termelix.AgentTest do
  @moduledoc """
  `wait/4` and `wait_output/5`'s pane validation ordering, and the wait-cap table's own
  lifecycle: `:termelix_agent_waits` must reject a malformed pane before it ever claims a slot
  for it, and must not keep a slot after a claim it granted is released.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, AgentInbox, ApiKeys, Hosts}
  alias Termelix.Tmux.Watcher

  @wait_table :termelix_agent_waits

  setup do
    {:ok, user, _} = Accounts.register_user("agent-#{unique()}", "password-123-abc")
    {port, daemon, sink} = recording_tmux_host()
    on_exit(fn -> :ssh.stop_daemon(daemon) end)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "agent",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    on_exit(fn -> Watcher.stop(user.id, host.id) end)

    {:ok, key, _secret} =
      ApiKeys.create(user.id, %{
        name: "k",
        scopes: ["tmux:read", "tmux:write", "tmux:wait"],
        host_ids: [host.id]
      })

    %{user: user, host: host, key: key, sink: sink}
  end

  defp unique, do: System.unique_integer([:positive])

  describe "wait/4 and wait_output/5 validate the pane before claiming a wait slot" do
    test "N distinct invalid pane ids leave the wait table's size unchanged", ctx do
      Termelix.Agent.ensure_wait_table()
      before_size = :ets.info(@wait_table, :size)

      results =
        for i <- 1..10 do
          Termelix.Agent.wait(ctx.key, ctx.host.id, "not-a-pane-#{i}", timeout_ms: 100)
        end

      assert Enum.all?(results, &(&1 == {:error, :invalid_pane}))
      assert :ets.info(@wait_table, :size) == before_size

      # `wait_output/5` shares `claim_wait/2` — same guarantee.
      output_results =
        for i <- 1..10 do
          Termelix.Agent.wait_output(ctx.key, ctx.host.id, "still-not-a-pane-#{i}", "x",
            timeout_ms: 100
          )
        end

      assert Enum.all?(output_results, &(&1 == {:error, :invalid_pane}))
      assert :ets.info(@wait_table, :size) == before_size
    end

    test "an invalid pane is refused even when it would otherwise be over the per-pane cap",
         ctx do
      # Not a capacity question — the point is that NO row for this bad "pane" exists to cap in
      # the first place, so five calls in a row all get the same clean refusal.
      results =
        for _ <- 1..5, do: Termelix.Agent.wait(ctx.key, ctx.host.id, "%", timeout_ms: 100)

      assert Enum.all?(results, &(&1 == {:error, :invalid_pane}))
      assert :ets.match_object(@wait_table, {{:pane, ctx.key.userId, "%"}, :_}) == []
    end
  end

  describe "release_wait/2 does not leak rows" do
    test "a completed valid wait leaves no pane or user row behind", ctx do
      Termelix.Agent.ensure_wait_table()

      # %1 sits at a prompt in the fixture (`:awaiting_input`, in `default_until/0`) — but only
      # once the watcher's OWN first poll has actually populated that observation. Warm it up
      # the same way `OrchestratorTest`'s "already in target state" case does, so `wait/4`
      # resolves against a cache that is already there instead of racing the watcher's startup.
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(ctx.user.id))
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)
      assert_receive {:tmux_state, _id, _snapshot}, 10_000

      assert {:ok, %{paneId: "%1", timedOut: false}} =
               Termelix.Agent.wait(ctx.key, ctx.host.id, "%1", timeout_ms: 5_000)

      assert :ets.match_object(@wait_table, {{:pane, ctx.key.userId, "%1"}, :_}) == []
      assert :ets.match_object(@wait_table, {{:user, ctx.key.userId}, :_}) == []
    end
  end

  describe "inbox_list/2" do
    test "the query count does not grow with the number of pending items" do
      {:ok, user, _} = Accounts.register_user("agent-inbox-#{unique()}", "password-123-abc")
      hosts = for i <- 1..3, do: bare_host(user, "inbox-host-#{i}")

      {:ok, key, _secret} =
        ApiKeys.create(user.id, %{
          name: "k",
          scopes: ["tmux:read"],
          host_ids: Enum.map(hosts, & &1.id)
        })

      seed_pending(user, hosts, 1)
      count_for_one = count_queries(fn -> Termelix.Agent.inbox_list(key) end)

      seed_pending(user, hosts, 20)
      count_for_many = count_queries(fn -> Termelix.Agent.inbox_list(key) end)

      assert {:ok, %{requests: items}} = Termelix.Agent.inbox_list(key)
      assert length(items) > 1
      assert count_for_many == count_for_one
    end
  end

  # A host row with no SSH daemon behind it — `inbox_list/2` never dials out, it only needs a
  # row `ApiKeys.owned_host_ids/1` can join against.
  defp bare_host(user, name) do
    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: name,
        ip: "127.0.0.1",
        port: 22,
        username: "tester",
        authType: "password",
        password: "secret"
      })

    host
  end

  # One pending inbox item per host, `count` times over — distinct pane ids so each is its own
  # live row rather than superseding the last.
  defp seed_pending(user, hosts, count) do
    for host <- hosts, n <- 1..count do
      {:ok, _item, _status} =
        AgentInbox.observe_awaiting(user.id, host.id, "%seed-#{host.id}-#{n}-#{unique()}")
    end

    :ok
  end

  # Counts `[:termelix, :repo, :query]` telemetry events emitted while `fun` runs — same
  # pattern as `AlertsTest.count_queries/1`.
  defp count_queries(fun) do
    handler_id = {:count_queries, unique()}
    test_pid = self()

    :telemetry.attach(
      handler_id,
      [:termelix, :repo, :query],
      fn _event, _measurements, _metadata, _config -> send(test_pid, :query) end,
      nil
    )

    fun.()
    :telemetry.detach(handler_id)

    count_mailbox_queries()
  end

  defp count_mailbox_queries(acc \\ 0) do
    receive do
      :query -> count_mailbox_queries(acc + 1)
    after
      0 -> acc
    end
  end

  # A tmux host that answers the overview with a fixture where %1 sits at a prompt
  # (`:awaiting_input`), and records every command it is asked to run.
  defp recording_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_agent_#{unique()}")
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

    handler = fn command ->
      cmd = to_string(command)
      Agent.update(sink, &[cmd | &1])

      if String.contains?(cmd, "TERMELIX-TMUX:version"),
        do: {:ok, overview_fixture()},
        else: {:ok, ""}
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler}
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, sink}
  end

  defp overview_fixture do
    sep = Termelix.Tmux.sep()
    line = fn fields -> Enum.join(fields, sep) <> "\n" end

    # A prompt, so `%1` classifies `:awaiting_input` (see `Activity.detect_prompt/1`) rather
    # than `:idle` — the "release_wait/2 does not leak rows" test needs a wait that RESOLVES.
    "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
      "===TERMELIX-TMUX:sessions===\n" <>
      line.(["work", "1710000000", "1710000500", "1"]) <>
      "===TERMELIX-TMUX:windows===\n" <>
      line.(["work", "0", "1", "editor"]) <>
      "===TERMELIX-TMUX:panes===\n" <>
      line.(["work", "0", "%0", "0", "1234", "1", "80", "24", "vim", "/home/t", "e"]) <>
      line.(["work", "0", "%1", "1", "1250", "0", "80", "24", "bash", "/home/t", "s"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1234     1 42.0  2.0  8000 vim\n" <>
      "  1250     1  0.0  0.1  1000 bash\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%0===\n~/src\n" <>
      "===TERMELIX-TMUX:pane:%1===\nDo you want to proceed? [y/N]\n"
  end
end
