defmodule Termelix.PromptQueueTest do
  @moduledoc """
  The deliver-on-idle prompt queue: what makes it FIRE and what makes it SAFE.

  The first build of this was discarded for firing on the wrong signal — there is no correct
  heuristic "agent is ready", so it now flushes only on hook ground truth (`to: :ready`, an
  agent's turn ended) or a shell command finishing (`to: :finished`). The tests are mostly about
  what must NOT happen: a queued prompt delivered into a `[y/N]` dialog, a prompt delivered with a
  key that was revoked while it waited, a full queue silently dropping its oldest, a prompt sprayed
  into a pane nobody can reason about.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, ApiKeys, Hosts, PromptQueue}
  alias Termelix.Schema.ApiKey
  alias Termelix.Schema.AuditLog
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Watcher

  defp unique, do: System.unique_integer([:positive])

  setup do
    {:ok, user, _} = Accounts.register_user("pq-#{unique()}", "password-123-abc")
    {port, daemon, sink} = recording_tmux_host()
    on_exit(fn -> :ssh.stop_daemon(daemon) end)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "pq-host",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    {:ok, key, _token} =
      ApiKeys.create(user.id, %{
        name: "pq-w",
        scopes: ["tmux:read", "tmux:write"],
        host_ids: [host.id]
      })

    on_exit(fn ->
      Watcher.stop(user.id, host.id)
      PromptQueue.stop(user.id)
      HookState.delete_user(user.id)
    end)

    %{user: user, host: host, key: key, sink: sink}
  end

  # --- the flush triggers -----------------------------------------------------

  describe "the AGENT path — flush on a hook turn-ended transition" do
    test "a queued prompt is delivered when the pane goes to :ready", ctx do
      assert {:ok, %{paneId: "%1", queued: 1}} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "run the tests")

      # No delivery yet: the pane has not become ready.
      refute Enum.any?(sent(ctx.sink), &String.contains?(&1, "send-keys"))

      # The exact message the watcher publishes when the agent CLI's Stop hook fires.
      broadcast(ctx, {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :ready)})

      assert eventually(fn -> delivered_texts(ctx.sink) == ["run the tests"] end)
    end

    test "a NON-ready transition does not deliver — that is the whole safety property", ctx do
      {:ok, _} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "run the tests")

      # An approval dialog and an ordinary activity change are NOT "ready for the next turn".
      # Delivering into either is the bug the first build was discarded for. They are sent BEFORE
      # the real trigger, and PubSub preserves order to a single subscriber, so once the :ready
      # delivery is observed we know these were already processed and delivered nothing.
      broadcast(
        ctx,
        {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :awaiting_approval)}
      )

      broadcast(ctx, {:tmux_transition, ctx.host.id, transition("%1", :idle, :working)})

      broadcast(
        ctx,
        {:tmux_agent_transition, ctx.host.id, agent_t("%1", :awaiting_approval, :ready)}
      )

      assert eventually(fn -> delivered_texts(ctx.sink) == ["run the tests"] end)
      # Exactly one delivery: the two non-triggers added nothing.
      assert length(delivered_texts(ctx.sink)) == 1
    end
  end

  describe "the SHELL path — flush on a command finishing" do
    test "a queued prompt is delivered when a shell pane goes to :finished", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "echo done")

      broadcast(ctx, {:tmux_transition, ctx.host.id, transition("%1", :running, :finished)})

      assert eventually(fn -> delivered_texts(ctx.sink) == ["echo done"] end)
    end
  end

  describe "deliver-now" do
    test "a pane already :ready at enqueue delivers straight away", ctx do
      # Seed hook ground truth BEFORE the watcher's first tick, so the snapshot enqueue reads
      # classifies %1 as agentPhase :ready. `agentPhase == :ready` is the deliver-now condition.
      seed_ready(ctx, "%1")

      assert {:ok, %{paneId: "%1", delivered: true}} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "already ready")

      assert eventually(fn -> "already ready" in delivered_texts(ctx.sink) end)
    end
  end

  # --- FIFO, bounds, TTL ------------------------------------------------------

  describe "ordering and bounds" do
    test "two queued prompts deliver in FIFO order", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "first")
      {:ok, %{queued: 2}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "second")

      broadcast(ctx, {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :ready)})
      assert eventually(fn -> delivered_texts(ctx.sink) == ["first"] end)

      broadcast(ctx, {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :ready)})
      assert eventually(fn -> delivered_texts(ctx.sink) == ["first", "second"] end)
    end

    test "a full queue refuses loudly and leaves the 16 intact — never drop-oldest", ctx do
      for n <- 1..16 do
        assert {:ok, %{queued: ^n}} =
                 Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "p#{n}")
      end

      assert {:error, :queue_full} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "p17")

      assert Termelix.Agent.status(:queue_full) == 429

      {:ok, %{prompts: prompts}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert length(prompts) == 16
      # The FIRST is still p1 — the oldest kept its place, the newest was refused.
      assert hd(prompts).preview == "p1"
    end

    # The per-pane bound alone let one user hold any number of prompts: a new pane id each time
    # with `allow_any_pane`, and an unknown pane never gets the transition that would flush it.
    test "a user's prompts are bounded over all panes together", ctx do
      opts = [allow_any_pane: true]

      for n <- 1..64 do
        pane = "%#{100 + div(n - 1, 16)}"

        assert {:ok, %{queued: _}} =
                 Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, pane, "p#{n}", opts)
      end

      assert {:error, :user_queue_full} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%200", "p65", opts)

      assert Termelix.Agent.status(:user_queue_full) == 429

      # The dry run reports the same refusal.
      assert {:ok, %{dryRun: true, wouldRun: false, reasons: reasons}} =
               Termelix.Agent.enqueue_prompt(
                 ctx.key,
                 ctx.host.id,
                 "%200",
                 "p65",
                 opts ++ [dry_run: true]
               )

      assert Enum.any?(reasons, &(&1.code == "user_queue_full"))
    end

    test "a prompt over the size limit is refused, one at the limit is taken", ctx do
      opts = [allow_any_pane: true]
      limit = Termelix.Agent.max_prompt_bytes()

      assert {:error, :prompt_too_long} =
               Termelix.Agent.enqueue_prompt(
                 ctx.key,
                 ctx.host.id,
                 "%1",
                 String.duplicate("a", limit + 1),
                 opts
               )

      assert Termelix.Agent.status(:prompt_too_long) == 400

      assert {:ok, %{queued: 1}} =
               Termelix.Agent.enqueue_prompt(
                 ctx.key,
                 ctx.host.id,
                 "%1",
                 String.duplicate("a", limit),
                 opts
               )
    end

    test "an item older than the TTL is expired on the sweep and audited", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "stale one")

      # Drive time forward past the 5-minute TTL rather than sleeping.
      future = System.monotonic_time(:millisecond) + 6 * 60_000
      assert PromptQueue.sweep(ctx.user.id, future) == 1

      {:ok, %{prompts: prompts}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert prompts == []

      assert audit_reason(ctx.user.id, "prompt_expired") == "ttl"
    end
  end

  # --- the correctness fix: re-authorize at flush -----------------------------

  describe "re-authorization at flush" do
    test "a key revoked while a prompt is queued drops it, audits, and delivers NOTHING", ctx do
      {:ok, %{queued: 1}} =
        Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "must not deliver")

      # Deactivate the key AFTER it was queued — the item still holds the (now stale) struct in
      # memory, so only a fresh read at flush can catch this.
      {1, _} =
        Repo.update_all(from(k in ApiKey, where: k.id == ^ctx.key.id), set: [isActive: false])

      broadcast(ctx, {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :ready)})

      # The flush happened (the drop was audited)…
      assert eventually(fn -> audit_reason(ctx.user.id, "prompt_dropped") == "revoked" end)
      # …and NO keystroke reached the pane.
      refute Enum.any?(sent(ctx.sink), &String.contains?(&1, "send-keys"))

      {:ok, %{prompts: prompts}} = internal_list(ctx.user.id, ctx.host.id)
      assert prompts == []
    end
  end

  # --- the pane-type gate + single-line rule ----------------------------------

  describe "the delivery gate" do
    test "a pane that is neither agent nor shell is refused", ctx do
      # %2 runs `python` — not a shell, not a known agent, no hook. We only deliver on a safe
      # transition, but still refuse a pane we cannot reason about by default.
      assert {:error, :not_an_agent_pane} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%2", "into python?")

      assert Termelix.Agent.status(:not_an_agent_pane) == 400
    end

    test "allow_any_pane overrides the gate", ctx do
      assert {:ok, %{queued: 1}} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%2", "anywhere",
                 allow_any_pane: true
               )
    end

    test "a multi-line prompt is refused — there is no paste-buffer framing", ctx do
      assert {:error, :multiline_prompt} =
               Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "line one\nline two")

      assert Termelix.Agent.status(:multiline_prompt) == 400
    end
  end

  # --- ownership + list/cancel ------------------------------------------------

  # The queue dispatches over SSH inside its own GenServer. `list/2` and `cancel/3` were calls
  # with the default 5 s timeout, so while a flush was slow both exited and crashed the request.
  describe "listing and cancelling while a delivery is stuck in SSH" do
    setup ctx do
      gate = {__MODULE__, :gate, unique()}
      :persistent_term.put(gate, :open)
      {port, daemon, sink} = recording_tmux_host(gate)
      Application.put_env(:termelix, :prompt_queue_call_timeout_ms, 300)

      on_exit(fn ->
        Application.delete_env(:termelix, :prompt_queue_call_timeout_ms)
        :persistent_term.erase(gate)
        :ssh.stop_daemon(daemon)
      end)

      {:ok, host} =
        Hosts.create_host(ctx.user.id, %{
          name: "pq-stuck",
          ip: "127.0.0.1",
          port: port,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        })

      {:ok, key, _token} =
        ApiKeys.create(ctx.user.id, %{
          name: "pq-stuck",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [host.id]
        })

      on_exit(fn -> Watcher.stop(ctx.user.id, host.id) end)
      %{host: host, key: key, sink: sink, gate: gate}
    end

    test "list answers and cancel says busy, and the late cancel changes nothing", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "first")
      {:ok, %{queued: 2}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "second")
      {:ok, %{prompts: [_first, second]}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)

      :persistent_term.put(ctx.gate, :closed)
      broadcast(ctx, {:tmux_agent_transition, ctx.host.id, agent_t("%1", :working, :ready)})
      assert_receive {:dispatch_blocked, exec_pid}, 10_000

      {list_us, listed} =
        :timer.tc(fn ->
          catching_exit(fn -> Termelix.Agent.list_queued(ctx.key, ctx.host.id) end)
        end)

      {cancel_us, cancelled} =
        :timer.tc(fn ->
          catching_exit(fn -> Termelix.Agent.cancel_queued(ctx.key, ctx.host.id, second.id) end)
        end)

      :persistent_term.put(ctx.gate, :open)
      send(exec_pid, :release)
      assert eventually(fn -> delivered_texts(ctx.sink) == ["first"] end)

      assert {:ok, %{prompts: prompts}} = listed,
             "list: #{inspect(listed)} after #{div(list_us, 1000)} ms"

      assert second.id in Enum.map(prompts, & &1.id)
      assert list_us < 100_000, "list took #{div(list_us, 1000)} ms"

      assert cancelled == {:error, :queue_busy},
             "cancel: #{inspect(cancelled)} after #{div(cancel_us, 1000)} ms"

      # The cancel request was still in the queue's mailbox. Answered "busy", it must not act
      # when it is finally read, or a client that retries gets "not found" for its own item.
      pid = PromptQueue.whereis(ctx.user.id)
      _ = :sys.get_state(pid)
      {:ok, %{prompts: after_release}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert Enum.map(after_release, & &1.id) == [second.id]
    end
  end

  describe "listing and cancelling" do
    test "list is a redacted view — id, pane, age, length, a short preview, never full text",
         ctx do
      long = String.duplicate("x", 200)
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", long)

      {:ok, %{prompts: [p]}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert Map.keys(p) |> Enum.sort() == [:ageMs, :id, :paneId, :preview, :textLength]
      assert p.paneId == "%1"
      assert p.textLength == 200
      assert String.length(p.preview) == 60
    end

    test "cancel removes a queued item the caller owns", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "cancel me")
      {:ok, %{prompts: [p]}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)

      assert {:ok, %{cancelled: true}} = Termelix.Agent.cancel_queued(ctx.key, ctx.host.id, p.id)
      {:ok, %{prompts: prompts}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert prompts == []
    end

    test "cancelling an unknown id is a 404-mapped not-found", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "keep me")

      assert {:error, :queued_item_not_found} =
               Termelix.Agent.cancel_queued(ctx.key, ctx.host.id, "no-such-id")

      assert Termelix.Agent.status(:queued_item_not_found) == 404
    end

    test "one user cannot list or cancel another user's queued prompts", ctx do
      # User A queues on their host.
      {:ok, %{queued: 1}} =
        Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "A's prompt")

      {:ok, %{prompts: [a_item]}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)

      # User B, with their OWN host and key, sees nothing of A's and cannot cancel it.
      {:ok, other, _} = Accounts.register_user("pq-o-#{unique()}", "password-123-abc")

      {:ok, other_host} =
        Hosts.create_host(other.id, %{
          name: "b-host",
          ip: "127.0.0.1",
          port: 22,
          username: "t",
          authType: "password",
          password: "s",
          enableTmuxMonitor: true
        })

      {:ok, other_key, _} =
        ApiKeys.create(other.id, %{
          name: "b-w",
          scopes: ["tmux:read", "tmux:write"],
          host_ids: [other_host.id]
        })

      {:ok, %{prompts: b_prompts}} = Termelix.Agent.list_queued(other_key, other_host.id)
      assert b_prompts == []

      assert {:error, :queued_item_not_found} =
               Termelix.Agent.cancel_queued(other_key, other_host.id, a_item.id)

      # A's item is untouched.
      {:ok, %{prompts: still}} = Termelix.Agent.list_queued(ctx.key, ctx.host.id)
      assert length(still) == 1
    end
  end

  # --- revocation -------------------------------------------------------------

  describe "revocation" do
    test "revoking a user stops their prompt queue and counts it", ctx do
      {:ok, %{queued: 1}} = Termelix.Agent.enqueue_prompt(ctx.key, ctx.host.id, "%1", "doomed")
      assert PromptQueue.whereis(ctx.user.id)

      assert %{queues: 1} = Termelix.Revocation.revoke_user(ctx.user.id, :test)
      assert eventually(fn -> PromptQueue.whereis(ctx.user.id) == nil end)
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp broadcast(ctx, message) do
    Phoenix.PubSub.broadcast(Termelix.PubSub, Watcher.user_topic(ctx.user.id), message)
  end

  defp agent_t(pane, from, to), do: %{pane_id: pane, from: from, to: to, tool: "claude"}
  defp transition(pane, from, to), do: %{pane_id: pane, from: from, to: to}

  # The queue reads a snapshot at enqueue; seeding the hook first makes %1 classify as :ready.
  defp seed_ready(ctx, pane) do
    HookState.put(ctx.user.id, ctx.host.id, pane, %{
      phase: :ready,
      tool: "claude",
      prompt: nil,
      options: [],
      session_id: nil,
      interrupted: false,
      seq: 1,
      received_at: System.monotonic_time(:millisecond)
    })
  end

  # The queue's own listing, bypassing the key/host authorization — used only to assert internal
  # state (an emptied queue) after a drop, where the point is the queue and not the door.
  defp internal_list(user_id, host_id) do
    {:ok, %{prompts: PromptQueue.list(user_id, host_id)}}
  end

  # Before the fix the call exits; the test reports that instead of crashing.
  defp catching_exit(fun) do
    fun.()
  catch
    :exit, reason -> {:exit, reason}
  end

  defp sent(sink), do: sink |> Agent.get(& &1) |> Enum.map(&unwrap_script/1)

  # Delivered prompt texts, oldest first: each dispatch is one recorded exec carrying a
  # `send-keys … -l '<text>'`. The sink prepends, so reverse to chronological.
  defp delivered_texts(sink) do
    sink
    |> Agent.get(& &1)
    |> Enum.reverse()
    |> Enum.map(&unwrap_script/1)
    |> Enum.filter(&String.contains?(&1, "send-keys"))
    |> Enum.flat_map(&literals/1)
  end

  defp literals(script) do
    ~r/-l '([^']*)'/ |> Regex.scan(script) |> Enum.map(fn [_, text] -> text end)
  end

  defp audit_reason(user_id, action) do
    case Repo.all(from a in AuditLog, where: a.userId == ^user_id and a.action == ^action) do
      [] -> nil
      [row | _] -> row.details |> Jason.decode!() |> Map.get("reason")
    end
  end

  defp eventually(fun, timeout \\ 5_000) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_eventually(fun, deadline)
  end

  defp do_eventually(fun, deadline) do
    cond do
      fun.() -> true
      System.monotonic_time(:millisecond) >= deadline -> false
      true -> Process.sleep(25) && do_eventually(fun, deadline)
    end
  end

  defp unwrap_script("/bin/sh -c " <> quoted) do
    quoted
    |> binary_part(1, byte_size(quoted) - 2)
    |> String.replace("'\\''", "'")
  end

  defp unwrap_script(other), do: other

  # A tmux host that answers the overview with a two-pane fixture (%1 bash, %2 python) and records
  # every command, so a delivered prompt's send-keys — or the absence of one — is assertable.
  # `gate`: when given and closed, a `send-keys` exec (a delivery) blocks until released, so a
  # test can hold a flush inside its SSH dispatch.
  defp recording_tmux_host(gate \\ nil) do
    test_pid = self()
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_pq_#{unique()}")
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

      if gate && :persistent_term.get(gate, :open) == :closed &&
           String.contains?(cmd, "send-keys") do
        send(test_pid, {:dispatch_blocked, self()})

        receive do
          :release -> :ok
        end
      end

      Agent.update(sink, &[cmd | &1])

      cond do
        String.contains?(cmd, "TERMELIX-TMUX:version") -> {:ok, overview_fixture()}
        String.contains?(cmd, "capture-pane -p -J -t") -> {:ok, "logged in"}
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
    {daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port), daemon, sink}
  end

  defp overview_fixture do
    sep = Termelix.Tmux.sep()
    line = fn fields -> Enum.join(fields, sep) <> "\n" end

    "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
      "===TERMELIX-TMUX:sessions===\n" <>
      line.(["work", "1710000000", "1710000500", "0"]) <>
      "===TERMELIX-TMUX:windows===\n" <>
      line.(["work", "0", "1", "editor"]) <>
      "===TERMELIX-TMUX:panes===\n" <>
      line.(["work", "0", "%1", "1", "1250", "1", "80", "24", "bash", "/home/t", "shell"]) <>
      line.(["work", "0", "%2", "2", "2000", "0", "80", "24", "python", "/home/t", "py"]) <>
      "===TERMELIX-TMUX:ps===\n" <>
      "  1250     1  0.0  0.1  1000 bash\n" <>
      "  2000     1  0.5  0.1  2000 python\n" <>
      "===TERMELIX-TMUX:tails===\n" <>
      "===TERMELIX-TMUX:pane:%1===\nlogged in\n" <>
      "===TERMELIX-TMUX:pane:%2===\nRunning script...\n"
  end
end
