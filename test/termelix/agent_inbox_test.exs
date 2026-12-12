defmodule Termelix.AgentInboxTest do
  @moduledoc """
  The awaiting-input inbox: the pure menu parser, the create/supersede/answer lifecycle, and the
  per-user consumer that turns transitions into items.

  The answer path is where the care goes: it types into somebody's live terminal, so the tests
  are about what must NOT happen — a digit sent at a dialog that is no longer there, an answer to
  a prompt a human already dealt with, one user answering another's item.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts}
  alias Termelix.AgentInbox
  alias Termelix.AgentInbox.Consumer
  alias Termelix.Schema.AgentInputRequest, as: Item
  alias Termelix.Tmux.Watcher

  defp unique, do: System.unique_integer([:positive])

  # --- the pure parser --------------------------------------------------------

  describe "parse_options/1 — the menu parser" do
    test "parses a numbered menu with the ❯ selection marker" do
      text = """
      Do you want to proceed?
      ❯ 1. Yes
        2. No, and tell me why
        3. Always allow
      """

      assert AgentInbox.parse_options(text) == [
               %{n: 1, label: "Yes"},
               %{n: 2, label: "No, and tell me why"},
               %{n: 3, label: "Always allow"}
             ]
    end

    test "parses `)`-style options too" do
      text = "Pick one:\n1) Apply\n2) Skip\n"
      assert AgentInbox.parse_options(text) == [%{n: 1, label: "Apply"}, %{n: 2, label: "Skip"}]
    end

    test "a y/N prompt is not a menu -> []" do
      assert AgentInbox.parse_options("Do you want to proceed? [y/N]") == []
    end

    test "free-text prompt is unparseable -> []" do
      assert AgentInbox.parse_options("Enter your name: ") == []
      assert AgentInbox.parse_options("Password:") == []
    end

    test "a single option is not a menu (needs 2..6)" do
      assert AgentInbox.parse_options("1. Only one") == []
    end

    test "digits must run 1..N consecutively" do
      # Starts at 2 — no block anchored at 1.
      assert AgentInbox.parse_options("2. two\n3. three") == []
    end

    test "the LAST complete block wins when several appear" do
      text = """
      1. old-a
      2. old-b
      ... unrelated output ...
      1. new-a
      2. new-b
      3. new-c
      """

      assert AgentInbox.parse_options(text) == [
               %{n: 1, label: "new-a"},
               %{n: 2, label: "new-b"},
               %{n: 3, label: "new-c"}
             ]
    end

    test "tolerates a few non-matching lines inside the block" do
      text = "1. first\n   (a note)\n2. second"
      assert AgentInbox.parse_options(text) == [%{n: 1, label: "first"}, %{n: 2, label: "second"}]
    end

    test "an over-long label disqualifies that option line" do
      long = String.duplicate("x", 200)
      assert AgentInbox.parse_options("1. #{long}\n2. ok") == []
    end
  end

  # --- context lifecycle, over a recording tmux host --------------------------

  describe "create and supersede" do
    setup :with_host

    test "a first observation creates a pending item", ctx do
      assert {:ok, item, :created} =
               AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{
                 prompt_text: "Do you want to proceed?",
                 options: [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
               })

      assert item.status == "pending"
      assert [listed] = AgentInbox.list_pending(ctx.user.id)
      assert listed.id == item.id
    end

    test "the same prompt again does not create a second item", ctx do
      {:ok, first, :created} = observe(ctx, "%1", "Do you want to proceed?")

      assert {:ok, same, :unchanged} = observe(ctx, "%1", "Do you want to proceed?")
      assert same.id == first.id
      assert length(AgentInbox.list_pending(ctx.user.id)) == 1
    end

    test "a DIFFERENT prompt at the same pane supersedes the old item", ctx do
      {:ok, old, :created} = observe(ctx, "%1", "First question?")

      assert {:ok, new, :superseded} = observe(ctx, "%1", "A totally different question?")
      refute new.id == old.id

      # Exactly one live item remains, and the old one is superseded.
      assert [live] = AgentInbox.list_pending(ctx.user.id)
      assert live.id == new.id
      assert Repo.get!(Item, old.id).status == "superseded"
    end

    test "superseding broadcasts resolved for the old id and needed for the new", ctx do
      {:ok, old, :created} = observe(ctx, "%1", "First question?")

      Phoenix.PubSub.subscribe(Termelix.PubSub, AgentInbox.topic(ctx.user.id))

      assert {:ok, new, :superseded} = observe(ctx, "%1", "A totally different question?")

      # The old item is retracted...
      assert_receive {:agent_input_resolved, %{id: old_id, status: "superseded"}}
      assert old_id == old.id

      # ...and the new one is announced.
      assert_receive {:agent_input_needed, %{id: new_id}}
      assert new_id == new.id
    end

    test "a nil prompt on re-observation does not throw away a good item", ctx do
      {:ok, item, :created} = observe(ctx, "%1", "Keep me?")

      assert {:ok, same, :unchanged} =
               AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{prompt_text: nil})

      assert same.id == item.id
    end

    test "concurrent observations of the same pane converge on exactly one live item", ctx do
      # Two hook events for the same pane, reaching `observe_awaiting/4` on different pooled
      # connections at once, used to be check-then-insert with no unique constraint backing it
      # — both could see no live item and both insert one. The partial unique index on
      # `(user_id, host_id, pane_id) WHERE status IN (...)` now makes "at most one live item"
      # true no matter how the calls interleave.
      1..20
      |> Task.async_stream(fn _ -> observe(ctx, "%1", "Proceed?") end, max_concurrency: 20)
      |> Enum.each(fn {:ok, {:ok, _item, _outcome}} -> :ok end)

      assert [_live] = AgentInbox.list_pending(ctx.user.id)
    end
  end

  describe "answer — deterministic, with the re-capture 409 guard" do
    setup :with_host

    test "a matching option answer sends the digit with NO Enter", ctx do
      set_capture(ctx, "Choose an option\n❯ 1. Yes\n  2. No\n")

      {:ok, item, :created} =
        AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{
          prompt_text: "Choose an option",
          options: [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
        })

      assert {:ok, answered} = AgentInbox.answer(ctx.user.id, item.id, {:option, 2})
      assert answered.status == "answered"
      assert answered.answeredChoice == "option:2"

      script = last_send_keys(ctx)
      # The digit is sent literally, and a menu answer carries NO Enter.
      assert script =~ "send-keys -t '%1' -l '2'"
      refute script =~ "Enter"
    end

    test "a stored option no longer on screen is a conflict, and sends NOTHING", ctx do
      # Seed a menu with options 1 and 2, then make the screen show something else entirely.
      set_capture(ctx, "user@host:~$ \n")

      {:ok, item, :created} =
        AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{
          prompt_text: "Choose an option",
          options: [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
        })

      assert {:error, :answer_conflict} = AgentInbox.answer(ctx.user.id, item.id, {:option, 2})

      # The item is marked resolved_in_terminal, and NO send-keys was ever issued.
      assert Repo.get!(Item, item.id).status == "resolved_in_terminal"
      refute Enum.any?(recorded(ctx), &String.contains?(&1, "send-keys"))
    end

    test "a text answer bound for a stale prompt is a conflict, not a keystroke at whatever is on screen now",
         ctx do
      # Prompt A got the item; the pane has since moved on to an unrelated prompt B that is
      # ALSO :awaiting_input. Matching on activity alone would happily type the answer into B.
      set_capture(ctx, "Enter your name: ")
      {:ok, item, :created} = observe(ctx, "%1", "Enter your name: ")

      set_capture(ctx, "Enter your email: ")

      assert {:error, :answer_conflict} = AgentInbox.answer(ctx.user.id, item.id, {:text, "x"})
      assert Repo.get!(Item, item.id).status == "resolved_in_terminal"
      refute Enum.any?(recorded(ctx), &String.contains?(&1, "send-keys"))
    end

    test "dismiss bound for a stale prompt is a conflict, not a dismiss of whatever is on screen now",
         ctx do
      set_capture(ctx, "Do you want to proceed? [y/N]")
      {:ok, item, :created} = observe(ctx, "%1", "Do you want to proceed? [y/N]")

      set_capture(ctx, "Overwrite existing file? [y/N]")

      assert {:error, :answer_conflict} = AgentInbox.answer(ctx.user.id, item.id, :dismiss)
      assert Repo.get!(Item, item.id).status == "resolved_in_terminal"
      refute Enum.any?(recorded(ctx), &String.contains?(&1, "send-keys"))
    end

    test "a text answer to a still-awaiting prompt is typed then Entered", ctx do
      set_capture(ctx, "Enter your name: ")

      {:ok, item, :created} =
        AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, "%1", %{
          prompt_text: "Enter your name: "
        })

      assert {:ok, _answered} = AgentInbox.answer(ctx.user.id, item.id, {:text, "wolfgang"})

      script = last_send_keys(ctx)
      assert script =~ "-l 'wolfgang'"
      assert script =~ "Enter"
    end

    test "dismiss sends Escape", ctx do
      set_capture(ctx, "Do you want to proceed? [y/N]")

      {:ok, item, :created} = observe(ctx, "%1", "Do you want to proceed? [y/N]")

      assert {:ok, _} = AgentInbox.answer(ctx.user.id, item.id, :dismiss)
      assert last_send_keys(ctx) =~ "send-keys -t '%1' Escape"
    end

    test "one user cannot answer another user's item", ctx do
      {:ok, other, _} = Accounts.register_user("inbox-o-#{unique()}", "password-123-abc")
      {:ok, item, :created} = observe(ctx, "%1", "Mine?")

      assert {:error, :inbox_item_not_found} =
               AgentInbox.answer(other.id, item.id, {:text, "no"})

      # And nothing was sent to the pane.
      refute Enum.any?(recorded(ctx), &String.contains?(&1, "send-keys"))
    end

    # A human in the SPA and the agent over MCP, or a double click. Both calls took the re-capture
    # before either had typed, both saw the dialog, and both typed: the second copy went into
    # whatever prompt came next.
    test "two answers at once: one is typed, the other is refused and types nothing", ctx do
      test_pid = self()
      {:ok, item, :created} = observe(ctx, "%1", "Do you want to proceed? [y/N]")

      # Hold the stub's capture answer, so the first answer stays inside its re-capture.
      holder =
        Task.async(fn ->
          Agent.update(
            ctx.capture,
            fn text ->
              send(test_pid, :capture_held)

              receive do
                :release -> text
              after
                3_000 -> text
              end
            end,
            10_000
          )
        end)

      assert_receive :capture_held, 1_000
      first = Task.async(fn -> AgentInbox.answer(ctx.user.id, item.id, {:text, "yes"}) end)

      assert eventually(fn ->
               Enum.any?(recorded(ctx), &String.contains?(&1, "capture-pane -p -J -t"))
             end)

      assert {:error, :answer_in_progress} =
               AgentInbox.answer(ctx.user.id, item.id, {:text, "yes"})

      assert Termelix.Agent.status(:answer_in_progress) == 409

      send(ctx.capture, :release)
      Task.await(holder)
      assert {:ok, %{status: "answered"}} = Task.await(first, 10_000)

      typed =
        ctx
        |> recorded()
        |> Enum.map(&unwrap_script/1)
        |> Enum.count(&String.contains?(&1, "-l 'yes'"))

      assert typed == 1
      # The claim ended with the answer: a later call sees an item that is no longer live.
      assert {:error, :inbox_item_not_found} =
               AgentInbox.answer(ctx.user.id, item.id, {:text, "yes"})
    end

    test "a failed re-capture is inconclusive — the item stays live and NOTHING is sent", ctx do
      # A host at a closed port: fetch_for_connect just loads the row and succeeds, but the
      # re-capture's SSH connect is refused, so recapture/2 returns {:ssh, _}. The fail-safe must
      # NOT resolve the item on a capture it could not take, and must send no keystroke — otherwise
      # a transient blip would either lose the item or, worse, fire a digit at a dialog it never saw.
      {:ok, sock} = :gen_tcp.listen(0, [])
      {:ok, dead_port} = :inet.port(sock)
      :ok = :gen_tcp.close(sock)

      {:ok, dead_host} =
        Hosts.create_host(ctx.user.id, %{
          name: "dead-#{unique()}",
          ip: "127.0.0.1",
          port: dead_port,
          username: "nobody",
          authType: "password",
          password: "x"
        })

      {:ok, item, :created} =
        AgentInbox.observe_awaiting(ctx.user.id, dead_host.id, "%1", %{
          prompt_text: "Choose an option",
          options: [%{n: 1, label: "Yes"}, %{n: 2, label: "No"}]
        })

      # The re-capture fails at the transport; answer surfaces that (502-mapped), never a conflict.
      assert {:error, {:ssh, _}} = AgentInbox.answer(ctx.user.id, item.id, {:option, 1})

      # The item is STILL LIVE — the fail-safe refuses to resolve on a capture it could not take.
      assert Repo.get!(Item, item.id).status in Item.live_statuses()

      # And still answerable: the failed call gave its claim back.
      assert {:error, {:ssh, _}} = AgentInbox.answer(ctx.user.id, item.id, {:option, 1})
    end
  end

  describe "acknowledge keeps it answerable, dismiss ends it" do
    setup :with_host

    test "acknowledged item stays live and answerable", ctx do
      set_capture(ctx, "Enter your name: ")
      {:ok, item, :created} = observe(ctx, "%1", "Enter your name: ")

      assert {:ok, acked} = AgentInbox.acknowledge(ctx.user.id, item.id)
      assert acked.status == "acknowledged"
      assert Enum.any?(AgentInbox.list_pending(ctx.user.id), &(&1.id == item.id))

      assert {:ok, answered} = AgentInbox.answer(ctx.user.id, item.id, {:text, "x"})
      assert answered.status == "answered"
    end

    test "dismiss makes it terminal and drops it from the list", ctx do
      {:ok, item, :created} = observe(ctx, "%1", "Anything?")

      assert {:ok, dismissed} = AgentInbox.dismiss(ctx.user.id, item.id)
      assert dismissed.status == "dismissed"
      refute Enum.any?(AgentInbox.list_pending(ctx.user.id), &(&1.id == item.id))
    end

    test "a missing item is not found on every mutation", ctx do
      assert {:error, :inbox_item_not_found} = AgentInbox.acknowledge(ctx.user.id, 999_999)
      assert {:error, :inbox_item_not_found} = AgentInbox.dismiss(ctx.user.id, 999_999)
    end
  end

  describe "TTL expiry" do
    setup :with_host

    test "a live item older than 12h is expired on the sweep", ctx do
      {:ok, item, :created} = observe(ctx, "%1", "Stale?")

      old = DateTime.utc_now() |> DateTime.add(-13 * 3600, :second) |> DateTime.to_iso8601()
      {:ok, _} = item |> Ecto.Changeset.change(%{createdAt: old}) |> Repo.update()

      assert AgentInbox.expire_stale(ctx.user.id) == 1
      assert Repo.get!(Item, item.id).status == "expired"
      assert AgentInbox.list_pending(ctx.user.id) == []
    end

    test "a fresh item survives the sweep", ctx do
      {:ok, item, :created} = observe(ctx, "%1", "Fresh?")
      assert AgentInbox.expire_stale(ctx.user.id) == 0
      assert Enum.any?(AgentInbox.list_pending(ctx.user.id), &(&1.id == item.id))
    end
  end

  # --- the consumer -----------------------------------------------------------

  describe "consumer" do
    setup :with_host

    test "a transition on the user topic creates an item", ctx do
      set_capture(ctx, "Do you want to proceed? [y/N]")
      {:ok, _pid} = Consumer.ensure_started(ctx.user.id)
      on_exit(fn -> Consumer.stop(ctx.user.id) end)

      # Broadcast the message the watcher would publish — no live tmux needed.
      Phoenix.PubSub.broadcast(
        Termelix.PubSub,
        Watcher.user_topic(ctx.user.id),
        {:tmux_transition, ctx.host.id, %{pane_id: "%1", from: :working, to: :awaiting_input}}
      )

      assert eventually(fn ->
               case AgentInbox.list_pending(ctx.user.id) do
                 [item] -> item.paneId == "%1"
                 _ -> false
               end
             end)
    end

    test "backfill creates items for panes already awaiting input", ctx do
      # Start a real watcher against the recording host; its fixture leaves %1 awaiting input.
      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(ctx.user.id))
      {:ok, _pid} = Watcher.ensure_started(ctx.user.id, ctx.host.id)
      assert_receive {:tmux_state, _id, _snapshot}, 10_000

      # The consumer starts AFTER the watcher settled, so the past transition is gone — only
      # backfill can catch %1.
      {:ok, _pid} = Consumer.ensure_started(ctx.user.id)
      on_exit(fn -> Consumer.stop(ctx.user.id) end)

      assert eventually(fn ->
               Enum.any?(AgentInbox.list_pending(ctx.user.id), &(&1.paneId == "%1"))
             end)
    end

    test "revocation stops the consumer", ctx do
      {:ok, _pid} = Consumer.ensure_started(ctx.user.id)
      assert Consumer.whereis(ctx.user.id)

      assert %{inboxes: 1} = Termelix.Revocation.revoke_user(ctx.user.id, :test)
      assert eventually(fn -> Consumer.whereis(ctx.user.id) == nil end)
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp with_host(_ctx) do
    {:ok, user, _} = Accounts.register_user("inbox-#{unique()}", "password-123-abc")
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

  defp observe(ctx, pane, prompt) do
    AgentInbox.observe_awaiting(ctx.user.id, ctx.host.id, pane, %{prompt_text: prompt})
  end

  defp set_capture(ctx, text), do: Agent.update(ctx.capture, fn _ -> text end)

  defp recorded(ctx), do: Agent.get(ctx.sink, & &1)

  defp last_send_keys(ctx) do
    ctx
    |> recorded()
    |> Enum.map(&unwrap_script/1)
    |> Enum.find("", &String.contains?(&1, "send-keys"))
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

  # A tmux host that answers the overview with a fixture (so a watcher works) and the capture
  # with whatever the test set, recording every command so send-keys can be asserted exactly.
  defp recording_tmux_host do
    {:ok, _} = Application.ensure_all_started(:ssh)
    dir = Path.join(System.tmp_dir!(), "termelix_inbox_#{unique()}")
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

  defp unwrap_script("/bin/sh -c " <> quoted) do
    quoted
    |> binary_part(1, byte_size(quoted) - 2)
    |> String.replace("'\\''", "'")
  end

  defp unwrap_script(other), do: other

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
