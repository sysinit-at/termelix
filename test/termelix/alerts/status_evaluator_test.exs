defmodule Termelix.Alerts.StatusEvaluatorTest do
  @moduledoc """
  The evaluator is the driver the engine never had: before it, `host_offline` rules were
  configurable, savable, listable, and could not fire. So the properties worth pinning are
  end-to-end ones — a reachability transition on the bus becomes a firing row — plus the two
  that decide whether the feature is worth anything at 3am:

    * a saved rule claims DURABLE reachability interest, so the host keeps being probed when
      nobody has a browser open;
    * a flapping host does not send a notification per probe interval (cooldown).

  `decide_status/4` is exercised purely alongside, because the direction matching and the
  cooldown gate are where a wrong answer is silent rather than loud.
  """
  use Termelix.DataCase, async: false

  alias Termelix.Alerts
  alias Termelix.Alerts.{Engine, StatusEvaluator}
  alias Termelix.Metrics.Reachability
  alias Termelix.Schema.{AlertRule, Host, User}

  # --- pure decide_status/4 ---------------------------------------------------

  describe "decide_status/4 (pure)" do
    test "an offline transition fires a host_offline rule" do
      rule = status_rule(id: 1, type: "host_offline")

      {state, [fire]} =
        Engine.decide_status([rule], transition(:online, :offline), Engine.initial_state(), 1_000)

      assert fire.message == "Host web-1 is offline"
      assert fire.severity == "critical"
      # No measurement exists for a status change; inventing one would put a meaningless
      # number in the UI.
      assert fire.value == nil
      assert map_size(state.cooldown) == 1
    end

    test "an online transition fires a host_online rule as a recovery, not a critical" do
      rule = status_rule(id: 2, type: "host_online")

      {_state, [fire]} =
        Engine.decide_status([rule], transition(:offline, :online), Engine.initial_state(), 1_000)

      assert fire.message == "Host web-1 is back online"
      assert fire.severity == "info"
    end

    test "direction matters: an offline transition does not fire a host_online rule" do
      rule = status_rule(id: 3, type: "host_online")

      assert {_state, []} =
               Engine.decide_status(
                 [rule],
                 transition(:online, :offline),
                 Engine.initial_state(),
                 1_000
               )
    end

    test "threshold rules are never fired by a status transition" do
      rule = %AlertRule{
        id: 4,
        userId: "u1",
        name: "cpu",
        triggerType: "cpu_threshold",
        thresholdValue: 80.0,
        cooldownMinutes: 15
      }

      assert {_state, []} =
               Engine.decide_status(
                 [rule],
                 transition(:online, :offline),
                 Engine.initial_state(),
                 1_000
               )
    end

    test "a flapping host is suppressed by cooldown, and fires again once it lapses" do
      rule = status_rule(id: 5, type: "host_offline", cooldown: 15)
      t = transition(:online, :offline)

      {state, [_fire]} = Engine.decide_status([rule], t, Engine.initial_state(), 0)
      assert {state, []} = Engine.decide_status([rule], t, state, 60_000)

      # 15 minutes later the host is still a problem and saying so again is correct.
      assert {_state, [_again]} = Engine.decide_status([rule], t, state, 15 * 60_000 + 1)
    end
  end

  # --- end to end over the bus ------------------------------------------------

  describe "a transition on the bus becomes a firing" do
    setup do
      # The evaluator is a singleton and its cooldown map is keyed "<ruleId>:<hostId>" — both
      # of which the sandbox rolls back to 1 for every test. Without clearing it, test two is
      # suppressed by test one's cooldown for a rule that no longer exists. (Production never
      # sees this: ids there are not reused.)
      :sys.replace_state(StatusEvaluator, &%{&1 | engine: Engine.initial_state()})

      user = make_user("alert-#{unique()}")
      host = make_host(user, "web-1")
      %{user: user, host: host}
    end

    test "an enabled host_offline rule fires when the prober reports the host down", %{
      user: user,
      host: host
    } do
      make_rule(user, host, "host_offline")

      broadcast_transition(user, host, :online, :offline)

      [{firing, rule_name}] = firings(user)
      assert firing.hostName == "web-1"
      assert firing.severity == "critical"
      assert firing.message == "Host web-1 is offline"
      assert rule_name == "host down"
    end

    test "a disabled rule does not fire", %{user: user, host: host} do
      make_rule(user, host, "host_offline", enabled: false)

      broadcast_transition(user, host, :online, :offline)

      assert firings(user) == []
    end

    test "a second transition inside the cooldown writes no second firing", %{
      user: user,
      host: host
    } do
      make_rule(user, host, "host_offline")

      broadcast_transition(user, host, :online, :offline)
      broadcast_transition(user, host, :online, :offline)

      assert length(firings(user)) == 1
    end

    test "another user's rule is untouched by this host's transition", %{
      user: user,
      host: host
    } do
      other = make_user("other-#{unique()}")
      other_host = make_host(other, "db-1")
      make_rule(other, other_host, "host_offline")

      broadcast_transition(user, host, :online, :offline)

      assert firings(other) == []
    end

    # A rule with no hostId means "all MY hosts", not "all hosts on this installation".
    # `list_enabled_rules_for_host/1` matched `hostId IS NULL` for ANY owner, so one user's
    # global rule fired on every other user's hosts — writing that host's NAME into the
    # stranger's firing row and pushing it to their notification channels. The engine had no
    # caller when the query was written, which is why nobody had seen it.
    test "a global rule fires only on its OWN owner's hosts", %{user: user, host: host} do
      snooper = make_user("snooper-#{unique()}")

      {:ok, _rule, _} =
        Alerts.create_alert_rule(%{
          userId: snooper.id,
          hostId: nil,
          name: "everything everywhere",
          enabled: true,
          triggerType: "host_offline",
          thresholdValue: nil,
          thresholdDurationSeconds: nil,
          cooldownMinutes: 15,
          channels: [],
          now: iso_now()
        })

      broadcast_transition(user, host, :online, :offline)

      assert firings(snooper) == [],
             "a global rule fired on a host owned by someone else, leaking its name"
    end

    test "a global rule still fires on its owner's own hosts", %{user: user, host: host} do
      {:ok, _rule, _} =
        Alerts.create_alert_rule(%{
          userId: user.id,
          hostId: nil,
          name: "any of mine",
          enabled: true,
          triggerType: "host_offline",
          thresholdValue: nil,
          thresholdDurationSeconds: nil,
          cooldownMinutes: 15,
          channels: [],
          now: iso_now()
        })

      broadcast_transition(user, host, :online, :offline)

      assert [{firing, "any of mine"}] = firings(user)
      assert firing.hostName == "web-1"
    end

    test "a malformed transition does not kill the evaluator", %{user: user, host: host} do
      make_rule(user, host, "host_offline")

      evaluator = Process.whereis(StatusEvaluator)

      Phoenix.PubSub.broadcast(
        Termelix.PubSub,
        Reachability.transitions_topic(),
        {:reachability_transition, %{nonsense: true}}
      )

      # A synchronous call behind the bad message proves it was processed and survived.
      assert StatusEvaluator.rescan() == :ok
      assert Process.whereis(StatusEvaluator) == evaluator

      # And the next good transition still fires.
      broadcast_transition(user, host, :online, :offline)
      assert length(firings(user)) == 1
    end
  end

  describe "durable interest" do
    test "a saved status rule claims a prober that no longer idles out" do
      user = make_user("durable-#{unique()}")
      host = make_host(user, "web-1")
      make_rule(user, host, "host_offline")
      on_exit(fn -> Reachability.stop(user.id) end)

      assert user.id in Alerts.list_status_rule_user_ids()

      StatusEvaluator.rescan()

      pid = Reachability.whereis(user.id)
      assert is_pid(pid)
      assert :sys.get_state(pid).durable?
    end

    test "a user with only threshold rules claims nothing — there is no driver for those" do
      user = make_user("threshold-#{unique()}")
      host = make_host(user, "web-1")
      make_rule(user, host, "cpu_threshold")
      on_exit(fn -> Reachability.stop(user.id) end)

      refute user.id in Alerts.list_status_rule_user_ids()

      StatusEvaluator.rescan()
      refute Reachability.whereis(user.id)
    end

    test "deleting a user's last status rule releases the claim, and the prober idle-stops",
         %{} do
      user = make_user("release-#{unique()}")
      host = make_host(user, "web-1")
      rule = make_rule(user, host, "host_offline")
      on_exit(fn -> Reachability.stop(user.id) end)

      StatusEvaluator.rescan()
      pid = Reachability.whereis(user.id)
      assert :sys.get_state(pid).durable?

      assert Alerts.delete_alert_rule(rule.id, user.id)
      StatusEvaluator.rescan()

      refute :sys.get_state(pid).durable?

      # The idle rule now applies again — age the interest deterministically (as
      # reachability_test.exs does) rather than waiting @idle_shutdown_ms for real.
      ref = Process.monitor(pid)
      :sys.replace_state(pid, &%{&1 | last_touched_at: &1.last_touched_at - 300_000})
      send(pid, :tick)

      assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 5_000
    end

    test "disabling a user's last status rule releases the claim without waiting for a rescan",
         %{} do
      user = make_user("disable-#{unique()}")
      host = make_host(user, "web-1")
      rule = make_rule(user, host, "host_offline")
      on_exit(fn -> Reachability.stop(user.id) end)

      StatusEvaluator.rescan()
      pid = Reachability.whereis(user.id)
      assert :sys.get_state(pid).durable?

      assert {:ok, _updated, _channels} =
               Alerts.update_alert_rule(rule.id, user.id, %{enabled: false, now: iso_now()})

      # No rescan here — Alerts releases the claim synchronously the moment the rule that
      # earned it stops being an active status rule.
      refute :sys.get_state(pid).durable?
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp unique, do: System.unique_integer([:positive])

  # Broadcast, then a synchronous call to the evaluator: the call cannot be served until the
  # transition ahead of it in the mailbox has been handled, so this is a real barrier rather
  # than a sleep hoping the cast landed.
  defp broadcast_transition(user, host, from, to) do
    Phoenix.PubSub.broadcast(
      Termelix.PubSub,
      Reachability.transitions_topic(),
      {:reachability_transition,
       %{
         user_id: user.id,
         host_id: host.id,
         host_name: host.name,
         from: from,
         to: to,
         at_ms: System.system_time(:millisecond)
       }}
    )

    :ok = StatusEvaluator.rescan()
  end

  defp firings(user) do
    {rows, _total} = Alerts.list_alert_firings(%{userId: user.id, limit: 50, offset: 0})
    rows
  end

  defp status_rule(opts) do
    %AlertRule{
      id: Keyword.fetch!(opts, :id),
      userId: "u1",
      name: "rule-#{Keyword.fetch!(opts, :id)}",
      triggerType: Keyword.fetch!(opts, :type),
      cooldownMinutes: Keyword.get(opts, :cooldown, 15)
    }
  end

  defp transition(from, to) do
    %{user_id: "u1", host_id: 5, host_name: "web-1", from: from, to: to, at_ms: 0}
  end

  defp make_rule(user, host, trigger, opts \\ []) do
    {:ok, rule, _} =
      Alerts.create_alert_rule(%{
        userId: user.id,
        hostId: host.id,
        name: "host down",
        enabled: Keyword.get(opts, :enabled, true),
        triggerType: trigger,
        thresholdValue: nil,
        thresholdDurationSeconds: nil,
        cooldownMinutes: 15,
        channels: [],
        now: iso_now()
      })

    rule
  end

  defp make_user(username) do
    Repo.insert!(%User{
      id: Termelix.Id.generate(),
      username: username,
      passwordHash: "x",
      isAdmin: false,
      isOidc: false,
      totpEnabled: false,
      donationModalDismissed: false,
      registeredAt: DateTime.utc_now() |> DateTime.to_iso8601()
    })
  end

  # A closed local port, so any prober this test causes to start answers "offline" at once.
  # A routable-but-dead address would sit in a 5-second TCP connect and make every assertion
  # about the prober race that timeout.
  defp make_host(user, name) do
    Repo.insert!(
      Ecto.Changeset.change(%Host{}, %{
        userId: user.id,
        name: name,
        ip: "127.0.0.1",
        port: closed_port(),
        username: "root",
        authType: "password"
      })
    )
  end

  defp closed_port do
    {:ok, socket} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  defp iso_now, do: DateTime.utc_now() |> DateTime.truncate(:millisecond) |> DateTime.to_iso8601()
end
