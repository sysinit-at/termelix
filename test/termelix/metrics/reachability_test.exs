defmodule Termelix.Metrics.ReachabilityTest do
  @moduledoc """
  The prober moves the reachability loop off the browser and onto the server, so the
  properties worth pinning are the ones that make that move worth doing:

    * one loop per user regardless of how many tabs are open;
    * reads never message the prober, so a probe in flight cannot stall `GET /status`;
    * the FIRST observation is a baseline and fires nothing — otherwise every restart would
      re-announce every offline host as if it had just gone down, and re-fire every alert;
    * a transition reaches both the user's stream and the node-wide evaluator topic;
    * durable interest (an enabled alert rule) does not lapse when the last viewer leaves,
      because a rule about a host going down is worthless if nobody is watching.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts}
  alias Termelix.Metrics.Reachability

  setup do
    {:ok, user, _} = Accounts.register_user("reach-#{unique()}", "password-123-abc")
    on_exit(fn -> Reachability.stop(user.id) end)
    %{user: user}
  end

  defp unique, do: System.unique_integer([:positive])

  # A socket we hold open is a host that is genuinely reachable; closing it makes the host
  # genuinely unreachable. No mocking, and no sleeping on a timer to make it true.
  defp listening_host(user, name \\ "probe") do
    {:ok, socket} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(socket)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: name,
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        connectionType: "ssh"
      })

    {host, socket}
  end

  describe "lifecycle" do
    test "ensure_started/2 is idempotent — a second viewer joins, it does not fork a second loop",
         %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      assert {:ok, pid} = Reachability.ensure_started(user.id)
      assert {:ok, ^pid} = Reachability.ensure_started(user.id)
      assert Reachability.whereis(user.id) == pid
    end

    test "one prober per user, not one per host", %{user: user} do
      {:ok, other, _} = Accounts.register_user("reach-b-#{unique()}", "password-123-abc")
      on_exit(fn -> Reachability.stop(other.id) end)

      {:ok, pid_a} = Reachability.ensure_started(user.id)
      {:ok, pid_b} = Reachability.ensure_started(other.id)

      refute pid_a == pid_b
    end

    test "stop/1 is idempotent and truthful about whether anything was running", %{user: user} do
      refute Reachability.stop(user.id)
      {:ok, _pid} = Reachability.ensure_started(user.id)
      assert Reachability.stop(user.id)
      refute Reachability.stop(user.id)
    end
  end

  describe "observation" do
    test "an open port reads online and a closed one reads offline", %{user: user} do
      {host, socket} = listening_host(user)
      host_id = host.id

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      {:ok, _pid} = Reachability.ensure_started(user.id)

      assert_receive {:reachability_snapshot, _user, %{^host_id => :online}, _at}, 10_000

      :gen_tcp.close(socket)
      Reachability.poll_now(user.id)

      assert_receive {:reachability_snapshot, _user, %{^host_id => :offline}, _at}, 10_000
    end

    test "the snapshot is readable from ETS without messaging the prober", %{user: user} do
      {host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      {:ok, pid} = Reachability.ensure_started(user.id)
      assert_receive {:reachability_snapshot, _u, _s, _at}, 10_000

      # Wedge the prober: a `:sys.suspend`ed process answers no messages at all. The read must
      # still work, because that is the entire reason the snapshot lives in ETS.
      :sys.suspend(pid)

      try do
        assert {:ok, statuses, age_ms} = Reachability.snapshot(user.id)
        assert statuses[host.id] == :online
        assert age_ms >= 0
      after
        :sys.resume(pid)
      end
    end

    test "snapshot/1 is a miss for a user who has never been probed" do
      assert Reachability.snapshot("never-probed-#{unique()}") == :miss
    end
  end

  describe "transitions" do
    test "the first observation is a baseline: a snapshot, but no transition", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.transitions_topic())

      {:ok, _pid} = Reachability.ensure_started(user.id)

      assert_receive {:reachability_snapshot, _u, _s, _at}, 10_000
      refute_receive {:reachability_transition, _}, 200
    end

    test "a change publishes a transition to the user topic AND the node-wide topic",
         %{user: user} do
      {host, socket} = listening_host(user, "goes-down")
      host_id = host.id

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.transitions_topic())

      {:ok, _pid} = Reachability.ensure_started(user.id)
      assert_receive {:reachability_snapshot, _u, %{^host_id => :online}, _at}, 10_000

      :gen_tcp.close(socket)
      Reachability.poll_now(user.id)

      # Once for the per-user stream, once for the evaluator's global topic.
      assert_receive {:reachability_transition,
                      %{host_id: ^host_id, from: :online, to: :offline, host_name: "goes-down"}},
                     10_000

      assert_receive {:reachability_transition,
                      %{host_id: ^host_id, from: :online, to: :offline}},
                     10_000
    end

    test "a loop of poll_now collapses into one sweep per floor, and still observes", %{
      user: user
    } do
      {host, socket} = listening_host(user)
      host_id = host.id

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      {:ok, pid} = Reachability.ensure_started(user.id)
      assert_receive {:reachability_snapshot, _u, %{^host_id => :online}, _at}, 10_000

      :gen_tcp.close(socket)

      # A client hammering /refresh. Each of these cancels the pending timer, so without a
      # floor they would each start a full fleet sweep immediately.
      for _ <- 1..50, do: Reachability.poll_now(user.id)

      # The request is brought forward rather than dropped: the transition still arrives.
      assert_receive {:reachability_snapshot, _u, %{^host_id => :offline}, _at}, 10_000
      assert Process.alive?(pid)
    end

    test "an unchanged observation publishes nothing", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      {:ok, _pid} = Reachability.ensure_started(user.id)
      assert_receive {:reachability_snapshot, _u, _s, _at}, 10_000

      Reachability.poll_now(user.id)
      refute_receive {:reachability_snapshot, _u, _s, _at}, 500
    end
  end

  describe "interest" do
    test "a prober with only viewer interest stops once that interest lapses", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      {:ok, pid} = Reachability.ensure_started(user.id, :viewer)
      ref = Process.monitor(pid)

      # Age the interest rather than waiting two minutes for it to age itself.
      :sys.replace_state(pid, &%{&1 | last_touched_at: &1.last_touched_at - 300_000})
      send(pid, :tick)

      assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 5_000
    end

    test "durable interest never lapses — an alert rule outlives every viewer", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      {:ok, pid} = Reachability.ensure_started(user.id, :durable)
      ref = Process.monitor(pid)

      :sys.replace_state(pid, &%{&1 | last_touched_at: &1.last_touched_at - 300_000})
      send(pid, :tick)

      refute_receive {:DOWN, ^ref, :process, ^pid, _}, 1_000
      assert Process.alive?(pid)
    end

    test "interest only strengthens: a durable claim survives a later viewer start",
         %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      {:ok, pid} = Reachability.ensure_started(user.id, :durable)
      {:ok, ^pid} = Reachability.ensure_started(user.id, :viewer)

      assert :sys.get_state(pid).durable?
    end

    test "a viewer prober is promoted when an alert rule claims it", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      {:ok, pid} = Reachability.ensure_started(user.id, :viewer)
      refute :sys.get_state(pid).durable?

      {:ok, ^pid} = Reachability.ensure_started(user.id, :durable)
      assert :sys.get_state(pid).durable?
    end
  end

  describe "cache hygiene" do
    test "sweep_expired/1 drops observations past the TTL but keeps fresh ones", %{user: user} do
      {_host, socket} = listening_host(user)
      on_exit(fn -> :gen_tcp.close(socket) end)

      Phoenix.PubSub.subscribe(Termelix.PubSub, Reachability.topic(user.id))
      {:ok, _pid} = Reachability.ensure_started(user.id)
      assert_receive {:reachability_snapshot, _u, _s, _at}, 10_000

      assert Reachability.sweep_expired() == 0
      assert {:ok, _statuses, _age} = Reachability.snapshot(user.id)

      # Sweep from far enough in the future that every row is past its TTL.
      assert Reachability.sweep_expired(System.system_time(:millisecond) + 3_600_000) >= 1
      assert Reachability.snapshot(user.id) == :miss
    end
  end
end
