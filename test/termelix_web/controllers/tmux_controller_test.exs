defmodule TermelixWeb.TmuxControllerTest.StubWatcher do
  @moduledoc """
  A watcher that is only a snapshot and a mailbox.

  The controller's freshness decision is a comparison against an `age_ms` the real watcher
  stamps from its own clock, so driving it with a real watcher would mean sleeping until a
  snapshot aged — a racy check for a rule that is not about timing at all. Registering this
  under the watcher's own registry key makes `ensure_started/2` adopt it and lets each test
  state the age it is asking about.

  It also reports `:touch` casts to the test, which is the only way to observe the interest
  that keeps a real watcher from idling out.
  """
  use GenServer

  @registry Termelix.Tmux.WatcherRegistry

  def start_link({user_id, host_id, reply, test_pid}) do
    GenServer.start_link(__MODULE__, {reply, test_pid},
      name: {:via, Registry, {@registry, {user_id, host_id}, %{user_id: user_id}}}
    )
  end

  @impl true
  def init(state), do: {:ok, state}

  @impl true
  def handle_call(:snapshot, _from, {reply, _test_pid} = state), do: {:reply, reply, state}

  @impl true
  def handle_cast(:touch, {_reply, test_pid} = state) do
    send(test_pid, :touched)
    {:noreply, state}
  end

  def handle_cast(_other, state), do: {:noreply, state}
end

defmodule TermelixWeb.TmuxControllerTest do
  @moduledoc """
  The polled overview, served from `Termelix.Tmux.Watcher` instead of from an SSH exec per HTTP
  request.

  The watcher already polls each host on a timer for the SSE stream, so "one exec per interval
  per host regardless of viewer count" was only ever true of subscribers: every open monitor tab
  still bought its own exec every 10 s from this route. The properties worth pinning are the ones
  that make moving it onto the watcher safe rather than merely cheaper:

    * a fresh snapshot answers the poll and no SSH happens at all;
    * a stale one does NOT, because a cached screen presented as current is worse than a slow
      one — and the same for a watcher that has not observed anything yet;
    * the body is identical whichever path served it, since the SPA is an upstream fork and this
      route's JSON is its contract;
    * the poll counts as interest, or the watcher it depends on idles out from under it;
    * and the cache is consulted after the host gate, never instead of it.

  Everything runs against a throwaway in-VM `:ssh` daemon whose `{exec, {:direct, fun}}` handler
  fakes tmux and counts how many times it is asked — the counter is what turns "served from
  cache" from an assertion about the body into an assertion about the SSH.
  """
  use TermelixWeb.ConnCase, async: false

  alias Termelix.{Accounts, Hosts, RateLimiter, Tmux}
  alias Termelix.Tmux.Watcher
  alias TermelixWeb.TmuxController
  alias TermelixWeb.TmuxControllerTest.StubWatcher

  @sep "<<TMX>>"

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssh)

    dir = Path.join(System.tmp_dir!(), "termelix_tmux_ctl_#{System.unique_integer([:positive])}")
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

    # One counter, incremented by the exec handler in whatever process OTP runs it in. A
    # `:counters` ref is shared across processes by design, which a test-process message would
    # not be for an exec that happens on a watcher's own timer.
    execs = :counters.new(1, [])

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, fn command -> count_exec(execs, command) end}
      )

    on_exit(fn ->
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    %{port: daemon_port(daemon), execs: execs}
  end

  setup %{port: port, execs: execs} do
    {token, user} = register_and_login("tmx-#{System.unique_integer([:positive])}", "sw0rdfish!!")
    host_id = create_host(token, port: port)

    # Watchers outlive the test that started them, and their next tick would reach for a Repo
    # whose sandbox owner is gone — a crash loop against the supervisor's restart intensity,
    # blamed on whichever test happened to be running.
    on_exit(fn -> Watcher.stop_user_watchers(user.id) end)

    :counters.put(execs, 1, 0)
    %{user: user, token: token, host_id: host_id}
  end

  # The interval a healthy, quiet watcher polls at — the rung the freshness bound has to cover,
  # asked of the watcher so this file does not carry a second copy of the ladder.
  defp quiet_interval_ms,
    do: Watcher.interval_ms(%{failures: 0, last_change_at: nil, states: %{}})

  describe "a fresh snapshot answers the poll" do
    test "no SSH exec happens at all", %{user: user, host_id: id, execs: execs} do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})
      :counters.put(execs, 1, 0)

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      assert resp["available"] == true
      assert "work" in Enum.map(resp["sessions"], & &1["name"])

      # The whole point. Before this, every poll of every tab was one connection.
      assert :counters.get(execs, 1) == 0
    end

    test "a snapshot exactly one quiet interval old is still fresh", %{
      user: user,
      host_id: id,
      execs: execs
    } do
      # A quiet host is polled every 30 s. A bound tighter than its own interval would miss on
      # most of the SPA's 10 s polls and put the per-request exec straight back — the failure
      # this endpoint would degrade into while still looking like it had a cache.
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: quiet_interval_ms())})
      :counters.put(execs, 1, 0)

      user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      assert :counters.get(execs, 1) == 0
    end

    test "several polls of the same host still cost nothing", %{
      user: user,
      host_id: id,
      execs: execs
    } do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})
      :counters.put(execs, 1, 0)

      for _viewer <- 1..5 do
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)
      end

      # "One exec per interval per host regardless of viewer count" is the claim; five viewers
      # adding five execs is exactly how it used to be false.
      assert :counters.get(execs, 1) == 0
    end
  end

  describe "a snapshot the watcher cannot vouch for is not served" do
    test "past the freshness bound the poll goes to the host", %{
      user: user,
      host_id: id,
      execs: execs
    } do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 2 * quiet_interval_ms() + 1)})
      :counters.put(execs, 1, 0)

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      assert resp["available"] == true
      # A failing host backs the watcher off to five minutes while its last good observation
      # keeps aging. Serving that would show a five-minute-old screen as current.
      assert :counters.get(execs, 1) == 1
    end

    test "a miss — nothing observed yet — falls through to a live exec", %{
      user: user,
      host_id: id,
      execs: execs
    } do
      stub_watcher(user, id, :miss)
      :counters.put(execs, 1, 0)

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      assert resp["available"] == true
      assert :counters.get(execs, 1) == 1
    end

    test "a live fallback still classifies the host's own errors", %{user: user, token: token} do
      # Nothing about the cache may swallow the 503 the poll used to produce: the watcher has no
      # snapshot for an unreachable host, so this is the ordinary path through the fallback.
      id = create_host(token, port: 1)

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(503)

      assert resp["code"] == "HOST_UNREACHABLE"
    end
  end

  describe "the response shape does not depend on which path served it" do
    test "a cached body equals a live body for the same host state", %{
      user: user,
      token: token,
      port: port
    } do
      # Two hosts, one fake daemon, so the observed state is identical by construction. One is
      # watched (answered from the snapshot), the other is not (answered live).
      watched = create_host(token, port: port)
      unwatched = create_host(token, port: port)

      Phoenix.PubSub.subscribe(Termelix.PubSub, Watcher.user_topic(user.id))
      {:ok, _pid} = Watcher.ensure_started(user.id, watched)
      assert_receive {:tmux_state, ^watched, _snapshot}, 10_000

      cached =
        user
        |> user_conn()
        |> TmuxController.overview(%{"hostId" => watched})
        |> json_response(200)

      live =
        user
        |> user_conn()
        |> TmuxController.overview(%{"hostId" => unwatched})
        |> json_response(200)

      assert cached == live
    end

    test "the watcher's per-pane verdict does not leak into the body", %{user: user, host_id: id} do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      panes =
        resp["sessions"]
        |> Enum.flat_map(& &1["windows"])
        |> Enum.flat_map(& &1["panes"])

      assert panes != []

      # `activity`/`activityEvidence` are the watcher's, not this route's. A field that appears
      # only when the cache happens to be warm is a shape that flickers, and whoever comes to
      # depend on it will do so by accident.
      for pane <- panes do
        refute Map.has_key?(pane, "activity")
        refute Map.has_key?(pane, "activityEvidence")
        # What the SPA does read is still there.
        assert Map.has_key?(pane, "status")
      end
    end

    test "the snapshot's own bookkeeping stays out of the body", %{user: user, host_id: id} do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      assert Enum.sort(Map.keys(resp)) == ["available", "sessions"]
    end
  end

  describe "the poll is interest" do
    test "polling touches the watcher, so an open monitor keeps its loop alive", %{
      user: user,
      host_id: id
    } do
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})

      user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      # The watcher stops itself after two minutes with no subscriber and no waiter. Without
      # this, a monitor tab whose SSE stream is closed would poll a loop that expired under it —
      # and every poll after that would be a live exec again.
      assert_receive :touched, 1_000
    end

    test "a poll that falls through to SSH touches it too", %{user: user, host_id: id} do
      stub_watcher(user, id, :miss)

      user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(200)

      # The miss is exactly when the watcher is youngest and most likely to be dropped for lack
      # of interest, so this is the case that must not be skipped.
      assert_receive :touched, 1_000
    end
  end

  describe "the cache is consulted after the host gate, not instead of it" do
    test "a monitor-disabled host is still 403 with a warm snapshot", %{
      user: user,
      token: token,
      port: port
    } do
      id = create_host(token, port: port, enable_tmux_monitor: false)
      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})

      resp =
        user |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(403)

      assert resp["error"] =~ "not enabled"
    end

    test "another user's host is 404 even when its owner has a snapshot", %{
      user: user,
      host_id: id
    } do
      {_token, other} =
        register_and_login("tmx-o-#{System.unique_integer([:positive])}", "sw0rdfish!!")

      stub_watcher(user, id, {:ok, snapshot(user, id, age_ms: 0)})

      resp =
        other |> user_conn() |> TmuxController.overview(%{"hostId" => id}) |> json_response(404)

      assert resp["error"] == "Host not found"
    end
  end

  # The browser door called `Orchestrator.wait/4` with no slot: each call holds a connection for
  # up to fifteen minutes, and only the agent door had the ceilings.
  describe "the wait route holds the same wait slots as the agent door" do
    setup %{user: user} do
      on_exit(fn ->
        for k <- [:node, {:user, user.id}, {:pane, user.id, "%1"}] do
          :ets.delete(:termelix_agent_waits, k)
        end
      end)
    end

    test "a ninth wait of one user is 429 and holds nothing", %{user: user, host_id: id} do
      # The first claim makes the table.
      :ok = Termelix.Agent.with_wait_slot(user.id, "%9", fn -> :ok end)
      :ets.insert(:termelix_agent_waits, {{:user, user.id}, 8})

      resp =
        user
        |> user_conn()
        |> TmuxController.wait(%{"hostId" => id, "paneId" => "%1", "timeoutMs" => 50})
        |> json_response(429)

      assert resp["error"] == "Too many concurrent waits"
      assert :ets.lookup(:termelix_agent_waits, {:user, user.id}) == [{{:user, user.id}, 8}]
    end

    test "a wait gives its slot back when it ends", %{user: user, host_id: id} do
      user
      |> user_conn()
      |> TmuxController.wait(%{"hostId" => id, "paneId" => "%1", "timeoutMs" => 50})
      |> json_response(200)

      assert :ets.lookup(:termelix_agent_waits, {:user, user.id}) == []
      assert :ets.lookup(:termelix_agent_waits, {:pane, user.id, "%1"}) == []
    end
  end

  describe "the orchestration budget also gates search, metrics, and the mutating actions" do
    test "search past the budget is 429, matching the orchestration verbs' envelope", %{
      user: user,
      host_id: id
    } do
      for _ <- 1..60, do: RateLimiter.record_orchestrate(user.id, id)

      resp =
        user
        |> user_conn()
        |> TmuxController.search(%{"hostId" => id, "q" => "vim"})
        |> json_response(429)

      assert resp["error"] == "Too many tmux commands for this host"
    end

    test "kill past the budget is 429 too, not a live SSH attempt", %{
      user: user,
      host_id: id,
      execs: execs
    } do
      for _ <- 1..60, do: RateLimiter.record_orchestrate(user.id, id)
      :counters.put(execs, 1, 0)

      resp =
        user
        |> user_conn()
        |> TmuxController.kill(%{"hostId" => id, "sessionName" => "work"})
        |> json_response(429)

      assert resp["error"] == "Too many tmux commands for this host"
      assert :counters.get(execs, 1) == 0
    end
  end

  # --- fixtures ---------------------------------------------------------------

  defp stub_watcher(user, host_id, reply) do
    start_supervised!(
      {StubWatcher, {user.id, host_id, reply, self()}},
      id: {:stub_watcher, host_id}
    )
  end

  # A snapshot as the watcher builds one: a real overview off the fake daemon, plus the fields
  # the watcher adds (a per-pane verdict, its own host id and observation clock) and the `age_ms`
  # it stamps on the way out. Faking the overview instead would test the controller against a
  # shape nothing produces.
  defp snapshot(user, host_id, opts) do
    host = Hosts.get_for_user(host_id, user.id)
    {:ok, overview} = Tmux.overview(host, user.id)

    overview
    |> Map.update!(:sessions, fn sessions -> Enum.map(sessions, &classify_session/1) end)
    |> Map.put(:host_id, host_id)
    |> Map.put(:observed_at, System.monotonic_time(:millisecond))
    |> Map.put(:age_ms, Keyword.fetch!(opts, :age_ms))
  end

  defp classify_session(session) do
    Map.update!(session, :windows, fn windows ->
      Enum.map(windows, fn window ->
        Map.update!(window, :panes, fn panes ->
          Enum.map(panes, fn pane ->
            pane
            |> Map.put(:activity, :idle)
            |> Map.put(:activityEvidence, ["shell prompt"])
          end)
        end)
      end)
    end)
  end

  defp count_exec(execs, command) do
    :counters.add(execs, 1, 1)
    fake_tmux(command)
  end

  # One session, three panes, one of which has a prompt on screen — enough for the overview
  # pipeline (sections, ps-driven status, screen tails) without restating the whole fixture
  # `Termelix.TmuxTest` already owns.
  defp fake_tmux(_command) do
    line = fn fields -> Enum.join(fields, @sep) <> "\n" end

    {:ok,
     "===TERMELIX-TMUX:version===\ntmux 3.4\n" <>
       "===TERMELIX-TMUX:sessions===\n" <>
       line.(["work", "1710000000", "1710000500", "1"]) <>
       "===TERMELIX-TMUX:windows===\n" <>
       line.(["work", "0", "1", "editor"]) <>
       "===TERMELIX-TMUX:panes===\n" <>
       line.(["work", "0", "%0", "0", "1234", "1", "80", "24", "vim", "/home/tester", "e"]) <>
       line.(["work", "0", "%1", "1", "1250", "0", "80", "24", "bash", "/home/tester", "s"]) <>
       line.(["work", "0", "%2", "2", "1300", "0", "80", "24", "htop", "/home/tester", "p"]) <>
       "===TERMELIX-TMUX:ps===\n" <>
       "  1234     1 42.0  2.0  8000 vim\n" <>
       "  1250     1  0.0  0.1  1000 bash\n" <>
       "  1300     1  0.5  0.3  2000 htop\n" <>
       "===TERMELIX-TMUX:tails===\n" <>
       "===TERMELIX-TMUX:pane:%0===\n~/src/app\n" <>
       "===TERMELIX-TMUX:pane:%1===\nApplying migration...\nDo you want to proceed? [y/N]\n" <>
       "===TERMELIX-TMUX:pane:%2===\n  PID USER      PR  NI\n"}
  end

  # --- helpers ----------------------------------------------------------------

  defp user_conn(user) do
    build_conn()
    |> Plug.Conn.assign(:current_user_id, user.id)
    |> Plug.Conn.assign(:current_user, user)
  end

  defp register_and_login(username, password) do
    conn = build_conn()
    conn |> post("/users/create", %{username: username, password: password}) |> json_response(200)
    login = post(conn, "/users/login", %{username: username, password: password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp create_host(token, opts) do
    body = %{
      name: "tmux-target",
      ip: "127.0.0.1",
      port: Keyword.fetch!(opts, :port),
      username: "tester",
      connectionType: "ssh",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: Keyword.get(opts, :enable_tmux_monitor, true)
    }

    %{"id" => id} =
      build_conn()
      |> put_req_header("authorization", "Bearer #{token}")
      |> put_req_header("content-type", "application/json")
      |> post("/host/db/host", Jason.encode!(body))
      |> json_response(200)

    id
  end

  defp daemon_port(daemon) do
    case :ssh.daemon_info(daemon) do
      {:ok, info} when is_list(info) -> :proplists.get_value(:port, info)
      {:ok, info} when is_map(info) -> Map.get(info, :port)
    end
  end
end
