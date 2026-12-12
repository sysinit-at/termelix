defmodule Termelix.LoginProtectionTest do
  @moduledoc """
  The DB-backed brute-force protection context. Time is injected (`now:` / the `now` param) so
  windows and expiries advance instantly instead of sleeping. `async: false` because the layer
  touches a VM-global named ETS cache and settings; `Termelix.DataCase` resets both between
  tests. Times are anchored on `DateTime.utc_now/0` so every expiry stays in the real future,
  where the cache's own 60s wall-clock sweep can never reach it mid-test.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Audit, LoginProtection, Settings}
  alias Termelix.LoginProtection.Cache
  alias Termelix.Schema.{FailedLoginAttempt, IpBlock, UserLockout}

  @pw "password-123-abc"

  setup do
    # A fresh sandbox has no users; the very first registration would otherwise become admin.
    %{now: DateTime.utc_now()}
  end

  describe "IP block" do
    test "an IP is blocked once it crosses the per-IP threshold", %{now: t0} do
      set("lp_ip_max_attempts", 3)
      ip = "203.0.113.7"

      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)
      # Below the threshold: still allowed.
      assert :ok = LoginProtection.check(ip, "ghost", t0)

      fail(ip, "ghost", t0)
      assert {:blocked, seconds} = LoginProtection.check(ip, "ghost", t0)
      assert seconds > 0
    end

    test "an exempt IP is never blocked, but its accounts still lock", %{now: t0} do
      # A shared/SNAT address: an attempt count there is not attributable to one person, so
      # blocking it punishes everyone behind it. The per-ACCOUNT lockout is the protection that
      # still applies, and must keep working.
      set("lp_ip_max_attempts", 2)
      set("lp_user_max_attempts", 2)
      set("lp_ip_block_exempt", "172.18.0.1, 10.0.0.9")
      ip = "172.18.0.1"
      user = make_user()

      Enum.each(1..4, fn _ -> fail(ip, user.username, t0) end)

      # No IP block row at all — not merely an inactive one.
      refute Repo.get_by(IpBlock, remoteIp: ip)
      # ...but the account itself is locked, which is the right protection for a shared source.
      assert {:locked, _} = LoginProtection.check(ip, user.username, t0)
      # A different account from the same shared address is unaffected.
      assert :ok = LoginProtection.check(ip, "someone-else", t0)
    end

    test "exempting an ALREADY-blocked address releases it", %{now: t0} do
      # Checking the exemption only where blocks are created left an existing block in force — and
      # reloaded from the table on restart — so the operator's remedy did nothing for the outage
      # they were trying to end. Exempting has to RELEASE, not merely stop the next one forming.
      set("lp_ip_max_attempts", 2)
      ip = "203.0.113.77"

      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)
      assert {:blocked, _} = LoginProtection.check(ip, "ghost", t0)

      set("lp_ip_block_exempt", ip)

      # Released immediately: the exemption is consulted before any block state.
      assert :ok = LoginProtection.check(ip, "ghost", t0)

      # The block row is deliberately LEFT ALONE. Deleting it here would put a write on the
      # authentication path and race block creation; nothing consults it while the address is
      # exempt, so it is inert and ages out. Removing the exemption re-applies it if still live,
      # which is the honest outcome — the operator withdrew the exemption, and the block was real.
      assert Repo.get_by(IpBlock, remoteIp: ip)
      Settings.delete("lp_ip_block_exempt")
      assert {:blocked, _} = LoginProtection.check(ip, "ghost", t0)
    end

    test "the admin listing says an exempt block is not enforced", %{now: t0} do
      # The retained row must not read as an active block while logins from that address succeed:
      # a report that contradicts the behaviour is worse than no report. It stays listed, flagged.
      set("lp_ip_max_attempts", 2)
      ip = "203.0.113.88"
      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)

      assert %{ip_blocks: [block]} = LoginProtection.list_active(t0)
      assert block.enforced
      refute block.exempt

      set("lp_ip_block_exempt", ip)

      assert %{ip_blocks: [block]} = LoginProtection.list_active(t0)
      assert block.exempt
      refute block.enforced
      # ...and it really is not enforced.
      assert :ok = LoginProtection.check(ip, "ghost", t0)

      # The master switch has the same obligation: with the layer off, `check/3` permits every
      # login, so nothing is enforced no matter what the rows say.
      Settings.delete("lp_ip_block_exempt")
      set("lp_enabled", false)

      assert %{ip_blocks: [block]} = LoginProtection.list_active(t0)
      refute block.enforced
      assert :ok = LoginProtection.check(ip, "ghost", t0)
    end

    test "an exempt IP with no block does NO database work", %{now: t0} do
      # `check/3` is on the authentication hot path and is documented as a lock-free ETS read.
      # Releasing unconditionally turned every login from an exempt address into a synchronous
      # write against a single-writer SQLite — a cost paid forever for a row that exists at most
      # once. With nothing cached there is nothing to release, so nothing should be written.
      set("lp_ip_block_exempt", "172.18.0.1")

      # A write would need the sandbox connection; assert the cheap observable instead — the check
      # answers, and no row is created or touched.
      assert :ok = LoginProtection.check("172.18.0.1", "someone", t0)
      assert Repo.aggregate(IpBlock, :count, :id) == 0
    end

    test "a non-exempt IP alongside an exempt one still blocks", %{now: t0} do
      set("lp_ip_max_attempts", 2)
      set("lp_ip_block_exempt", "172.18.0.1")
      ip = "203.0.113.44"

      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)

      assert {:blocked, _} = LoginProtection.check(ip, "ghost", t0)
    end

    test "the IP check precedes the user check (no user-existence oracle)", %{now: t0} do
      set("lp_ip_max_attempts", 2)
      ip = "203.0.113.9"

      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)

      # A brand-new, never-seen username is still blocked, because the IP is checked first.
      assert {:blocked, _} = LoginProtection.check(ip, "never-typed-before", t0)
    end

    test "re-offense escalates the backoff; a cooldown-reset gap drops it back to 1", %{now: t0} do
      set("lp_ip_max_attempts", 3)
      ip = "203.0.113.20"

      # Round 1 → block_count 1, base duration.
      Enum.each(1..3, fn _ -> fail(ip, "ghost", t0) end)
      assert Repo.get_by(IpBlock, remoteIp: ip).blockCount == 1
      assert {:blocked, dur1} = LoginProtection.check(ip, "ghost", t0)

      # Round 2, after the first block lapsed but well within the cooldown-reset window → the
      # count escalates and the duration grows.
      t1 = DateTime.add(t0, 1900, :second)
      Enum.each(1..3, fn _ -> fail(ip, "ghost", t1) end)
      assert Repo.get_by(IpBlock, remoteIp: ip).blockCount == 2
      assert {:blocked, dur2} = LoginProtection.check(ip, "ghost", t1)
      assert dur2 > dur1

      # Round 3, after a gap longer than the cooldown-reset window → block_count resets to 1 and
      # the duration falls back to the base.
      t2 = DateTime.add(t1, 86_500, :second)
      Enum.each(1..3, fn _ -> fail(ip, "ghost", t2) end)
      assert Repo.get_by(IpBlock, remoteIp: ip).blockCount == 1
      assert {:blocked, dur3} = LoginProtection.check(ip, "ghost", t2)
      assert dur3 == dur1
    end

    test "a block past its expiry is inactive", %{now: t0} do
      set("lp_ip_max_attempts", 3)
      set("lp_ip_block_base_seconds", 100)
      ip = "203.0.113.30"

      Enum.each(1..3, fn _ -> fail(ip, "ghost", t0) end)
      assert {:blocked, _} = LoginProtection.check(ip, "ghost", t0)

      later = DateTime.add(t0, 101, :second)
      assert :ok = LoginProtection.check(ip, "ghost", later)
    end

    test "creating a block writes an audit row", %{now: t0} do
      set("lp_ip_max_attempts", 2)
      ip = "203.0.113.40"

      fail(ip, "ghost", t0)
      fail(ip, "ghost", t0)

      %{logs: [row]} =
        Audit.list_page(%{filters: %{action: "login_ip_blocked"}, limit: 10, offset: 0})

      assert row.resourceType == "ip_block"
      assert row.resourceId == ip
    end
  end

  describe "user lockout" do
    test "a real, non-admin account is locked once it crosses the per-user threshold", %{now: t0} do
      set("lp_user_max_attempts", 3)
      user = make_user()
      ip = "198.51.100.1"

      Enum.each(1..3, fn _ -> fail(ip, user.username, t0) end)

      assert {:locked, seconds} = LoginProtection.check(ip, user.username, t0)
      assert seconds > 0
    end

    test "an admin is never locked, though the IP still counts", %{now: t0} do
      set("lp_user_max_attempts", 3)
      set("lp_ip_max_attempts", 3)
      admin = make_user(admin: true)
      ip = "198.51.100.2"

      Enum.each(1..3, fn _ -> fail(ip, admin.username, t0) end)

      # No lockout for the admin account...
      assert Repo.get_by(UserLockout, usernameLower: String.downcase(admin.username)) == nil
      # ...but the failed attempts still counted toward the IP block.
      assert {:blocked, _} = LoginProtection.check(ip, admin.username, t0)
    end

    test "an admin IS lockable once the exemption is turned off", %{now: t0} do
      set("lp_user_max_attempts", 3)
      set("lp_user_exempt_admins", "false")
      admin = make_user(admin: true)
      ip = "198.51.100.3"

      Enum.each(1..3, fn _ -> fail(ip, admin.username, t0) end)

      assert Repo.get_by(UserLockout, usernameLower: String.downcase(admin.username)) != nil
    end

    test "a nonexistent username never creates a lockout but still counts toward the IP block",
         %{now: t0} do
      set("lp_user_max_attempts", 3)
      set("lp_ip_max_attempts", 3)
      ip = "198.51.100.4"

      Enum.each(1..3, fn _ -> fail(ip, "no-such-user", t0) end)

      assert Repo.get_by(UserLockout, usernameLower: "no-such-user") == nil
      assert {:blocked, _} = LoginProtection.check(ip, "no-such-user", t0)
    end

    test "attempts in any case accumulate under one lockout key; a check in any case sees it",
         %{now: t0} do
      set("lp_user_max_attempts", 3)
      make_user(username: "Alice")
      ip = "198.51.100.5"

      # Mixed case; the threshold-crossing attempt uses the registered case so the lookup finds
      # the account, but every row lands under `username_lower = "alice"`.
      fail(ip, "alice", t0)
      fail(ip, "ALICE", t0)
      fail(ip, "Alice", t0)

      assert Repo.get_by(UserLockout, usernameLower: "alice") != nil

      assert {:locked, _} = LoginProtection.check(ip, "alice", t0)
      assert {:locked, _} = LoginProtection.check(ip, "ALICE", t0)
      assert {:locked, _} = LoginProtection.check(ip, "Alice", t0)
    end

    test "a manual-unlock policy stores a NULL expiry and check reports :manual", %{now: t0} do
      set("lp_user_max_attempts", 3)
      set("lp_user_lockout_manual", "true")
      user = make_user()
      ip = "198.51.100.6"

      Enum.each(1..3, fn _ -> fail(ip, user.username, t0) end)

      assert %UserLockout{expiresAt: nil} = Repo.get_by(UserLockout, usernameLower: user.username)
      assert {:locked, :manual} = LoginProtection.check(ip, user.username, t0)
    end
  end

  describe "clear/3 (successful login) — the anti-bug scope" do
    test "a success for (ipA, userX) clears only userX; userY and the ipA block survive",
         %{now: t0} do
      set("lp_ip_max_attempts", 3)
      set("lp_user_max_attempts", 2)
      user_x = make_user()
      user_y = make_user()
      ip_a = "192.0.2.100"

      # Lock userX (2 failures), then userY (2 failures). The 3rd failure overall trips the ipA
      # block; by the end all three protections exist.
      fail(ip_a, user_x.username, t0)
      fail(ip_a, user_x.username, t0)
      fail(ip_a, user_y.username, t0)
      fail(ip_a, user_y.username, t0)

      assert Repo.get_by(IpBlock, remoteIp: ip_a) != nil
      assert Repo.get_by(UserLockout, usernameLower: user_x.username) != nil
      assert Repo.get_by(UserLockout, usernameLower: user_y.username) != nil

      LoginProtection.clear(ip_a, user_x.username, t0)

      # userX's attempts and lockout are gone...
      assert attempt_count(ip_a, user_x.username) == 0
      assert Repo.get_by(UserLockout, usernameLower: user_x.username) == nil
      assert Cache.get_user(user_x.username) == nil

      # ...while userY's attempts and lockout, and the ipA block, are untouched.
      assert attempt_count(ip_a, user_y.username) == 2
      assert Repo.get_by(UserLockout, usernameLower: user_y.username) != nil
      assert Repo.get_by(IpBlock, remoteIp: ip_a) != nil

      # Behaviourally: userX is free from a different IP, userY is still locked, ipA still blocks.
      assert :ok = LoginProtection.check("9.9.9.9", user_x.username, t0)
      assert {:locked, _} = LoginProtection.check("9.9.9.9", user_y.username, t0)
      assert {:blocked, _} = LoginProtection.check(ip_a, "anyone", t0)
    end
  end

  describe "prune/1" do
    test "removes attempts and lapsed blocks/lockouts past their horizon, keeps live ones",
         %{now: t0} do
      set("lp_retention_days", 30)

      old_attempt_at = t0 |> DateTime.add(-31 * 86_400, :second)
      recent_attempt_at = t0 |> DateTime.add(-1 * 86_400, :second)

      fail("203.0.113.50", "ghost", old_attempt_at)
      fail("203.0.113.50", "ghost", recent_attempt_at)

      # Past the 24h prune grace: dead weight, no longer even shown as "recently lifted".
      long_lapsed_ip = insert_ip_block("203.0.113.60", t0 |> DateTime.add(-25 * 3600, :second))
      # Lapsed, but still inside the grace window: kept for now.
      just_lapsed_ip = insert_ip_block("203.0.113.61", t0 |> DateTime.add(-1 * 3600, :second))
      # Still active: must never be pruned regardless of age.
      active_ip = insert_ip_block("203.0.113.62", t0 |> DateTime.add(3600, :second))

      long_lapsed_user =
        insert_user_lockout("stale-user", t0 |> DateTime.add(-25 * 3600, :second))

      just_lapsed_user =
        insert_user_lockout("recent-user", t0 |> DateTime.add(-1 * 3600, :second))

      active_user = insert_user_lockout("locked-user", t0 |> DateTime.add(3600, :second))
      # Manual lockouts (NULL expiresAt) never expire and must survive untouched.
      manual_user = insert_user_lockout("manual-user", nil)

      assert %{attempts: 1, ip_blocks: 1, user_lockouts: 1} = LoginProtection.prune(t0)

      # The old attempt is gone, the recent one survives.
      assert attempt_count("203.0.113.50", "ghost") == 1

      refute Repo.get(IpBlock, long_lapsed_ip.id)
      assert Repo.get(IpBlock, just_lapsed_ip.id)
      assert Repo.get(IpBlock, active_ip.id)

      refute Repo.get(UserLockout, long_lapsed_user.id)
      assert Repo.get(UserLockout, just_lapsed_user.id)
      assert Repo.get(UserLockout, active_user.id)
      assert Repo.get(UserLockout, manual_user.id)
    end
  end

  describe "Cache init/1 does not block on the database" do
    test "returns immediately with a :continue instead of warming synchronously" do
      handler_id = {:cache_init_no_query, System.unique_integer([:positive])}
      test_pid = self()

      :telemetry.attach(
        handler_id,
        [:termelix, :repo, :query],
        fn _event, _measurements, _metadata, _config -> send(test_pid, :query) end,
        nil
      )

      # `init/1` called as a plain function, the same call GenServer.start_link/3 makes — this
      # pins that the callback itself issues no Repo call before returning, whatever else runs
      # later in the process's lifecycle.
      assert {:ok, %{}, {:continue, :warm}} = Cache.init([])

      :telemetry.detach(handler_id)
      refute_received :query
    end

    test "the deferred warm is where the database read actually happens" do
      handler_id = {:cache_continue_warms, System.unique_integer([:positive])}
      test_pid = self()

      :telemetry.attach(
        handler_id,
        [:termelix, :repo, :query],
        fn _event, _measurements, _metadata, _config -> send(test_pid, :query) end,
        nil
      )

      assert {:noreply, %{}} = Cache.handle_continue(:warm, %{})

      :telemetry.detach(handler_id)
      assert_received :query
    end
  end

  describe "master toggle" do
    test "with lp_enabled=false, check is always :ok and nothing is recorded", %{now: t0} do
      Settings.put_value("lp_enabled", "false")
      ip = "192.0.2.200"

      Enum.each(1..20, fn _ -> fail(ip, "ghost", t0) end)

      assert :ok = LoginProtection.check(ip, "ghost", t0)
      assert Repo.aggregate(FailedLoginAttempt, :count, :id) == 0
      assert Repo.aggregate(IpBlock, :count, :id) == 0
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp fail(ip, username, now), do: LoginProtection.record_failure(ip, username, now: now)

  defp attempt_count(ip, username) do
    ul = String.downcase(username)

    Repo.aggregate(
      from(f in FailedLoginAttempt, where: f.remoteIp == ^ip and f.usernameLower == ^ul),
      :count,
      :id
    )
  end

  defp set(key, value), do: Settings.put_value(key, to_string(value))

  # Matches `LoginProtection`'s own private `iso/1`: 6-digit fractional seconds, so the
  # lexical string comparison `prune/1` runs is comparing what production actually writes.
  defp iso6(%DateTime{} = dt) do
    {v, _p} = dt.microsecond
    %{dt | microsecond: {v, 6}} |> DateTime.to_iso8601()
  end

  defp insert_ip_block(ip, %DateTime{} = expires_at) do
    now = iso6(DateTime.utc_now())

    Repo.insert!(%IpBlock{
      remoteIp: ip,
      blockCount: 1,
      expiresAt: iso6(expires_at),
      createdAt: now,
      updatedAt: now
    })
  end

  defp insert_user_lockout(username_lower, expires_at) do
    now = iso6(DateTime.utc_now())

    Repo.insert!(%UserLockout{
      username: username_lower,
      usernameLower: username_lower,
      blockCount: 1,
      expiresAt: if(expires_at, do: iso6(expires_at)),
      createdAt: now,
      updatedAt: now
    })
  end

  defp make_user(opts \\ []) do
    admin? = Keyword.get(opts, :admin, false)
    username = Keyword.get(opts, :username) || "u-#{System.unique_integer([:positive])}"
    {:ok, user, _first?} = Accounts.register_user(username, @pw)
    {:ok, user} = user |> Ecto.Changeset.change(%{isAdmin: admin?}) |> Repo.update()
    user
  end
end
