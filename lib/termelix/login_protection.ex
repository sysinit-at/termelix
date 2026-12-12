defmodule Termelix.LoginProtection do
  @moduledoc """
  DB-backed brute-force login protection, an ADDITIVE layer that sits ALONGSIDE the fast
  in-memory `Termelix.RateLimiter` — neither replaces the other. Where the rate limiter is a
  short fixed window per `{ip, username}` held in ETS, this layer persists two durable
  protections to SQLite:

    * a **per-IP block** with exponential backoff — an address that keeps failing across any
      mix of usernames is blocked for a growing interval (password-spray defence, no
      user-existence oracle: the IP is checked before any per-user state);
    * a **per-account lockout** — an existing, non-admin account that accumulates failures is
      locked (credential-stuffing defence), auto-unlocking after a duration or requiring a
      manual admin unlock.

  ## The hot path is the cache, the truth is the database

  `check/3` reads only `Termelix.LoginProtection.Cache` (lock-free ETS), so it adds no database
  round trip to a login. `record_failure/3` and `clear/3` write the database (the durable truth,
  survives restart via the cache's boot warm-up) and update the cache in lock-step. Every
  threshold is read LIVE from settings on each call, so an admin's change applies to the next
  attempt with no restart.

  ## Deliberately narrower than warpgate's clear

  `clear/3` (successful login) scopes its deletion to the `(ip, username)` PAIR: it removes that
  pair's failed attempts and that username's lockout, and touches neither the IP block nor any
  other username's or IP's rows. That fixes warpgate's OR-clear, where one success wiped every
  attempt sharing that IP **or** that username — handing an attacker a free counter reset by
  succeeding on one throwaway account.

  ## What is and is not wired in

  Wired into the password (`user_controller`) and LDAP (`ldap_controller`) login paths. NOT
  wired into OIDC (no password), the TOTP second step, or the agent API-key pipeline: a wrong
  TOTP comes from an already-password-authenticated user, so locking their second factor is
  wrong — TOTP keeps its own `RateLimiter` bucket. The admin exemption keys off `isAdmin == true`
  specifically (not a broad "elevated" predicate), so a future read-only auditor role stays
  lockable.
  """
  import Ecto.Query, only: [from: 2]

  alias Termelix.{Accounts, Audit, Repo, Settings}
  alias Termelix.LoginProtection.Cache
  alias Termelix.Schema.{FailedLoginAttempt, IpBlock, UserLockout}

  @type check_result ::
          :ok
          | {:blocked, pos_integer()}
          | {:locked, pos_integer()}
          | {:locked, :manual}

  # --- master toggle ----------------------------------------------------------

  @doc "Whether the whole layer is on (setting `lp_enabled`, default true)."
  @spec enabled?() :: boolean()
  def enabled?, do: setting_bool(:lp_enabled, true)

  # --- the hot path -----------------------------------------------------------

  @doc """
  The login gate. `:ok` to proceed, or a refusal:

    * `{:blocked, retry_after_s}` — the source IP is blocked;
    * `{:locked, retry_after_s}` — the account is locked, auto-unlocking in `retry_after_s`;
    * `{:locked, :manual}` — the account is locked pending manual admin unlock.

  IP is checked FIRST (no user-existence oracle), then the account (keyed on the lowercased
  username). Reads only the ETS cache; an entry past its expiry is treated as inactive and swept
  lazily. Always `:ok` when `enabled?/0` is false.
  """
  @spec check(String.t(), String.t(), DateTime.t()) :: check_result()
  def check(ip, username, now \\ DateTime.utc_now()) do
    if enabled?() do
      now_ms = DateTime.to_unix(now, :millisecond)

      case check_ip(ip, now_ms) do
        :ok -> check_user(username, now_ms)
        blocked -> blocked
      end
    else
      :ok
    end
  end

  defp check_ip(ip, now_ms) do
    cond do
      # An exempt address is simply not blocked — the exemption is consulted BEFORE any block
      # state, so an existing block stops applying the moment the operator sets the setting. That
      # is the release, and it needs no mutation at all.
      #
      # Earlier versions deleted the block here, which was wrong twice over: it put a synchronous
      # SQLite write on the authentication path, and it raced `recompute_ip_block/2` — a block
      # created between the row delete and the cache delete kept its row while losing its cache
      # entry, leaving enforcement inconsistent until a restart re-warmed it. Deciding without
      # writing removes the race rather than re-ordering it. The stale row is inert (nothing
      # consults it for an exempt address) and ages out on its own; an operator who wants it gone
      # now has the admin endpoint and the break-glass in INFRA.md §10.
      exempt_from_ip_block?(ip) ->
        :ok

      true ->
        case Cache.get_ip(ip) do
          exp when is_integer(exp) and exp > now_ms ->
            {:blocked, retry_after(exp, now_ms)}

          exp when is_integer(exp) ->
            # Lapsed: treat as inactive and sweep it lazily.
            Cache.delete_ip(ip)
            :ok

          nil ->
            :ok
        end
    end
  end

  defp check_user(username, now_ms) do
    ul = downcase(username)

    case Cache.get_user(ul) do
      :manual ->
        {:locked, :manual}

      exp when is_integer(exp) and exp > now_ms ->
        {:locked, retry_after(exp, now_ms)}

      exp when is_integer(exp) ->
        Cache.delete_user(ul)
        :ok

      nil ->
        :ok
    end
  end

  # --- recording a failure ----------------------------------------------------

  @doc """
  Record one failed login. Always logs a `failed_login_attempts` row (the per-IP counting
  substrate), then recomputes the IP block and — only for a real, non-admin account — the user
  lockout.

  `opts`: `:protocol` (`"http"` | `"ldap"`, default `"http"`), `:credential_type` (default
  `"password"`), `:now` (a `DateTime`, default now) for deterministic time in tests.
  """
  @spec record_failure(String.t(), String.t(), keyword()) :: :ok
  def record_failure(ip, username, opts \\ []) do
    if enabled?() do
      now = Keyword.get(opts, :now, DateTime.utc_now())
      protocol = Keyword.get(opts, :protocol, "http")
      credential_type = Keyword.get(opts, :credential_type, "password")

      insert_attempt(ip, username, protocol, credential_type, now)
      recompute_ip_block(ip, now)
      recompute_user_lockout(username, now)
    end

    :ok
  end

  defp insert_attempt(ip, username, protocol, credential_type, now) do
    Repo.insert!(%FailedLoginAttempt{
      username: username,
      usernameLower: downcase(username),
      remoteIp: ip,
      protocol: protocol,
      credentialType: credential_type,
      createdAt: iso(now)
    })
  end

  # (2) Per-IP block: count the window, and on threshold create-or-escalate the single row.
  #
  # The default threshold is deliberately NOT tight. An IP block refuses a login BEFORE the
  # password is checked (`check/3` runs ahead of `do_login`), and the admin endpoint that clears
  # one needs an authenticated session — so on a single-operator instance a handful of typos can
  # lock the only admin out of their own SSH manager with no in-app way back, exactly when an
  # incident makes them need it. Password-spray defence wants a threshold well above human
  # fumbling, not at it; `exempt_from_ip_block?/1` covers the addresses where the count is not
  # even attributable to one person.
  defp recompute_ip_block(ip, now) do
    now_ms = DateTime.to_unix(now, :millisecond)
    window_s = setting_int(:lp_ip_time_window_seconds, 900)
    max_attempts = setting_int(:lp_ip_max_attempts, 10)

    if not exempt_from_ip_block?(ip) and count_ip_attempts(ip, now, window_s) >= max_attempts do
      existing = Repo.get_by(IpBlock, remoteIp: ip)

      # An IP already actively blocked needs nothing done — the real login path never even
      # reaches here (check/3 short-circuits it), and refusing to re-escalate keeps a burst of
      # direct `record_failure` calls from inflating `block_count` within one offense.
      unless active_block?(existing, now_ms) do
        block_count = next_ip_block_count(existing, now_ms)
        duration_s = ip_block_duration(block_count)
        expires_at = DateTime.add(now, duration_s, :second)

        upsert_ip_block(ip, block_count, expires_at, now)
        Cache.put_ip(ip, DateTime.to_unix(expires_at, :millisecond))

        # A system event with no acting user, so `Audit.record/1` (nil `userId`) rather than the
        # `log/4` convenience, which dereferences a user map.
        Audit.record(%{
          # No acting user; `audit_logs.username` is NOT NULL, so a `"system"` actor sentinel
          # (userId stays nil) rather than the login itself, which had no valid identity.
          username: "system",
          action: "login_ip_blocked",
          resourceType: "ip_block",
          resourceId: ip,
          ipAddress: ip,
          details: Jason.encode!(%{ip: ip, blockCount: block_count, durationSeconds: duration_s})
        })
      end
    end
  end

  @doc """
  Whether `ip` is exempt from IP BLOCKING (per-account lockouts still apply to it).

  For an address that many people share, an attempt count is not attributable to one of them, so
  blocking it punishes everyone who happens to sit behind it while doing nothing an attacker
  cannot sidestep. The concrete case here: `TRUSTED_PROXIES` names only the reverse proxy, so a
  client that reaches the container directly (a supported path — `ALLOWED_ORIGINS` lists two) is
  SNAT'd to the docker bridge gateway and every such client shares one address.

  `lp_ip_block_exempt` is a comma-separated list of exact addresses; empty by default, so the
  control stays on out of the box and an operator opts an address out knowingly.
  """
  @spec exempt_from_ip_block?(String.t()) :: boolean()
  def exempt_from_ip_block?(ip) do
    case setting_raw(:lp_ip_block_exempt) do
      nil ->
        false

      value ->
        value
        |> to_string()
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
        |> Enum.member?(ip)
    end
  end

  defp active_block?(nil, _now_ms), do: false

  defp active_block?(%IpBlock{expiresAt: exp}, now_ms) do
    case iso_to_ms(exp) do
      ms when is_integer(ms) -> ms > now_ms
      _ -> false
    end
  end

  # New IP block starts at count 1. A re-offense escalates by 1 only if the previous block's
  # `updated_at` is within the cooldown-reset window of now; a longer gap resets it to 1.
  defp next_ip_block_count(nil, _now_ms), do: 1

  defp next_ip_block_count(%IpBlock{blockCount: prev, updatedAt: updated_at}, now_ms) do
    reset_s = setting_int(:lp_ip_cooldown_reset_seconds, 86_400)

    case iso_to_ms(updated_at) do
      ms when is_integer(ms) and now_ms - ms <= reset_s * 1000 -> prev + 1
      _ -> 1
    end
  end

  # duration = min(base * multiplier^(block_count-1), max), rounded.
  defp ip_block_duration(block_count) do
    base = setting_int(:lp_ip_block_base_seconds, 1800)
    multiplier = setting_float(:lp_ip_block_multiplier, 2.0)
    max_s = setting_int(:lp_ip_block_max_seconds, 86_400)

    min(round(base * :math.pow(multiplier, block_count - 1)), max_s)
  end

  defp upsert_ip_block(ip, block_count, expires_at, now) do
    now_iso = iso(now)

    Repo.insert!(
      %IpBlock{
        remoteIp: ip,
        blockCount: block_count,
        expiresAt: iso(expires_at),
        createdAt: now_iso,
        updatedAt: now_iso
      },
      on_conflict: [
        set: [blockCount: block_count, expiresAt: iso(expires_at), updatedAt: now_iso]
      ],
      conflict_target: :remoteIp
    )
  end

  # (3) Per-account lockout: only for a real, non-admin account. A nonexistent username, and an
  # admin when `lp_user_exempt_admins` is on, are counted IP-wise (above) but never locked. The
  # exemption keys off `isAdmin == true` specifically (not a broad "elevated" predicate).
  defp recompute_user_lockout(username, now) do
    case Accounts.get_user_by_username(username) do
      nil -> :ok
      %{isAdmin: true} = user -> unless exempt_admins?(), do: do_user_lockout(user, username, now)
      user -> do_user_lockout(user, username, now)
    end

    :ok
  end

  defp exempt_admins?, do: setting_bool(:lp_user_exempt_admins, true)

  defp do_user_lockout(user, username, now) do
    now_ms = DateTime.to_unix(now, :millisecond)
    window_s = setting_int(:lp_user_time_window_seconds, 3600)
    max_attempts = setting_int(:lp_user_max_attempts, 10)
    ul = downcase(username)

    if count_user_attempts(ul, now, window_s) >= max_attempts do
      existing = Repo.get_by(UserLockout, usernameLower: ul)

      unless active_lockout?(existing, now_ms) do
        block_count = if existing, do: existing.blockCount + 1, else: 1
        {expires_at_iso, cache_value} = user_lockout_expiry(now)

        upsert_user_lockout(username, ul, block_count, expires_at_iso, now)
        Cache.put_user(ul, cache_value)

        Audit.log(user, "login_user_locked", "user_lockout", %{
          details: Jason.encode!(%{username: username, blockCount: block_count})
        })
      end
    end
  end

  defp active_lockout?(nil, _now_ms), do: false
  # A manual (NULL-expiry) lockout is always active.
  defp active_lockout?(%UserLockout{expiresAt: nil}, _now_ms), do: true

  defp active_lockout?(%UserLockout{expiresAt: exp}, now_ms) do
    case iso_to_ms(exp) do
      ms when is_integer(ms) -> ms > now_ms
      _ -> false
    end
  end

  # A manual policy, or a duration of 0, means a NULL expiry (manual unlock). Otherwise a timed
  # expiry `now + duration`.
  defp user_lockout_expiry(now) do
    manual? = setting_bool(:lp_user_lockout_manual, false)
    duration_s = setting_int(:lp_user_lockout_duration_seconds, 1800)

    if manual? or duration_s <= 0 do
      {nil, :manual}
    else
      expires_at = DateTime.add(now, duration_s, :second)
      {iso(expires_at), DateTime.to_unix(expires_at, :millisecond)}
    end
  end

  defp upsert_user_lockout(username, ul, block_count, expires_at_iso, now) do
    now_iso = iso(now)

    Repo.insert!(
      %UserLockout{
        username: username,
        usernameLower: ul,
        expiresAt: expires_at_iso,
        blockCount: block_count,
        createdAt: now_iso,
        updatedAt: now_iso
      },
      on_conflict: [
        set: [
          username: username,
          expiresAt: expires_at_iso,
          blockCount: block_count,
          updatedAt: now_iso
        ]
      ],
      conflict_target: :usernameLower
    )
  end

  # --- clearing on success ----------------------------------------------------

  @doc """
  Clear the `(ip, username)` pair on a successful login: delete that pair's failed attempts and
  that account's lockout (plus its cache entry). Deliberately does NOT touch the IP block or any
  other username's or IP's rows.
  """
  @spec clear(String.t(), String.t(), DateTime.t()) :: :ok
  def clear(ip, username, _now \\ DateTime.utc_now()) do
    if enabled?() do
      ul = downcase(username)

      Repo.delete_all(
        from(f in FailedLoginAttempt, where: f.remoteIp == ^ip and f.usernameLower == ^ul)
      )

      Repo.delete_all(from(u in UserLockout, where: u.usernameLower == ^ul))
      Cache.delete_user(ul)
    end

    :ok
  end

  # --- admin surface ----------------------------------------------------------

  @doc """
  The admin view: active IP blocks, active user lockouts, and the most recent failed attempts
  (newest first, capped at #{100}).
  """
  @spec list_active(DateTime.t()) :: %{
          ip_blocks: [map()],
          user_lockouts: [map()],
          recent_attempts: [map()]
        }
  def list_active(now \\ DateTime.utc_now()) do
    now_ms = DateTime.to_unix(now, :millisecond)

    ip_blocks =
      IpBlock
      |> Repo.all()
      |> Enum.filter(&active_block?(&1, now_ms))
      |> Enum.map(&ip_block_view/1)

    user_lockouts =
      UserLockout
      |> Repo.all()
      |> Enum.filter(&active_lockout?(&1, now_ms))
      |> Enum.map(&user_lockout_view/1)

    recent_attempts =
      from(f in FailedLoginAttempt, order_by: [desc: f.id], limit: 100)
      |> Repo.all()
      |> Enum.map(&attempt_view/1)

    %{ip_blocks: ip_blocks, user_lockouts: user_lockouts, recent_attempts: recent_attempts}
  end

  @doc "Delete an IP block (row + cache) and audit the manual unblock."
  @spec unblock_ip(String.t(), map()) :: :ok
  def unblock_ip(ip, admin_user) do
    Repo.delete_all(from(b in IpBlock, where: b.remoteIp == ^ip))
    Cache.delete_ip(ip)

    Audit.log(admin_user, "login_ip_unblocked", "ip_block", %{
      ip: ip,
      details: Jason.encode!(%{ip: ip})
    })

    :ok
  end

  @doc "Delete an account lockout (row + cache) and audit the manual unlock."
  @spec unlock_user(String.t(), map()) :: :ok
  def unlock_user(username, admin_user) do
    ul = downcase(username)
    Repo.delete_all(from(u in UserLockout, where: u.usernameLower == ^ul))
    Cache.delete_user(ul)

    Audit.log(admin_user, "login_user_unlocked", "user_lockout", %{
      details: Jason.encode!(%{username: username})
    })

    :ok
  end

  # --- retention / housekeeping ------------------------------------------------

  # A block or lockout is already inert the moment `expires_at` passes — `check_ip/2` and
  # `check_user/2` both treat a lapsed row as inactive. The grace period exists only so a row
  # is not yanked out from under `list_active/1` mid-request and so an admin looking at "what
  # just lifted" has a short window to see it; it is not a correctness dependency.
  @prune_grace_seconds 24 * 60 * 60

  @doc """
  Delete rows that only ever existed to feed a bounded lookback, once they are older than it.

    * `failed_login_attempts` older than `lp_retention_days` (setting, default 30) — every
      caller of this table (`count_ip_attempts/3`, `count_user_attempts/3`) scans a window
      bounded by `lp_ip_time_window_seconds` / `lp_user_time_window_seconds`, at most a
      handful of hours by default, so 30 days is headroom, not a live dependency.
    * `ip_blocks` / `user_lockouts` whose `expiresAt` passed more than #{@prune_grace_seconds}
      seconds ago. A row with a NULL `expiresAt` (a manual lockout) never expires and is never
      touched here — it ends only through `unlock_user/2`.

  Returns how many rows of each kind were removed. Meant to be driven by a sweeper on its own
  cadence (see `Termelix.AccessTickets.Sweeper`), never called from a request path.
  """
  @spec prune(DateTime.t()) :: %{
          attempts: non_neg_integer(),
          ip_blocks: non_neg_integer(),
          user_lockouts: non_neg_integer()
        }
  def prune(now \\ DateTime.utc_now()) do
    retention_days = setting_int(:lp_retention_days, 30)
    attempts_cutoff = iso(DateTime.add(now, -retention_days * 86_400, :second))
    grace_cutoff = iso(DateTime.add(now, -@prune_grace_seconds, :second))

    {attempts, _} =
      Repo.delete_all(from(f in FailedLoginAttempt, where: f.createdAt < ^attempts_cutoff))

    {ip_blocks, _} =
      Repo.delete_all(
        from(b in IpBlock, where: not is_nil(b.expiresAt) and b.expiresAt < ^grace_cutoff)
      )

    {user_lockouts, _} =
      Repo.delete_all(
        from(u in UserLockout, where: not is_nil(u.expiresAt) and u.expiresAt < ^grace_cutoff)
      )

    %{attempts: attempts, ip_blocks: ip_blocks, user_lockouts: user_lockouts}
  end

  # --- views ------------------------------------------------------------------

  # `enforced` is not decoration. Since an exempt address is allowed through `check_ip/2` without
  # its row being deleted, a listing that showed the row as a plain active block would tell an
  # operator an address is blocked while logins from it succeed — the report contradicting the
  # behaviour. Saying so explicitly is more useful than hiding the row: it answers "why is this
  # address not actually blocked?" on the spot.
  defp ip_block_view(%IpBlock{} = b) do
    exempt? = exempt_from_ip_block?(b.remoteIp)

    # `lp_enabled` off means `check/3` permits EVERY login, so no row is enforced regardless of the
    # exemption. Reporting otherwise would tell an operator an address is blocked while it is not.
    enforced? = enabled?() and not exempt?

    %{
      ip: b.remoteIp,
      blockCount: b.blockCount,
      expiresAt: b.expiresAt,
      createdAt: b.createdAt,
      updatedAt: b.updatedAt,
      exempt: exempt?,
      enforced: enforced?
    }
  end

  defp user_lockout_view(%UserLockout{} = u) do
    %{
      username: u.username,
      usernameLower: u.usernameLower,
      # nil expiry ⇒ manual unlock, surfaced as a flag the UI can render.
      expiresAt: u.expiresAt,
      manual: is_nil(u.expiresAt),
      blockCount: u.blockCount,
      createdAt: u.createdAt,
      updatedAt: u.updatedAt
    }
  end

  defp attempt_view(%FailedLoginAttempt{} = f) do
    %{
      id: f.id,
      username: f.username,
      remoteIp: f.remoteIp,
      protocol: f.protocol,
      credentialType: f.credentialType,
      createdAt: f.createdAt
    }
  end

  # --- counting ---------------------------------------------------------------

  defp count_ip_attempts(ip, now, window_s) do
    cutoff = window_cutoff(now, window_s)

    Repo.aggregate(
      from(f in FailedLoginAttempt, where: f.remoteIp == ^ip and f.createdAt >= ^cutoff),
      :count,
      :id
    )
  end

  defp count_user_attempts(ul, now, window_s) do
    cutoff = window_cutoff(now, window_s)

    Repo.aggregate(
      from(f in FailedLoginAttempt, where: f.usernameLower == ^ul and f.createdAt >= ^cutoff),
      :count,
      :id
    )
  end

  defp window_cutoff(now, window_s), do: iso(DateTime.add(now, -window_s, :second))

  # --- settings (two-tier, read live) -----------------------------------------

  # Application env overrides the DB setting (operator override); either may be absent, and the
  # default wins when both are. Thresholds are never cached here — every call reads them fresh so
  # an admin change lands on the next attempt.
  defp setting_raw(key) do
    case Application.get_env(:termelix, key) do
      nil -> safe_setting(to_string(key))
      value -> value
    end
  end

  defp safe_setting(key) do
    Settings.get_value(key)
  rescue
    # Settings unreadable (boot ordering, Repo restart) must degrade to the default, not crash a
    # login.
    _ -> nil
  end

  defp setting_bool(key, default) do
    case setting_raw(key) do
      nil -> default
      true -> true
      false -> false
      "true" -> true
      "false" -> false
      _ -> default
    end
  end

  defp setting_int(key, default) do
    case setting_raw(key) do
      nil -> default
      v when is_integer(v) -> v
      v -> parse_int(to_string(v), default)
    end
  end

  defp setting_float(key, default) do
    case setting_raw(key) do
      nil -> default
      v when is_number(v) -> v * 1.0
      v -> parse_float(to_string(v), default)
    end
  end

  defp parse_int(s, default) do
    case Integer.parse(s) do
      {i, _} -> i
      :error -> default
    end
  end

  defp parse_float(s, default) do
    case Float.parse(s) do
      {f, _} -> f
      :error -> default
    end
  end

  # --- time helpers -----------------------------------------------------------

  # Force 6-digit fractional seconds so every ISO-8601 string this module writes and compares is
  # lexically ordered consistently (mixed precision would break the string range scans the window
  # counts rely on).
  defp iso(%DateTime{} = dt) do
    {v, _p} = dt.microsecond
    %{dt | microsecond: {v, 6}} |> DateTime.to_iso8601()
  end

  defp iso_to_ms(nil), do: nil

  defp iso_to_ms(iso) when is_binary(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _offset} -> DateTime.to_unix(dt, :millisecond)
      _ -> nil
    end
  end

  defp retry_after(expires_at_ms, now_ms), do: ceil_div(expires_at_ms - now_ms, 1000)

  defp ceil_div(a, _b) when a <= 0, do: 1
  defp ceil_div(a, b), do: div(a + b - 1, b)

  defp downcase(nil), do: ""
  defp downcase(username), do: String.downcase(username)
end
