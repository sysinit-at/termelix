defmodule Termelix.Settings do
  @moduledoc """
  Read/write access to the `settings` key/value table.

  `get_value/1` is read-through cached in `:persistent_term` (keyed by
  `{Termelix.Settings, key}`); `put_value/2` and `delete/1` invalidate the cached
  key rather than installing a value. The cache is single-node only — fine for
  this self-hosted single-node app, but a setting changed directly in the
  database (bypassing this module) will not be seen until restart.

  The cache is skipped entirely inside an open DB transaction and whenever the
  repo runs on the SQL sandbox (i.e. the test env): a rolled-back transaction
  would otherwise leak phantom values into the cache.

  ## Write invalidation, not write-through

  Writes invalidate instead of caching the new value. Outside a transaction
  `Repo.insert!` has already committed by the time `put_value/2` invalidates, so
  this is a post-commit invalidation: the next reader re-fetches the committed
  value. Inside a transaction the invalidation runs before the enclosing commit,
  which cannot be hooked from here — a caller that writes inside a transaction
  MUST therefore call `invalidate_cache/1` again after its transaction commits
  (see `Termelix.ErrorReporting.record_decision/3`).

  Installs are **version-guarded** (`Termelix.Settings.Cache`): every
  invalidation bumps one global cache version, and a reader only installs what
  it fetched under the version it observed before the DB read. A reader holding
  a pre-commit value therefore cannot re-cache it past the post-commit
  invalidation, whichever way the read, install, commit, and invalidation
  interleave. (Global rather than per-key so one-shot keys — the per-login
  `oidc_*_<state>` values — leave no per-key residue behind.)
  """
  import Ecto.Query, only: [from: 2]
  alias Termelix.Repo
  alias Termelix.Schema.Setting
  alias Termelix.Settings.Cache

  @doc "Return the string value for `key`, or nil."
  @spec get_value(String.t()) :: String.t() | nil
  def get_value(key) do
    if cache_enabled?() do
      case Cache.get(key) do
        {:ok, value} -> value
        :miss -> read_and_cache(key)
      end
    else
      fetch(key)
    end
  end

  @doc "Insert or update `key` with `value`."
  @spec put_value(String.t(), String.t()) :: Setting.t()
  def put_value(key, value) do
    setting =
      Repo.insert!(%Setting{key: key, value: value},
        on_conflict: [set: [value: value]],
        conflict_target: :key
      )

    # Always invalidate rather than install the new value. Outside a transaction
    # the insert has committed, so this is a post-commit invalidation and the next
    # reader re-fetches the committed value; caching here would also risk being
    # clobbered by a concurrent reader that had just cached the old value. Inside
    # a transaction a rollback could undo the write, so a cached value would be a
    # phantom. See the module doc for the residual cross-process window.
    invalidate(key)

    setting
  end

  @doc "Delete `key` if present."
  @spec delete(String.t()) :: :ok
  def delete(key) do
    Repo.delete_all(from(s in Setting, where: s.key == ^key))
    invalidate(key)
    :ok
  end

  # The version observed BEFORE the DB read guards the install: if any invalidation
  # (which bumps the version) interleaves with the read, the install refuses or undoes
  # itself — a pre-commit value can never stay cached past that commit's invalidation.
  defp read_and_cache(key) do
    observed = Cache.version()
    value = fetch(key)
    Cache.install(key, observed, value)
    value
  end

  defp fetch(key) do
    case Repo.get(Setting, key) do
      nil -> nil
      %Setting{value: value} -> value
    end
  end

  # --- access-ticket caps (two-tier, read live) -------------------------------

  @doc """
  The longest duration (seconds) a ticket — direct-minted or break-glass — may bind. Every mint
  and every activation caps the effective duration at this. Two-tier: an app-env override
  (`:ticket_max_duration_seconds`) wins, else the `ticket_max_duration_seconds` setting, else 24h.
  """
  @spec ticket_max_duration_seconds() :: pos_integer()
  def ticket_max_duration_seconds,
    do: cap_int(:ticket_max_duration_seconds, "ticket_max_duration_seconds", 86_400)

  @doc "The most redemptions a ticket may permit (`ticket_max_uses`, default 100)."
  @spec ticket_max_uses() :: pos_integer()
  def ticket_max_uses, do: cap_int(:ticket_max_uses, "ticket_max_uses", 100)

  @doc "The most pending break-glass requests one user may hold (`ticket_max_pending_per_user`, default 5)."
  @spec ticket_max_pending_per_user() :: pos_integer()
  def ticket_max_pending_per_user,
    do: cap_int(:ticket_max_pending_per_user, "ticket_max_pending_per_user", 5)

  @doc """
  How long a single ticket-derived key lives from the moment it is minted at redemption
  (`ticket_derived_session_ttl_seconds`, default 1h). The derived key's real expiry is
  `min(ticket.expiresAt, now + this)`, so one redemption is good for many verbs across a session
  without outliving the ticket.
  """
  @spec ticket_derived_session_ttl_seconds() :: pos_integer()
  def ticket_derived_session_ttl_seconds,
    do: cap_int(:ticket_derived_session_ttl_seconds, "ticket_derived_session_ttl_seconds", 3_600)

  @doc """
  Whether the ticket subsystem is live (`tickets_enabled`, default OFF). A kill switch: off, the
  redemption endpoint 404s (reads as "this door does not exist"). Two-tier, matching
  `Termelix.AgentHooks.enabled?/0`.
  """
  @spec tickets_enabled?() :: boolean()
  def tickets_enabled?, do: cap_bool(:tickets_enabled, "tickets_enabled", false)

  # --- web approval (Feature 4, two-tier, read live) --------------------------

  @doc """
  Whether the out-of-band web-approval subsystem is live (`web_approval_enabled`, default OFF).

  The kill switch and the whole feature's first gate: off, `Termelix.AccessTickets.Approval.gate/2`
  is a first-line `:ok` no-op and the hot path is exactly as it was before Feature 4. Two-tier,
  matching `tickets_enabled?/0`.
  """
  @spec web_approval_enabled?() :: boolean()
  def web_approval_enabled?, do: cap_bool(:web_approval_enabled, "web_approval_enabled", false)

  @doc """
  The global default that decides a host whose `requireWebApproval` flag is `nil`
  (`web_approval_default_on`, default OFF). A host's explicit `true`/`false` always wins; this only
  fills the tri-state's undecided middle.
  """
  @spec web_approval_default_on?() :: boolean()
  def web_approval_default_on?,
    do: cap_bool(:web_approval_default_on, "web_approval_default_on", false)

  @doc """
  How long a granted approval's grace window lasts, in seconds (`web_approval_grace_seconds`,
  default 900). A fixed window from the moment of grant — NOT extended on use — so an agent's later
  verbs inside the window skip re-approval, and the window closes on schedule regardless of traffic.
  """
  @spec web_approval_grace_seconds() :: pos_integer()
  def web_approval_grace_seconds,
    do: cap_int(:web_approval_grace_seconds, "web_approval_grace_seconds", 900)

  @doc """
  How long a pending (unapproved) approval lives before it is swept, in seconds
  (`web_approval_ttl_seconds`, default 300). Shorter than the grace window: a pending nobody acts on
  is cheap to discard because the agent is actively long-polling and simply retries.
  """
  @spec web_approval_ttl_seconds() :: pos_integer()
  def web_approval_ttl_seconds,
    do: cap_int(:web_approval_ttl_seconds, "web_approval_ttl_seconds", 300)

  # --- login rules (two-tier, read live) ---------------------------------------

  @doc """
  Whether a login may ask for the long-lived "remember me" session (`remember_me_enabled`,
  default ON). Off, the server ignores `rememberMe` and the login screen hides the checkbox.
  Desktop and mobile OIDC logins, which always ask for it, get the normal lifetime too.
  """
  @spec remember_me_enabled?() :: boolean()
  def remember_me_enabled?, do: cap_bool(:remember_me_enabled, "remember_me_enabled", true)

  @doc """
  How many days a "remember me" session lasts (`remember_me_days`, default 30). Clamped to
  1..365 on read, so a hand-edited value can never mint a session longer than a year.
  """
  @spec remember_me_days() :: pos_integer()
  def remember_me_days,
    do: :remember_me_days |> cap_int("remember_me_days", 30) |> min(365)

  @doc """
  Absolute session lifetime cap in hours (`session_max_hours`, default 0 = no cap). It bounds
  every new session, remember-me included, and ends an older session once it is that old.
  """
  @spec session_max_hours() :: non_neg_integer()
  def session_max_hours, do: cap_int(:session_max_hours, "session_max_hours", 0)

  @doc """
  Idle sign-out in minutes (`session_idle_minutes`, default 0 = off). A session with no
  authenticated request and no terminal input for longer than this is revoked on its next
  request. See `Termelix.Sessions.touch/2` for how activity is recorded.
  """
  @spec session_idle_minutes() :: non_neg_integer()
  def session_idle_minutes, do: cap_int(:session_idle_minutes, "session_idle_minutes", 0)

  @doc """
  Whether every password and LDAP login needs TOTP (`totp_required`, default OFF). A user
  without TOTP then gets an enrol-only token instead of a session (`Accounts.totp_enrol_token/1`).
  OIDC logins are exempt: the identity provider owns their second factor. API keys are not
  logins and are not affected.
  """
  @spec totp_required?() :: boolean()
  def totp_required?, do: cap_bool(:totp_required, "totp_required", false)

  # --- agent hooks (Feature 1B, two-tier, read live) --------------------------

  @doc """
  Where the installed hooks POST their events (`agent_hook_base_url`) — e.g.
  `https://termelix.example/agent-hooks/events`. **No default.**

  Absent means "not configured", and that is a real state rather than a missing convenience: this
  URL is resolved and reached from the REMOTE HOST, so no value this server could guess about
  itself (a bind address, a `localhost`) would be correct there. Unconfigured therefore disables
  hook installation and is reported to the caller instead of being papered over.
  """
  @spec agent_hook_base_url() :: String.t() | nil
  def agent_hook_base_url, do: cap_str(:agent_hook_base_url, "agent_hook_base_url")

  @doc """
  Whether the installed hooks pass curl `-k` (`agent_hook_insecure_tls`, default OFF).

  For the self-hosted instance behind a private CA the remote host does not trust. Off by default
  because the alternative — every hook on every host silently accepting any certificate — is not
  a default anyone should get without asking.
  """
  @spec agent_hook_insecure_tls?() :: boolean()
  def agent_hook_insecure_tls?,
    do: cap_bool(:agent_hook_insecure_tls, "agent_hook_insecure_tls", false)

  # --- human step-up (connect policy, two-tier, read live) -----------------------

  @human_step_up_grace_min 1
  @human_step_up_grace_max 480

  @doc """
  Whether a human must step up before opening a terminal, SFTP or a tunnel on a protected host
  (`human_step_up_enabled`, default OFF). The kill switch of `Termelix.ConnectPolicy.StepUp`: off,
  the provider allows every open. Protection itself is the web-approval tri-state
  (`requireWebApproval`, `nil` defers to `web_approval_default_on?/0`).
  """
  @spec human_step_up_enabled?() :: boolean()
  def human_step_up_enabled?,
    do: cap_bool(:human_step_up_enabled, "human_step_up_enabled", false)

  @doc """
  How long a step-up grace lasts, in minutes (`human_step_up_grace_minutes`, default 15). Clamped
  to #{@human_step_up_grace_min}..#{@human_step_up_grace_max} on read, so a hand-edited row cannot
  make a grace last for days.
  """
  @spec human_step_up_grace_minutes() :: pos_integer()
  def human_step_up_grace_minutes do
    :human_step_up_grace_minutes
    |> cap_int("human_step_up_grace_minutes", 15)
    |> max(@human_step_up_grace_min)
    |> min(@human_step_up_grace_max)
  end

  @doc "The accepted range for `human_step_up_grace_minutes`, for write validation."
  @spec human_step_up_grace_bounds() :: Range.t()
  def human_step_up_grace_bounds, do: @human_step_up_grace_min..@human_step_up_grace_max

  # App-env override wins, else the DB setting, else the default. Never crashes (a login/redeem
  # must degrade to the default, not fail, if settings are momentarily unreadable).
  defp cap_int(env_key, setting_key, default) do
    case Application.get_env(:termelix, env_key) do
      n when is_integer(n) and n > 0 ->
        n

      _ ->
        case safe_get(setting_key) do
          v when is_binary(v) ->
            case Integer.parse(v) do
              {n, _} when n > 0 -> n
              _ -> default
            end

          _ ->
            default
        end
    end
  end

  defp cap_bool(env_key, setting_key, default) do
    case Application.get_env(:termelix, env_key) do
      value when value in [true, "true"] ->
        true

      value when value in [false, "false"] ->
        false

      _ ->
        case safe_get(setting_key) do
          "true" -> true
          "false" -> false
          _ -> default
        end
    end
  end

  # Like `cap_bool`/`cap_int` but with no default: a non-empty string or nil. "Absent" has to
  # survive as a distinguishable answer for settings where no value is correct.
  defp cap_str(env_key, setting_key) do
    case Application.get_env(:termelix, env_key) do
      value when is_binary(value) and value != "" ->
        value

      _ ->
        case safe_get(setting_key) do
          value when is_binary(value) and value != "" -> value
          _ -> nil
        end
    end
  end

  defp safe_get(key) do
    get_value(key)
  rescue
    _ -> nil
  end

  @doc """
  Drop `key` from the read-through cache so the next reader re-fetches from the DB.
  Required after a transaction that wrote the key commits (see the moduledoc): the bump
  it applies to the key's cache version makes any in-flight reader's install of the
  pre-commit value refuse or undo itself.
  """
  @spec invalidate_cache(String.t()) :: :ok
  def invalidate_cache(key), do: invalidate(key)

  defp invalidate(key), do: Cache.invalidate(key)

  # Transactional readers must see their own uncommitted writes (and must not
  # poison the cache for others), and the sandbox pool means a test whose
  # transaction is rolled back at the end — cached values would outlive the
  # data they were read from.
  defp cache_enabled? do
    not Repo.in_transaction?() and Repo.config()[:pool] != Ecto.Adapters.SQL.Sandbox
  end
end
