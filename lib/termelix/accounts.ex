defmodule Termelix.Accounts do
  @moduledoc """
  User registration, authentication, and session management — the Elixir port of the
  relevant `users.ts` / `auth-manager.ts` logic.

  Sensitive user fields (notably `passwordHash`) are stored *lazily encrypted*: a freshly
  registered user's hash is plaintext, and only later logins migrate it under the DEK. Reads
  therefore go through `DataCrypto.safe_decrypt`, which returns plaintext as-is and unseals
  envelopes — so `authenticate/2` works against both.
  """
  import Ecto.Query, only: [from: 2]
  require Logger

  alias Termelix.Repo
  alias Termelix.Schema.{User, Session}
  alias Termelix.Crypto.{UserKeyManager, DataCrypto}
  alias Termelix.Auth.Token
  alias Termelix.{Id, Settings}

  @default_session_timeout_hours 24
  @min_password_length 8

  # The cost of every password hash, and of the check that stands in for one.
  @bcrypt_log_rounds 10

  # --- policy toggles -------------------------------------------------------

  @doc "Whether self-registration is allowed (env ALLOW_REGISTRATION, else setting, else true)."
  @spec registration_allowed?() :: boolean()
  def registration_allowed?, do: bool_toggle("ALLOW_REGISTRATION", "allow_registration", true)

  @doc "Whether password login is allowed."
  @spec password_login_allowed?() :: boolean()
  def password_login_allowed?,
    do: bool_toggle("ALLOW_PASSWORD_LOGIN", "allow_password_login", true)

  @doc "Total number of users."
  @spec user_count() :: non_neg_integer()
  def user_count, do: Repo.aggregate(User, :count, :id)

  @doc "Session lifetime in hours (setting `session_timeout_hours`, default 24)."
  @spec session_timeout_hours() :: pos_integer()
  def session_timeout_hours do
    case Settings.get_value("session_timeout_hours") do
      nil -> @default_session_timeout_hours
      v -> String.to_integer(v)
    end
  rescue
    _ -> @default_session_timeout_hours
  end

  # --- lookups --------------------------------------------------------------

  @spec get_user(String.t()) :: User.t() | nil
  def get_user(id), do: Repo.get(User, id)

  @spec get_user_by_username(String.t()) :: User.t() | nil
  def get_user_by_username(username), do: Repo.get_by(User, username: username)

  # --- registration ---------------------------------------------------------

  @doc """
  Register a local user. First user becomes admin. Returns `{:ok, user, first_user?}`.
  Creates the user's DEK; if that fails the user row is rolled back.

  Passwords must be at least #{@min_password_length} characters (`:password_too_short`).
  Username uniqueness is guarded twice: the friendly `:username_taken` pre-check, plus a
  `unique_constraint` backstop on insert so a check-then-insert race maps to the same error
  once the database unique index (added separately) exists.
  """
  @spec register_user(String.t() | nil, String.t() | nil) ::
          {:ok, User.t(), boolean()} | {:error, atom()}
  def register_user(username, password) do
    cond do
      not registration_allowed?() ->
        {:error, :registration_disabled}

      blank?(username) or blank?(password) ->
        {:error, :missing_fields}

      not is_binary(password) or String.length(password) < @min_password_length ->
        {:error, :password_too_short}

      get_user_by_username(username) ->
        {:error, :username_taken}

      true ->
        insert_user(username, password, admin?: user_count() == 0)
    end
  end

  @doc """
  Admin-created user: never admin, no first-user logic. Same input policy as
  `register_user/2` (including the minimum password length).
  """
  @spec admin_create_user(String.t() | nil, String.t() | nil) ::
          {:ok, User.t()} | {:error, atom()}
  def admin_create_user(username, password) do
    cond do
      blank?(username) or blank?(password) ->
        {:error, :missing_fields}

      not is_binary(password) or String.length(password) < @min_password_length ->
        {:error, :password_too_short}

      get_user_by_username(username) ->
        {:error, :username_taken}

      true ->
        with {:ok, user, _} <- insert_user(username, password, admin?: false), do: {:ok, user}
    end
  end

  defp insert_user(username, password, admin?: admin?) do
    id = Id.generate()
    hash = Bcrypt.hash_pwd_salt(password, log_rounds: @bcrypt_log_rounds)

    changeset =
      %User{
        id: id,
        username: username,
        passwordHash: hash,
        isAdmin: admin?,
        isOidc: false,
        scopes: "openid email profile",
        totpEnabled: false,
        donationModalDismissed: false
      }
      |> Ecto.Changeset.change()
      # Backstop for the check-then-insert race above: harmless while no DB unique
      # index exists, and converts the constraint violation into :username_taken once
      # the separately-provided index is in place.
      |> Ecto.Changeset.unique_constraint(:username)

    case Repo.insert(changeset) do
      {:ok, user} ->
        try do
          UserKeyManager.create_user_dek(id)
          {:ok, user, admin?}
        rescue
          error ->
            Logger.error("DEK creation failed for #{id}: #{Exception.message(error)}")
            Repo.delete(user)
            {:error, :encryption_setup_failed}
        end

      {:error, changeset} ->
        if username_unique_violation?(changeset),
          do: {:error, :username_taken},
          else: {:error, :insert_failed}
    end
  end

  defp username_unique_violation?(changeset) do
    Enum.any?(changeset.errors, fn
      {:username, {_message, opts}} -> opts[:constraint] == :unique
      _other -> false
    end)
  end

  # --- authentication -------------------------------------------------------

  @doc """
  Verify a username/password. Returns `{:ok, user}` or a tagged error:
  `:not_found`, `:external_auth` (OIDC-only user), `:invalid` (bad password).
  """
  @spec authenticate(String.t() | nil, String.t() | nil) ::
          {:ok, User.t()} | {:error, :not_found | :external_auth | :invalid}
  def authenticate(username, password) do
    case get_user_by_username(username) do
      nil ->
        hash_without_user()
        {:error, :not_found}

      %User{} = user ->
        stored = stored_password_hash(user)

        cond do
          blank?(stored) ->
            hash_without_user()
            {:error, :external_auth}

          Bcrypt.verify_pass(password, stored) ->
            {:ok, user}

          true ->
            {:error, :invalid}
        end
    end
  end

  # Costs what a real check costs, so the time of the answer does not tell whether the name
  # exists. The library default is four times the work of our hashes, which told it as well.
  defp hash_without_user, do: Bcrypt.no_user_verify(log_rounds: @bcrypt_log_rounds)

  # passwordHash may be plaintext (fresh) or a DEK-sealed envelope (migrated). Unseal safely.
  defp stored_password_hash(%User{id: id, passwordHash: hash}) do
    case UserKeyManager.try_get_user_dek(id) do
      nil -> hash
      dek -> DataCrypto.decrypt_record("users", %{id: id, passwordHash: hash}, dek).passwordHash
    end
  end

  # --- sessions -------------------------------------------------------------

  @doc """
  The remember-me choice a login actually gets: what the client asked for, unless the
  `remember_me_enabled` login rule is off.
  """
  @spec effective_remember_me(term()) :: boolean()
  def effective_remember_me(requested), do: requested == true and Settings.remember_me_enabled?()

  @doc """
  Lifetime in seconds of a new login session. `remember_me` asks for the long-lived session
  (`remember_me_days`), otherwise the `session_timeout_hours` setting applies. A non-zero
  `session_max_hours` caps both. Every login path reaches this through
  `issue_login_session/4`, so this is the only place the TTL rules live.
  """
  @spec login_session_ttl(boolean()) :: pos_integer()
  def login_session_ttl(remember_me) do
    base =
      if remember_me == true,
        do: Settings.remember_me_days() * 86_400,
        else: session_timeout_hours() * 3600

    case Settings.session_max_hours() do
      0 -> base
      max_hours -> min(base, max_hours * 3600)
    end
  end

  @doc """
  Mint the session for a completed login. Password, LDAP, OIDC and the TOTP second step all
  call this, so one function decides the lifetime. Returns `{:ok, token, ttl_seconds}`, and
  the caller sets the cookie (or hands the token over) with that same `ttl_seconds`.
  """
  @spec issue_login_session(User.t(), String.t(), String.t(), boolean()) ::
          {:ok, String.t(), pos_integer()}
  def issue_login_session(%User{} = user, device_type, device_info, remember_me) do
    ttl_seconds = login_session_ttl(effective_remember_me(remember_me))
    {:ok, token, _session} = create_session(user, device_type, device_info, ttl_seconds)
    {:ok, token, ttl_seconds}
  end

  @doc """
  Create a login session and issue a session-bound JWT. Returns `{:ok, token, session}`.
  `ttl_seconds` sets both the JWT expiry and the session row's expires_at.
  """
  @spec create_session(User.t(), String.t(), String.t(), pos_integer()) ::
          {:ok, String.t(), Session.t()}
  def create_session(%User{id: user_id}, device_type, device_info, ttl_seconds) do
    session_id = Id.generate()
    token = Token.sign(%{"userId" => user_id, "sessionId" => session_id}, ttl_seconds)
    now = DateTime.utc_now()

    session =
      Repo.insert!(%Session{
        id: session_id,
        userId: user_id,
        # The token itself is never stored: it is verified by its signature and this row's id.
        jwtToken: "",
        deviceType: device_type,
        deviceInfo: device_info,
        createdAt: DateTime.to_iso8601(now),
        expiresAt: now |> DateTime.add(ttl_seconds, :second) |> DateTime.to_iso8601(),
        lastActiveAt: DateTime.to_iso8601(now)
      })

    {:ok, token, session}
  end

  @doc "Issue a short-lived interim token that only marks that TOTP is still required."
  @spec pending_totp_token(User.t()) :: String.t()
  def pending_totp_token(%User{id: user_id}),
    do: Token.sign(%{"userId" => user_id, "pendingTOTP" => true}, 600)

  @doc """
  True when the `totp_required` login rule stops `user` from getting a session until TOTP is
  set up.
  """
  @spec totp_enrolment_required?(User.t()) :: boolean()
  def totp_enrolment_required?(%User{totpEnabled: enabled}),
    do: enabled != true and Settings.totp_required?()

  @doc """
  Issue the enrol-only token for a user who must set up TOTP before they get a session. It has
  the `pending_totp_token/1` shape, so `verify_token/1` (every authenticated route) rejects it,
  plus a `totpEnrol` claim. Only `POST /users/totp/enrol/setup` and `/enrol/enable` accept it.
  """
  @spec totp_enrol_token(User.t()) :: String.t()
  def totp_enrol_token(%User{id: user_id}),
    do: Token.sign(%{"userId" => user_id, "pendingTOTP" => true, "totpEnrol" => true}, 600)

  @doc "Resolve the user of an enrol-only token, or `{:error, :invalid_token}`."
  @spec totp_enrol_user(term()) :: {:ok, User.t()} | {:error, :invalid_token}
  def totp_enrol_user(token) when is_binary(token) do
    with {:ok, %{"pendingTOTP" => true, "totpEnrol" => true, "userId" => user_id}} <-
           Token.verify(token),
         %User{} = user <- get_user(user_id) do
      {:ok, user}
    else
      _ -> {:error, :invalid_token}
    end
  end

  def totp_enrol_user(_), do: {:error, :invalid_token}

  @doc "Revoke a single session row by id."
  @spec revoke_session(String.t()) :: :ok
  def revoke_session(session_id) do
    Repo.delete_all(from(s in Session, where: s.id == ^session_id))
    :ok
  end

  @doc """
  Revoke every session belonging to a user, and with them the connections those sessions
  authorized.

  The data-plane sweep lives HERE rather than at the call sites, because there are two of
  them and they had drifted: `TermelixWeb.OidcController` deletes an account through this
  function, and it revoked the rows while leaving the account's shells and forwarded ports
  running. Putting it behind the function means "this user has no auth sessions left" and
  "this user holds no connections" cannot disagree again.

  Ordered: rows first, connections second. The reverse leaves a window in which a request
  that is still authorized re-opens what was just closed.
  """
  @spec revoke_all_sessions(String.t()) :: :ok
  def revoke_all_sessions(user_id) do
    Repo.delete_all(from(s in Session, where: s.userId == ^user_id))
    Termelix.Revocation.revoke_user(user_id, :sessions_revoked)
    :ok
  end

  @doc """
  Verify a JWT and the session it is bound to, returning the resolved user.

  Errors mirror the original's 401 discriminators:
  `:invalid`, `:expired`, `:totp_required`, `:session_not_found`, `:session_expired`,
  `:session_idle`, `:user_not_found`. `:session_idle` means the `session_idle_minutes` login
  rule ended the session (it is already revoked).

  A valid session also records activity (`Termelix.Sessions.touch/2`, throttled).
  """
  @spec verify_token(String.t()) ::
          {:ok, %{user: User.t(), claims: map()}}
          | {:error, atom()}
  def verify_token(token) do
    with {:ok, claims} <- Token.verify(token),
         :ok <- reject_pending_totp(claims),
         {:ok, _session} <- check_session(claims),
         %User{} = user <- fetch_claim_user(claims) do
      {:ok, %{user: user, claims: claims}}
    else
      {:error, reason} -> {:error, reason}
      nil -> {:error, :user_not_found}
    end
  end

  @doc """
  Whether an auth session still passes the checks every authenticated request gets: the row
  exists and no login rule (expiry, maximum age, idle time) has ended it. For a held connection
  such as the terminal WebSocket, which was authorized once and can outlive its session.
  """
  @spec session_live?(String.t()) :: boolean()
  def session_live?(session_id),
    do: match?({:ok, _}, check_session(%{"sessionId" => session_id}))

  defp reject_pending_totp(%{"pendingTOTP" => true}), do: {:error, :totp_required}
  defp reject_pending_totp(_), do: :ok

  defp check_session(%{"sessionId" => sid}) when is_binary(sid) do
    case Repo.get(Session, sid) do
      nil ->
        {:error, :session_not_found}

      %Session{expiresAt: expires_at} = session ->
        # Fail closed via `Termelix.Time`: an absent or unparseable `expiresAt` is expired, not
        # valid-forever. This used to be a local parser that returned "not expired" on both.
        cond do
          Termelix.Time.expired?(expires_at) ->
            {:error, :session_expired}

          over_max_age?(session) ->
            end_session(session, :session_expired)

          idle?(session) ->
            end_session(session, :session_idle)

          true ->
            unless Termelix.Sessions.recently_touched?(session),
              do: Termelix.Sessions.touch(session.id)

            {:ok, session}
        end
    end
  end

  defp check_session(_), do: {:ok, :no_session}

  # `session_max_hours` also ends sessions issued before the cap was set (or lowered), so the
  # cap is a real upper bound and not only a rule for new logins.
  defp over_max_age?(%Session{createdAt: created_at}) do
    case Settings.session_max_hours() do
      0 ->
        false

      max_hours ->
        case Termelix.Time.parse_iso8601(created_at) do
          {:ok, created} -> DateTime.diff(DateTime.utc_now(), created, :second) > max_hours * 3600
          :error -> true
        end
    end
  end

  # `session_idle_minutes`: no activity for longer than the limit. `lastActiveAt` is written at
  # most once per `Sessions.touch_interval_seconds/0`, so it can lag the real last request by
  # that much. The check adds the same allowance, so a user who is active is never signed out,
  # and an idle one is signed out at most one interval after the limit.
  defp idle?(%Session{} = session) do
    case Settings.session_idle_minutes() do
      0 ->
        false

      minutes ->
        limit = minutes * 60 + Termelix.Sessions.touch_interval_seconds()

        case Termelix.Time.parse_iso8601(session.lastActiveAt || session.createdAt) do
          {:ok, at} -> DateTime.diff(DateTime.utc_now(), at, :second) > limit
          :error -> true
        end
    end
  end

  # A login rule ended this session: delete the row and stop the terminals and tunnels it
  # opened, the same pair `DELETE /users/sessions/:sessionId` uses.
  defp end_session(%Session{id: sid, userId: user_id}, reason) do
    revoke_session(sid)
    Termelix.Revocation.revoke_session(user_id, sid)
    {:error, reason}
  end

  defp fetch_claim_user(%{"userId" => user_id}) when is_binary(user_id), do: get_user(user_id)
  defp fetch_claim_user(_), do: nil

  # --- helpers --------------------------------------------------------------

  defp blank?(nil), do: true
  defp blank?(str) when is_binary(str), do: String.trim(str) == ""
  defp blank?(_), do: false

  defp bool_toggle(env_var, setting_key, default) do
    case System.get_env(env_var) do
      "true" ->
        true

      "false" ->
        false

      _ ->
        case safe_setting(setting_key) do
          "true" -> true
          "false" -> false
          _ -> default
        end
    end
  end

  defp safe_setting(key) do
    Settings.get_value(key)
  rescue
    _ -> nil
  end
end
