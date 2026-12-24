defmodule Termelix.AccessTickets do
  @moduledoc """
  Scoped, expiring, use-limited credentials that bind ONE user to ONE host and are redeemable by
  whoever holds the secret.

  ## The resolved authority decision

  Redemption mints a REAL, ephemeral `api_keys` row — a "ticket-derived key", prefix `tmxk_` — NOT
  a synthetic in-memory struct. That is the whole design: a phantom key struct dies the moment any
  existing seam reads it back by id (`Termelix.PromptQueue` calls `ApiKeys.reauthorize/1`, a
  `Repo.get`, at flush; a synthetic id returns nil and the queued prompt silently drops). A real
  row makes EVERY key path work unchanged — `ApiKeys.authenticate/1`, `Termelix.Agent.authorize`,
  `reauthorize/1`, the usage buffer, the revocation sweep — so `Termelix.Agent`,
  `Termelix.PromptQueue`, `ApiKeyAuth` and the agent/mcp controllers need no change at all.

  "N uses" therefore means N REDEMPTIONS: each redemption yields one derived key good for many
  verbs until `min(ticket.expiresAt, now + ticket_derived_session_ttl_seconds)`. A per-request
  decrement is deliberately rejected — it would make "3 uses" mean "3 HTTP calls".

  ## v1 scope

  A redeemed ticket reaches the `/agent` + `/mcp` verbs on the bound host — NOT the terminal PTY,
  NOT any `:authenticated` route. That falls out for free: the derived key is an ordinary agent key.

  ## The secret

  `tmxs_` + 32 random bytes, base64url — a distinct scheme from `api_keys`' `tmx_`, the derived
  key's `tmxk_`, and the hook token's `tmxh_`. Stored only as SHA-256; the plaintext is returned
  once, at mint, and cannot be recovered — the same discipline the other credential kinds keep.
  """

  import Ecto.Query, only: [from: 2]

  alias Termelix.{Accounts, ApiKeys, Audit, LoginProtection, RateLimiter, Rbac, Repo, Settings}
  alias Termelix.Schema.{AccessTicket, ApiKey, Host, TicketRequest, User}

  @secret_prefix "tmxs_"
  @prefix_length 12
  @secret_bytes 32
  @derived_prefix "tmxk_"

  # The sentinel "username" the durable per-IP block half is keyed on. It is not a real account, so
  # `LoginProtection.record_failure/3` never locks it (its per-account lockout only touches real
  # users) — the sentinel contributes to the IP block and nothing else.
  @redeem_sentinel "ticket:redeem"

  @doc "Whether the ticket subsystem is live (kill switch, default off)."
  @spec enabled?() :: boolean()
  def enabled?, do: Settings.tickets_enabled?()

  # --- minting ----------------------------------------------------------------

  @doc """
  Mint a ticket, authorizing the minter through `Rbac.can_manage_host_sharing/2` (owner, a `manage`
  grant, or admin bypass). `owner_id` is ALWAYS the host owner, so the derived key minted at
  redemption passes `ApiKeys.allows_host?`; `created_by` is the minter. A ticket minted on a
  time-limited grant ends with the grant.

  `attrs` (string or atom keys): `hostId`, `scopes` (list), `durationSeconds`, optional `maxUses`
  (absent ⇒ unlimited, see `parse_uses/2`), optional `label`. Duration and uses are capped at the
  live policy inside `create_ticket/1`. Returns `{:ok, ticket, secret}` — the secret ONCE.
  """
  @spec mint(User.t(), map()) ::
          {:ok, AccessTicket.t(), String.t()}
          | {:error,
             :host_not_found
             | :forbidden
             | :invalid_host_id
             | :scopes_required
             | :duration_required
             | :invalid_uses
             | {:unknown_scopes, [String.t()]}
             | Ecto.Changeset.t()}
  def mint(%User{} = minter, attrs) do
    with {:ok, host_id} <- fetch_int(attrs, ["hostId", :hostId, "host_id", :host_id]),
         %Host{} = host <- fetch_host(host_id),
         {:ok, authority} <- authorize_manage(minter, host_id),
         {:ok, scopes} <- validate_scopes(attrs),
         {:ok, duration} <- fetch_duration(attrs),
         {:ok, uses} <- parse_uses(attrs, ["maxUses", :maxUses, "max_uses", :max_uses]) do
      create_ticket(%{
        owner_id: host.userId,
        created_by: minter.id,
        host_id: host_id,
        scopes: scopes,
        duration_seconds: Rbac.cap_duration(authority, duration),
        max_uses: uses,
        label: string_or_nil(get(attrs, ["label", :label]))
      })
    end
  end

  @doc """
  Insert a ticket row from an already-authorized params map. This is the unauthenticated core —
  `mint/2` calls it after an RBAC check, and `Termelix.TicketRequests.activate/2` calls it after an
  admin approval — so authorization is the CALLER's responsibility.

  `params`: `:owner_id`, `:host_id`, `:scopes` (list), `:duration_seconds`, optional `:created_by`,
  `:max_uses` (nil ⇒ unlimited), `:request_id`, `:label`. Duration and uses are capped at live
  policy HERE (so an approval re-caps against current policy at activation for free). Returns
  `{:ok, ticket, secret}`.
  """
  @spec create_ticket(map()) :: {:ok, AccessTicket.t(), String.t()} | {:error, Ecto.Changeset.t()}
  def create_ticket(params) do
    now = DateTime.utc_now()
    duration = min(params.duration_seconds, Settings.ticket_max_duration_seconds())
    uses = cap_uses(Map.get(params, :max_uses))

    secret =
      @secret_prefix <>
        Base.url_encode64(:crypto.strong_rand_bytes(@secret_bytes), padding: false)

    expires_at = now |> DateTime.add(duration, :second) |> DateTime.to_iso8601()

    row = %AccessTicket{
      id: Termelix.Id.generate(),
      ownerId: params.owner_id,
      createdBy: Map.get(params, :created_by),
      hostId: params.host_id,
      scopes: Jason.encode!(params.scopes),
      secretHash: ApiKeys.hash(secret),
      secretPrefix: String.slice(secret, 0, @prefix_length),
      usesLeft: uses,
      maxUses: uses,
      redeemedCount: 0,
      expiresAt: expires_at,
      isActive: true,
      requestId: Map.get(params, :request_id),
      label: Map.get(params, :label),
      createdAt: DateTime.to_iso8601(now)
    }

    case Repo.insert(row) do
      {:ok, ticket} -> {:ok, ticket, secret}
      {:error, changeset} -> {:error, changeset}
    end
  end

  # --- redemption -------------------------------------------------------------

  @typedoc "The redemption context — WHICH machine presented the secret, for forensics + gating."
  @type redeem_ctx :: %{optional(:ip) => String.t(), optional(:user_agent) => String.t()}

  @doc """
  Redeem a ticket secret, minting a ticket-derived key. `ctx` carries `:ip` and `:user_agent`.

  Gate order mirrors `Termelix.LoginProtection`'s no-oracle discipline:

    1. IP/rate FIRST — `RateLimiter.check_ticket_redeem/1` + the durable `LoginProtection` IP block
       — refused BEFORE any DB lookup, so a flood cannot spend the database probing secrets.
    2. Hash lookup — a miss is `:invalid`, the SAME refusal whether the secret never existed or was
       mistyped (no existence oracle). A failed lookup records an IP failure.
    3. Post-possession (the holder proved a 256-bit secret, so specific reasons are safe now):
       `:revoked` (inactive), `:expired` (fail-closed parse), `:exhausted` (uses run out).
    4. Owner account status: `:owner_unavailable` (owner deleted) or `:locked` (owner locked out).
       There is NO `isActive`/`disabled` column on `users`, so account status is DELETION +
       LOGIN-LOCKOUT only.
    5. Owner still owns the host: `:host_unavailable` (no use burned). The right the ticket was
       minted on still exists: else `:revoked` (no use burned, see `backed?/1`).
    6. ATOMIC use-decrement — one conditional `update_all` that re-checks active + uses>0, so a
       lost race or a just-revoked ticket yields `:exhausted` with no phantom redemption. Wrapped in
       a transaction with step 7 so a mint failure rolls the decrement back.
    7. Mint the derived key, expiring at `min(ticket.expiresAt, now + derived-session TTL)`.

  Returns `{:ok, %{token, expiresAt, hostId, scopes}}` — the token ONCE, via header/body only,
  NEVER an SSH username.
  """
  @spec redeem(term(), redeem_ctx()) ::
          {:ok, map()}
          | {:error,
             :invalid
             | :expired
             | :revoked
             | :exhausted
             | :rate_limited
             | {:blocked, pos_integer()}
             | :owner_unavailable
             | :locked
             | :host_unavailable
             | :mint_failed}
  def redeem(secret, ctx \\ %{}) do
    ip = Map.get(ctx, :ip) || "unknown"

    with :ok <- rate_gate(ip),
         {:ok, ticket} <- lookup(secret, ip),
         :ok <- post_possession(ticket),
         {:ok, owner} <- owner_status(ticket, ip),
         :ok <- owner_owns_host(ticket),
         :ok <- still_backed(ticket),
         {:ok, result} <- decrement_and_mint(ticket, ctx) do
      audit_redemption(owner, ticket, result, ctx)
      {:ok, Map.take(result, [:token, :expiresAt, :hostId, :scopes])}
    end
  end

  defp rate_gate(ip) do
    case RateLimiter.check_ticket_redeem(ip) do
      :ok ->
        RateLimiter.record_ticket_redeem(ip)

        case LoginProtection.check(ip, @redeem_sentinel) do
          :ok -> :ok
          {:blocked, s} -> {:error, {:blocked, s}}
          # A per-account lockout can never land on the sentinel (it is not a real user), so any
          # non-:ok that is not a block is treated as a block too — fail closed.
          {:locked, s} when is_integer(s) -> {:error, {:blocked, s}}
          _ -> {:error, {:blocked, 1}}
        end

      {:error, _retry_after} ->
        {:error, :rate_limited}
    end
  end

  # No oracle: a nonexistent secret and a mistyped one are the same `:invalid`, and a failed lookup
  # feeds the durable per-IP block so repeated guessing eventually blocks the source.
  defp lookup(secret, ip) when is_binary(secret) and secret != "" do
    case Repo.one(from t in AccessTicket, where: t.secretHash == ^ApiKeys.hash(secret)) do
      nil ->
        LoginProtection.record_failure(ip, @redeem_sentinel, credential_type: "ticket")
        {:error, :invalid}

      %AccessTicket{} = ticket ->
        {:ok, ticket}
    end
  end

  defp lookup(_secret, ip) do
    LoginProtection.record_failure(ip, @redeem_sentinel, credential_type: "ticket")
    {:error, :invalid}
  end

  defp post_possession(%AccessTicket{isActive: false}), do: {:error, :revoked}

  defp post_possession(%AccessTicket{} = ticket) do
    cond do
      expired?(ticket) -> {:error, :expired}
      is_integer(ticket.usesLeft) and ticket.usesLeft <= 0 -> {:error, :exhausted}
      true -> :ok
    end
  end

  # There is no `isActive`/`disabled` column on `users` (verified), so "owner account status" is
  # (a) the owner still exists AND (b) the owner is not locked out by `LoginProtection`.
  defp owner_status(%AccessTicket{ownerId: owner_id}, ip) do
    case Accounts.get_user(owner_id) do
      nil ->
        {:error, :owner_unavailable}

      %User{} = owner ->
        case LoginProtection.check(ip, owner.username) do
          :ok -> {:ok, owner}
          _ -> {:error, :locked}
        end
    end
  end

  defp owner_owns_host(%AccessTicket{hostId: host_id, ownerId: owner_id}) do
    if Repo.exists?(from h in Host, where: h.id == ^host_id and h.userId == ^owner_id),
      do: :ok,
      else: {:error, :host_unavailable}
  end

  defp still_backed(ticket), do: if(backed?(ticket), do: :ok, else: {:error, :revoked})

  # Whether the right a ticket was minted on still exists. The ticket acts as the host OWNER, so
  # nothing else notices when the person who minted it loses a grant, the admin role or the
  # account.
  #
  #   * Minted directly: the minter must still be allowed to share the host.
  #   * Break-glass, reviewed by an admin: that decision stands until somebody revokes the ticket.
  #   * Break-glass, approved without a review because the requester had access: they must still
  #     have it. Without the request row the requester's account is gone (ON DELETE CASCADE).
  defp backed?(%AccessTicket{requestId: nil} = ticket),
    do: holds?(ticket.createdBy, &Rbac.sharing_authority(&1, ticket.hostId))

  defp backed?(%AccessTicket{} = ticket) do
    case Repo.get(TicketRequest, ticket.requestId) do
      %TicketRequest{reviewedBy: reviewer} when is_binary(reviewer) -> true
      %TicketRequest{requesterId: id} -> holds?(id, &Rbac.access_authority(&1, ticket.hostId))
      nil -> false
    end
  end

  defp holds?(user_id, authority) do
    case is_binary(user_id) && Accounts.get_user(user_id) do
      %User{} = user -> authority.(user) != :none
      _ -> false
    end
  end

  # The TOCTOU fix and the mint, in one transaction. The conditional update_all re-checks active +
  # uses>0 atomically (SQLite: NULL + -1 = NULL, and `is_nil(usesLeft)` matches, so unlimited stays
  # unlimited and unbounded); 0 rows means we lost the race or it was just revoked → :exhausted.
  defp decrement_and_mint(%AccessTicket{} = ticket, _ctx) do
    ttl = Settings.ticket_derived_session_ttl_seconds()
    min_iso = min_expiry(ticket.expiresAt, ttl)
    scopes = decode_list(ticket.scopes)

    Repo.transaction(fn ->
      {rows, _} =
        Repo.update_all(
          from(t in AccessTicket,
            where:
              t.id == ^ticket.id and t.isActive == true and
                (is_nil(t.usesLeft) or t.usesLeft > 0)
          ),
          inc: [usesLeft: -1, redeemedCount: 1]
        )

      if rows == 0 do
        Repo.rollback(:exhausted)
      else
        Repo.update_all(
          from(t in AccessTicket, where: t.id == ^ticket.id),
          set: [lastUsedAt: DateTime.to_iso8601(DateTime.utc_now())]
        )

        attrs = %{
          name: "ticket:" <> ticket.id,
          scopes: scopes,
          host_ids: [ticket.hostId],
          expires_at: min_iso
        }

        case ApiKeys.create(ticket.ownerId, attrs, token_prefix: @derived_prefix) do
          {:ok, _key, token} ->
            %{token: token, expiresAt: min_iso, hostId: ticket.hostId, scopes: scopes}

          {:error, reason} ->
            Repo.rollback({:mint_failed, reason})
        end
      end
    end)
    |> case do
      {:ok, result} -> {:ok, result}
      {:error, :exhausted} -> {:error, :exhausted}
      {:error, {:mint_failed, reason}} -> {:error, {:mint_failed, reason}}
    end
  end

  defp audit_redemption(owner, ticket, result, ctx) do
    Audit.log(owner, "ticket_redeemed", "host", %{
      resource_id: to_string(ticket.hostId),
      details:
        Jason.encode!(%{
          ticketId: ticket.id,
          derivedKeyPrefix: String.slice(result.token, 0, @prefix_length),
          redeemerIp: Map.get(ctx, :ip)
        }),
      ip_address: Map.get(ctx, :ip),
      user_agent: Map.get(ctx, :user_agent, "ticket")
    })
  end

  # --- listing / revocation ---------------------------------------------------

  @doc "Tickets the user owns or created, newest first — public shapes, never secret/hash."
  @spec list_for_owner(String.t()) :: [map()]
  def list_for_owner(user_id) do
    Repo.all(
      from t in AccessTicket,
        where: t.ownerId == ^user_id or t.createdBy == ^user_id,
        order_by: [desc: t.createdAt]
    )
    |> Enum.map(&to_public/1)
  end

  @doc "Every ticket, newest first — the admin listing. Public shapes only."
  @spec list_all() :: [map()]
  def list_all do
    Repo.all(from t in AccessTicket, order_by: [desc: t.createdAt])
    |> Enum.map(&to_public/1)
  end

  @doc """
  Revoke one ticket the user owns, created, or (as admin) any — deactivating it AND cascade-
  deactivating its derived keys.

  The cascade is what keeps `PromptQueue.reauthorize` honest: a revoked ticket's derived key becomes
  inactive, `reauthorize/1` returns `:revoked`, and any prompt the queue held for it is dropped at
  flush rather than delivered under a credential that has been pulled.
  """
  @spec revoke(User.t(), String.t()) ::
          {:ok, %{ticketId: String.t(), derivedKeys: non_neg_integer()}}
          | {:error, :not_found | :forbidden}
  def revoke(%User{} = user, ticket_id) do
    case Repo.get(AccessTicket, ticket_id) do
      nil ->
        {:error, :not_found}

      %AccessTicket{} = ticket ->
        if ticket.ownerId == user.id or ticket.createdBy == user.id or user.isAdmin == true do
          Repo.update_all(
            from(t in AccessTicket, where: t.id == ^ticket_id),
            set: [isActive: false]
          )

          {:ok, %{ticketId: ticket_id, derivedKeys: deactivate_derived_keys([ticket_id])}}
        else
          {:error, :forbidden}
        end
    end
  end

  @doc """
  Deactivate every active ticket owned by `user_id` AND their derived keys, returning the ticket
  count. Revocation's ticket surface — a ticket is a long-lived credential a holder can redeem into
  a working key, so a revoked owner's tickets must go with their keys.
  """
  @spec deactivate_all_for_owner(String.t()) :: non_neg_integer()
  def deactivate_all_for_owner(user_id) do
    ids =
      Repo.all(
        from t in AccessTicket,
          where: t.ownerId == ^user_id and t.isActive == true,
          select: t.id
      )

    deactivate_tickets(ids)
  end

  @doc """
  Deactivate every active ticket `user_id` MINTED directly AND their derived keys, returning the
  ticket count.

  The holder of a `manage` grant and an admin mint tickets on hosts of somebody else. Those
  tickets are owned by the host owner, so `deactivate_all_for_owner/1` misses them. A break-glass
  ticket names the admin who approved it in the same column. It belongs to the requester and is
  left alone here.
  """
  @spec deactivate_all_minted_by(String.t()) :: non_neg_integer()
  def deactivate_all_minted_by(user_id) do
    ids =
      Repo.all(
        from t in AccessTicket,
          where: t.createdBy == ^user_id and is_nil(t.requestId) and t.isActive == true,
          select: t.id
      )

    deactivate_tickets(ids)
  end

  @doc """
  Deactivate the active tickets for `host_id` whose right has ended AND their derived keys,
  returning the ticket count. Called when a grant on the host is revoked: redemption checks the
  same rule, but a key that was redeemed before would work until its session ends.
  """
  @spec deactivate_unbacked(integer()) :: non_neg_integer()
  def deactivate_unbacked(host_id) do
    Repo.all(from t in AccessTicket, where: t.hostId == ^host_id and t.isActive == true)
    |> Enum.reject(&backed?/1)
    |> Enum.map(& &1.id)
    |> deactivate_tickets()
  end

  @doc """
  Deactivate the tickets a requester ACTIVATED (via break-glass) AND their derived keys, returning
  the count.

  The break-glass edge: a ticket minted by a requester's activation is OWNED by the host owner, so
  `deactivate_all_for_owner/1` on the requester would miss it. Revoking the requester must still cut
  the access they hold, so this follows their activated requests to the tickets and derived keys.
  """
  @spec revoke_for_requester(String.t()) :: non_neg_integer()
  def revoke_for_requester(user_id) do
    ticket_ids =
      Repo.all(
        from r in TicketRequest,
          where: r.requesterId == ^user_id and not is_nil(r.ticketId),
          select: r.ticketId
      )

    deactivate_tickets(ticket_ids)
  end

  @doc """
  Mark past-expiry tickets inactive and deactivate their derived keys, returning the count.

  Minimal and optional: expiry is already authoritative at redeem (fail-closed) and the derived key
  self-expires, so this is housekeeping — it keeps a listing honest and lets a periodic task reclaim
  rows, but nothing depends on it running.
  """
  @spec sweep_expired(DateTime.t()) :: non_neg_integer()
  def sweep_expired(now \\ DateTime.utc_now()) do
    now_iso = DateTime.to_iso8601(now)

    ids =
      Repo.all(
        from t in AccessTicket,
          where: t.isActive == true and t.expiresAt <= ^now_iso,
          select: t.id
      )

    deactivate_tickets(ids)
  end

  @doc "The public shape of a ticket: everything except anything that could be replayed."
  @spec to_public(AccessTicket.t()) :: map()
  def to_public(%AccessTicket{} = t) do
    %{
      id: t.id,
      ownerId: t.ownerId,
      createdBy: t.createdBy,
      hostId: t.hostId,
      scopes: decode_list(t.scopes),
      secretPrefix: t.secretPrefix,
      usesLeft: t.usesLeft,
      maxUses: t.maxUses,
      redeemedCount: t.redeemedCount,
      expiresAt: t.expiresAt,
      isActive: t.isActive,
      requestId: t.requestId,
      label: t.label,
      createdAt: t.createdAt,
      lastUsedAt: t.lastUsedAt
    }
  end

  @doc """
  The use limit a caller asked for, under the first of `keys` that has a value: a positive integer,
  or nil (no limit) when there is none. Anything else is `:invalid_uses`. A limit that was
  understood as "none" would turn a typo into a ticket without a limit.
  """
  @spec parse_uses(map(), [term()]) :: {:ok, pos_integer() | nil} | {:error, :invalid_uses}
  def parse_uses(attrs, keys) do
    case keys |> Enum.map(&Map.get(attrs, &1)) |> Enum.reject(&is_nil/1) do
      [] ->
        {:ok, nil}

      [value | _] ->
        case parse_int(value) do
          n when is_integer(n) and n > 0 -> {:ok, n}
          _ -> {:error, :invalid_uses}
        end
    end
  end

  # --- internals --------------------------------------------------------------

  # The tickets and the keys they minted, as one step. Returns how many tickets were still active.
  defp deactivate_tickets(ids) do
    {count, _} =
      Repo.update_all(
        from(t in AccessTicket, where: t.id in ^ids and t.isActive == true),
        set: [isActive: false]
      )

    deactivate_derived_keys(ids)
    count
  end

  defp deactivate_derived_keys([]), do: 0

  defp deactivate_derived_keys(ticket_ids) do
    names = Enum.map(ticket_ids, &("ticket:" <> &1))

    {count, _} =
      Repo.update_all(
        from(k in ApiKey, where: k.name in ^names and k.isActive == true),
        set: [isActive: false]
      )

    count
  end

  defp authorize_manage(minter, host_id) do
    case Rbac.sharing_authority(minter, host_id) do
      :none -> {:error, :forbidden}
      authority -> {:ok, authority}
    end
  end

  defp fetch_host(host_id) do
    case Rbac.get_host(host_id) do
      %Host{} = host -> host
      nil -> {:error, :host_not_found}
    end
  end

  defp validate_scopes(attrs) do
    scopes = attrs |> get(["scopes", :scopes]) |> List.wrap() |> Enum.map(&to_string/1)

    cond do
      scopes == [] -> {:error, :scopes_required}
      true -> reject_unknown_scopes(scopes)
    end
  end

  defp reject_unknown_scopes(scopes) do
    case Enum.reject(scopes, &(&1 in ApiKeys.scopes())) do
      [] -> {:ok, scopes}
      unknown -> {:error, {:unknown_scopes, unknown}}
    end
  end

  defp fetch_duration(attrs) do
    case fetch_int(attrs, [
           "durationSeconds",
           :durationSeconds,
           "duration_seconds",
           :duration_seconds,
           "duration",
           :duration
         ]) do
      {:ok, n} when n > 0 -> {:ok, n}
      _ -> {:error, :duration_required}
    end
  end

  # nil ⇒ unlimited; a real value is capped at the live per-ticket-uses policy.
  defp cap_uses(nil), do: nil
  defp cap_uses(n) when is_integer(n) and n > 0, do: min(n, Settings.ticket_max_uses())
  defp cap_uses(_), do: nil

  defp fetch_int(attrs, keys) do
    case get(attrs, keys) do
      nil ->
        {:error, :invalid_host_id}

      value ->
        case parse_int(value) do
          n when is_integer(n) -> {:ok, n}
          nil -> {:error, :invalid_host_id}
        end
    end
  end

  defp get(attrs, keys) do
    Enum.find_value(keys, fn key ->
      case Map.get(attrs, key) do
        nil -> nil
        value -> value
      end
    end)
  end

  defp parse_int(n) when is_integer(n), do: n

  defp parse_int(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> n
      _ -> nil
    end
  end

  defp parse_int(_), do: nil

  defp string_or_nil(nil), do: nil
  defp string_or_nil(s), do: to_string(s)

  defp min_expiry(ticket_expires_at, ttl_seconds) do
    session_dt = DateTime.add(DateTime.utc_now(), ttl_seconds, :second)

    case DateTime.from_iso8601(to_string(ticket_expires_at)) do
      {:ok, ticket_dt, _} ->
        earlier =
          if DateTime.compare(ticket_dt, session_dt) == :lt, do: ticket_dt, else: session_dt

        DateTime.to_iso8601(earlier)

      # Unreachable in practice — an unparseable expiry is rejected as `:expired` before this — but
      # fail closed to the session horizon rather than trusting a corrupt field.
      _ ->
        DateTime.to_iso8601(session_dt)
    end
  end

  # Fail-closed, matching `ApiKeys` and the hook tokens: an unparseable expiry is EXPIRED, never
  # immortal.
  defp expired?(%AccessTicket{expiresAt: at}) do
    case DateTime.from_iso8601(to_string(at)) do
      {:ok, dt, _} -> DateTime.compare(DateTime.utc_now(), dt) == :gt
      _ -> true
    end
  end

  defp decode_list(nil), do: []

  defp decode_list(json) do
    case Jason.decode(json) do
      {:ok, list} when is_list(list) -> list
      _ -> []
    end
  end
end
