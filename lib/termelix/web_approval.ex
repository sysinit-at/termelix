defmodule Termelix.WebApproval do
  @moduledoc """
  Out-of-band, code-bound human approval of a single agent action (Feature 4).

  A write/wait agent verb on a PROTECTED host with no live grace does not run: the gate
  (`Termelix.AccessTickets.Approval.gate/2`) mints a **pending approval** here — an opaque
  `approvalId` plus a short human `code` — and both agent doors answer 202 carrying the code. The
  agent then long-polls `Termelix.Agent.wait_approval/3`; a human approves in the SPA by
  REPRODUCING the code (device-flow-style phishing-resistant binding), which writes a scoped
  **grace** entry; the agent retries the verb and the gate now says `:ok`.

  ## Grace is the durable truth; the broadcast is only latency

  The grace entry — written BEFORE any broadcast — is what makes the gate pass. A dropped or
  never-delivered `{:approval_resolved, ...}` broadcast costs the agent nothing but a timeout: it
  retries the verb, the gate finds the grace, and it proceeds. So this composes cleanly with an
  unreliable notification channel and needs no durable message log.

  ## Not the DB — ETS, on purpose

  Both tables are process-less, node-lifetime ETS owned by `Termelix.EtsOwner` and swept there,
  mirroring `Termelix.WsTickets`. A pending approval exists only while an agent is actively
  long-polling; a node restart just means that call fails and the agent retries. There is nothing
  to preserve across a restart, so there is nothing to pay a DB write for.

    * `:termelix_web_approvals` (pending) holds two row shapes in one `:set`:
      `{approval_id, %{...}}` — the pending record — and the idempotency index
      `{{:idx, user_id, principal, host_id}, approval_id}`, written with `:ets.insert_new/2` so a
      retry (or a hot loop ignoring the 202) reuses the SAME `approvalId` and mints NO new record
      and NO new notification (the `WsTickets.consume_jti` check-and-insert pattern).
    * `:termelix_web_approval_grace` holds `{{user_id, principal}, %{scope, ...}}`, where `scope` is
      `:all` or a `MapSet` of host ids. A fixed window from the moment of grant — NOT extended on
      use.

  ## Principal — the match key's identity, never a secret

  Grace and the idempotency index key on a `principal`: `{:ticket, ticket_id}` for a ticket-derived
  key (so every key redeemed from one ticket SHARES a grace — anti-fatigue for standing
  delegation), else `{:key, key.id}`. It is the credential's identity half, NEVER a password/key
  hash. Ticket-derived connects are STILL gated in v1 — a ticket is standing delegation, web
  approval is per-connect human-in-the-loop — tickets only WIDEN the grace's reach via the
  principal.
  """
  require Logger

  alias Termelix.Alerts
  alias Termelix.Alerts.Notifier
  alias Termelix.ApiKeys
  alias Termelix.Schema.ApiKey
  alias Termelix.Settings
  alias Termelix.WebApproval.Writer

  @pending_table :termelix_web_approvals
  @grace_table :termelix_web_approval_grace
  # How long past its deadline an unresolved writer claim is left alone before the sweep collects
  # it. Generous on purpose — see `Writer.sweep_stale_claims/2`.
  @claim_gc_ms 60_000

  # A per-(user, principal, host) pending is idempotent, so reaching this needs 16 DISTINCT
  # (principal, host) pendings at once — a DoS bound, not a limit a real workflow meets.
  @max_pending_per_user 16
  # Five wrong codes retire a pending (anti brute-force). The code is 32 bits of entropy, so this
  # is belt-and-braces over the RateLimiter bucket the human door also checks.
  @max_code_attempts 5

  @typep principal :: {:ticket, String.t()} | {:key, integer() | String.t()}

  # --- tables -----------------------------------------------------------------

  @doc "Create the ETS tables if absent. Idempotent; called by `Termelix.EtsOwner.init/1`."
  @spec ensure_table() :: :ok
  def ensure_table do
    new_table(@pending_table)
    new_table(@grace_table)
    Writer.ensure_claims()
    :ok
  end

  defp new_table(name) do
    :ets.new(
      name,
      [:named_table, :public, :set, {:write_concurrency, true}] ++ Termelix.EtsOwner.heir_opt()
    )

    :ok
  rescue
    ArgumentError -> :ok
  end

  # A writer outcome that never ran, or failed before touching anything, is honestly "nothing
  # changed" — the callback's mutations are ordered so that everything able to raise happens BEFORE
  # the first write. A caller-side TIMEOUT is different: the callback may have been mid-flight, so
  # the only honest answer is that the outcome is unknown.
  defp writer_reason(:indeterminate), do: :approval_indeterminate
  defp writer_reason(_backlog_or_failed), do: :approval_unavailable

  defp unwrap({:ok, value}), do: value
  defp unwrap({:error, reason}), do: {:error, writer_reason(reason)}

  # --- principal --------------------------------------------------------------

  @doc """
  The grace/index identity of `key`: `{:ticket, ticket_id}` for a ticket-derived key whose name is
  `ticket:<id>`, else `{:key, key.id}`. NOT a secret — see the moduledoc.
  """
  @spec principal(ApiKey.t()) :: principal()
  def principal(%ApiKey{} = key) do
    if ApiKeys.ticket_derived?(key) do
      case to_string(key.name) do
        "ticket:" <> id when id != "" -> {:ticket, id}
        _ -> {:key, key.id}
      end
    else
      {:key, key.id}
    end
  end

  # --- topics -----------------------------------------------------------------

  @doc "Per-user PubSub topic — carries `{:approval_requested, view}` / `{:approval_resolved, ...}`."
  @spec topic(String.t()) :: String.t()
  def topic(user_id), do: "web_approval_user:#{user_id}"

  @doc "Per-approval PubSub topic — the one a blocked `wait_approval` subscribes to."
  @spec approval_topic(String.t()) :: String.t()
  def approval_topic(approval_id), do: "web_approval:#{approval_id}"

  # --- grace ------------------------------------------------------------------

  @doc """
  Whether `key` already holds a live grace covering `host` — `:all`, or `host.id` in the targeted
  MapSet, and not expired. The gate's fast yes.
  """
  @spec has_grace?(ApiKey.t(), map()) :: boolean()
  def has_grace?(%ApiKey{} = key, host) do
    ensure_table()
    now = now_ms()
    gkey = {key.userId, principal(key)}

    case :ets.lookup(@grace_table, gkey) do
      [{^gkey, %{expires_at_ms: e, scope: scope}}] when e > now -> covers?(scope, host.id)
      _ -> false
    end
  end

  defp covers?(:all, _host_id), do: true
  defp covers?(%MapSet{} = set, host_id), do: MapSet.member?(set, host_id)
  defp covers?(_scope, _host_id), do: false

  # --- pending ----------------------------------------------------------------

  @doc """
  Ensure a pending approval exists for `(key, host)` and answer `{:error, {:approval_required,
  meta}}`.

  Idempotent per `(user, principal, host)`: the first caller mints the `approvalId` + `code`,
  broadcasts `{:approval_requested, view}`, and fans out a notification off-path; every retry (and
  a hot loop ignoring the 202) gets the SAME `approvalId`, mints no new record, and sends no new
  notification. Refuses with `:too_many_pending_approvals` past the per-user cap.
  """
  @spec ensure_pending(ApiKey.t(), map()) ::
          {:error, {:approval_required, map()}} | {:error, :too_many_pending_approvals}
  def ensure_pending(%ApiKey{} = key, host) do
    ensure_table()

    # The state change is serialised; the notification is NOT. It reads the user's channels from
    # the database, which must not block the writer — and under the test sandbox only the calling
    # process owns the connection.
    case Writer.run(fn -> do_ensure_pending(key, host, principal(key), 0) end) do
      {:ok, {result, {:notify, row}}} ->
        notify(row)
        result

      {:ok, {result, :no_notify}} ->
        result

      {:error, reason} ->
        {:error, writer_reason(reason)}
    end
  end

  # The idempotency index is written with `:ets.insert_new/2`; on a lost race we retry (bounded),
  # and the retry finds the winner's live record through the index.
  defp do_ensure_pending(_key, _host, _principal, attempts) when attempts > 3,
    do: {{:error, :too_many_pending_approvals}, :no_notify}

  defp do_ensure_pending(key, host, principal, attempts) do
    now = now_ms()
    ikey = {:idx, key.userId, principal, host.id}

    case indexed_live(ikey, now) do
      {:ok, row} ->
        {{:error, {:approval_required, view_meta(row)}}, :no_notify}

      :none ->
        if over_user_cap?(key.userId, now) do
          {{:error, :too_many_pending_approvals}, :no_notify}
        else
          approval_id = mint_approval_id()

          if :ets.insert_new(@pending_table, {ikey, approval_id}) do
            row = build_pending(key, host, principal, approval_id, now)
            :ets.insert(@pending_table, {approval_id, row})
            broadcast_requested(row)
            {{:error, {:approval_required, view_meta(row)}}, {:notify, row}}
          else
            do_ensure_pending(key, host, principal, attempts + 1)
          end
        end
    end
  end

  # The index points to a live (pending, unexpired) record, or it does not — a stale index is
  # cleared inline so the caller can mint fresh.
  defp indexed_live(ikey, now) do
    case :ets.lookup(@pending_table, ikey) do
      [{^ikey, approval_id}] ->
        case :ets.lookup(@pending_table, approval_id) do
          [{^approval_id, %{status: :pending, expires_at_ms: e} = row}] when e > now ->
            {:ok, row}

          _ ->
            :ets.delete(@pending_table, ikey)
            :none
        end

      [] ->
        :none
    end
  end

  defp over_user_cap?(user_id, now) do
    count =
      :ets.foldl(
        fn
          {id, %{user_id: ^user_id, status: :pending, expires_at_ms: e}}, acc
          when is_binary(id) ->
            if e > now, do: acc + 1, else: acc

          _other, acc ->
            acc
        end,
        0,
        @pending_table
      )

    count >= @max_pending_per_user
  end

  @doc """
  A pending record owned by `user_id`, or `:error` — ownership-scoped for `wait_approval`. Returns
  the internal row (the caller reads `:principal`, `:status` from it); never leaves this app.
  """
  @spec get_pending(String.t(), term()) :: {:ok, map()} | :error
  def get_pending(user_id, approval_id) when is_binary(approval_id) do
    ensure_table()

    case :ets.lookup(@pending_table, approval_id) do
      [{^approval_id, %{user_id: ^user_id} = row}] -> {:ok, row}
      _ -> :error
    end
  end

  def get_pending(_user_id, _approval_id), do: :error

  @doc "A user's live (pending, unexpired) approvals as views, oldest first. The code IS included."
  @spec list_pending(String.t()) :: [map()]
  def list_pending(user_id) do
    ensure_table()
    now = now_ms()

    :ets.foldl(
      fn
        {id, %{user_id: ^user_id, status: :pending, expires_at_ms: e} = row}, acc
        when is_binary(id) ->
          if e > now, do: [view(row) | acc], else: acc

        _other, acc ->
          acc
      end,
      [],
      @pending_table
    )
    |> Enum.sort_by(& &1.createdAt)
  end

  # --- approve / deny ---------------------------------------------------------

  @doc """
  Approve `approval_id` for `user_id` against a reproduced `code`, writing a scoped grace.

  Ownership is same-answer-as-missing: a foreign or absent id is `:approval_not_found` (no
  enumeration oracle). The code check is CONSTANT-TIME; a wrong code writes NO grace, increments the
  per-record attempt counter, and past `@max_code_attempts` retires the record. On a match the grace
  is written BEFORE the resolve broadcast (grace-is-truth), and `scope_choice` picks its reach:
  `"all_hosts"` → `:all`, anything else → this host only.
  """
  @spec approve(String.t(), term(), term(), term()) ::
          {:ok, map()}
          | {:error, :approval_not_found | :code_mismatch | :approval_expired}
  def approve(user_id, approval_id, code, scope_choice) do
    ensure_table()
    # A code that is not a string is not a code. Coercing it here — rather than letting
    # `to_string/1` meet a map inside the writer and raise — keeps malformed input a failed
    # attempt instead of an outage: this call runs in the SHARED writer, so what used to cost one
    # request would cost every approval on the node.
    code = if is_binary(code), do: code, else: ""

    # Read HERE, not in the closure. The writer's contract is that work touching the database stays
    # with the caller, and `Settings` is a read-through cache over it whose miss path rescues to the
    # compiled default. Reading it from the writer would therefore not fail loudly — it would
    # quietly substitute 900s for whatever this instance configured, and the length of a grace
    # window is not a value to get silently wrong.
    ttl_ms = Settings.web_approval_grace_seconds() * 1000

    unwrap(Writer.run(fn -> do_approve(user_id, approval_id, code, scope_choice, ttl_ms) end))
  end

  defp do_approve(user_id, approval_id, code, scope_choice, ttl_ms) do
    now = now_ms()

    with {:ok, row} <- fetch_approvable(user_id, approval_id, now) do
      if secure_code_match?(code, row.code) do
        write_grace(row, scope_choice, now, ttl_ms)
        approved = %{row | status: :approved}
        # Replaced in place, never removed: a reader — an agent's `wait_approval` doing its
        # ownership check — must never look into a hole where the record used to be.
        :ets.insert(@pending_table, {approval_id, approved})

        # The index goes with the resolution, but only while it still points here: a newer approval
        # may already own the key, and clobbering that one would strand it unapprovable.
        :ets.select_delete(@pending_table, [{{idx_key(row), approval_id}, [], [true]}])
        broadcast_resolved(user_id, approval_id, :approved)
        {:ok, view(approved)}
      else
        register_wrong_code(row, now)
        {:error, :code_mismatch}
      end
    end
  end

  @doc "Deny `approval_id` for `user_id`: retire the record, wake any waiter, write no grace."
  @spec deny(String.t(), term()) :: {:ok, map()} | {:error, :approval_not_found}
  def deny(user_id, approval_id) do
    ensure_table()
    unwrap(Writer.run(fn -> do_deny(user_id, approval_id) end))
  end

  defp do_deny(user_id, approval_id) do
    now = now_ms()

    with {:ok, row} <- fetch_approvable(user_id, approval_id, now) do
      denied = %{row | status: :denied}
      :ets.insert(@pending_table, {approval_id, denied})
      :ets.select_delete(@pending_table, [{{idx_key(row), approval_id}, [], [true]}])
      broadcast_resolved(user_id, approval_id, :denied)
      {:ok, view(denied)}
    end
  end

  # Only a live PENDING record owned by the user is approvable/deniable. A resolved, expired,
  # foreign or missing id all collapse into the same two answers a caller may act on.
  #
  # A plain read is not enough: the sweeper resolves rows too, and between this read and the
  # caller's write-back it could delete the record and broadcast `:expired`, after which the caller
  # re-inserted the record it had already read and broadcast `:approved` — a resurrected row and two
  # contradictory resolutions for one id.
  #
  # So the transition is claimed, but NOT by taking the record. Taking the record makes it briefly
  # invisible, and a reader that looks into that hole — an agent's `wait_approval` doing its
  # ownership check — gets a spurious "no such approval" for an approval that is merely being
  # answered. The IDEMPOTENCY INDEX is the better mutex: exactly one exists per live pending, it is
  # deleted precisely when the pending resolves, and nothing reads it to answer a user. Whoever
  # takes it wins the right to resolve; the loser finds it gone and does nothing. The record itself
  # is never removed here, so readers always see a consistent row.
  defp fetch_approvable(user_id, approval_id, now) when is_binary(approval_id) do
    case :ets.lookup(@pending_table, approval_id) do
      [{^approval_id, %{user_id: ^user_id, status: :pending, expires_at_ms: e} = row}]
      when e > now ->
        {:ok, row}

      [{^approval_id, %{user_id: ^user_id, status: :pending}}] ->
        {:error, :approval_expired}

      _ ->
        {:error, :approval_not_found}
    end
  end

  defp fetch_approvable(_user_id, _approval_id, _now), do: {:error, :approval_not_found}

  # A wrong code: bump the counter, and past the cap retire the record so a later gate mints a
  # fresh one rather than letting an attacker keep guessing at the same 32 bits. Runs inside the
  # writer (its only caller is `do_approve/5`), so no other mutation can interleave with it.
  defp register_wrong_code(row, _now) do
    attempts = row.code_attempts + 1

    if attempts >= @max_code_attempts do
      retired = %{row | status: :denied, code_attempts: attempts}
      :ets.insert(@pending_table, {row.approval_id, retired})
      # Only while it still points here — a newer approval may already own the key.
      :ets.select_delete(@pending_table, [{{idx_key(row), row.approval_id}, [], [true]}])
      broadcast_resolved(row.user_id, row.approval_id, :denied)
    else
      # A wrong code must not extend the record's life: keep its expiry, bump only the counter.
      :ets.insert(@pending_table, {row.approval_id, %{row | code_attempts: attempts}})
    end

    :ok
  end

  defp write_grace(row, scope_choice, now, ttl_ms) do
    scope =
      case to_string(scope_choice) do
        "all_hosts" -> :all
        _ -> MapSet.new([row.host_id])
      end

    entry = %{
      scope: scope,
      granted_at_ms: now,
      expires_at_ms: now + ttl_ms,
      approval_id: row.approval_id
    }

    :ets.insert(@grace_table, {{row.user_id, row.principal}, entry})
    entry
  end

  # Length is not secret (the code format is fixed public), so a mismatched length short-circuits;
  # equal-length inputs go through the constant-time compare.
  #
  # BOTH sides are normalised first — upper-cased with the grouping dash stripped — because the
  # dash is a readability affordance, not entropy. `A3F9-2C1B` is what we mint and show; a human
  # reading it off their agent's output may type it with the dash, without it, or paste it with a
  # space. Comparing the raw strings made every correct approval fail when the UI submitted the
  # ungrouped form: both sides were individually tested and the contract across the seam was not.
  # Normalising cannot widen what matches — the 32 bits are in the hex, and a wrong-length code
  # still fails.
  defp secure_code_match?(provided, stored) do
    Plug.Crypto.secure_compare(normalize_code(provided), normalize_code(stored))
  end

  defp normalize_code(value) when is_binary(value) do
    value
    |> String.upcase()
    |> String.replace(~r/[^A-F0-9]/, "")
  end

  defp normalize_code(_not_a_string), do: ""

  # --- revocation -------------------------------------------------------------

  @doc """
  Tear down everything `user_id` holds here: wake each blocked waiter with a `:revoked` resolve,
  then delete this user's pending records, index rows, and grace. Returns the counts.

  Returns `{:error, reason}` if the teardown could not be performed. It is **idempotent** — it
  deletes whatever it finds and a second run over a cleared user returns zeros — so a caller that
  cannot accept failure may simply call it again, including after an `:approval_indeterminate`.
  """
  @spec revoke_user(String.t()) ::
          %{pending_approvals: non_neg_integer(), grace_entries: non_neg_integer()}
          | {:error, :approval_unavailable | :approval_indeterminate}
  def revoke_user(user_id) do
    ensure_table()

    case Writer.run(fn -> do_revoke_user(user_id) end) do
      {:ok, counts} ->
        counts

      {:error, reason} ->
        # NOT a zero-count map. This is a security teardown, and a failure that looks exactly like
        # "there was nothing to revoke" is how a revoked user keeps a live approval and nobody ever
        # finds out. The caller is told, loudly, that it did not happen.
        Logger.error("web-approval revocation FAILED for #{user_id}: #{inspect(reason)}")
        {:error, writer_reason(reason)}
    end
  end

  defp do_revoke_user(user_id) do
    pending_ids =
      :ets.foldl(
        fn
          {id, %{user_id: ^user_id}}, acc when is_binary(id) -> [id | acc]
          _other, acc -> acc
        end,
        [],
        @pending_table
      )

    Enum.each(pending_ids, fn id ->
      broadcast_resolved(user_id, id, :revoked)
      :ets.delete(@pending_table, id)
    end)

    idx_keys =
      :ets.foldl(
        fn
          {{:idx, uid, _p, _h} = k, _id}, acc when uid == user_id -> [k | acc]
          _other, acc -> acc
        end,
        [],
        @pending_table
      )

    Enum.each(idx_keys, &:ets.delete(@pending_table, &1))

    grace_keys =
      :ets.foldl(
        fn
          {{uid, _p} = k, _v}, acc when uid == user_id -> [k | acc]
          _other, acc -> acc
        end,
        [],
        @grace_table
      )

    Enum.each(grace_keys, &:ets.delete(@grace_table, &1))

    %{pending_approvals: length(pending_ids), grace_entries: length(grace_keys)}
  end

  # --- sweep ------------------------------------------------------------------

  @doc """
  Drop expired pending records, then any index row orphaned by that (or pointing nowhere), then
  expired grace. Returns how many rows were removed. Driven every 60s by `Termelix.EtsOwner`.
  """
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(now \\ now_ms()) do
    ensure_table()

    case Writer.run(fn -> do_sweep_expired(now) end) do
      {:ok, removed} ->
        removed

      {:error, reason} ->
        # The next tick retries in 60s, so this is a log line rather than an error path — but it
        # must be a log line, because 0 otherwise reads as "swept, nothing to do".
        Logger.warning("web-approval sweep did not run: #{inspect(reason)}")
        0
    end
  end

  defp do_sweep_expired(now) do
    # Every elapsed row is collected — a row approved or denied earlier is retained only so a
    # waiter can read its decision, and once it has elapsed that retention is over, so removing it
    # is ordinary garbage collection.
    elapsed =
      :ets.foldl(
        fn
          {id, %{expires_at_ms: e} = row}, acc when is_binary(id) and e <= now -> [row | acc]
          _other, acc -> acc
        end,
        [],
        @pending_table
      )

    # An elapsed row that is already `:approved`/`:denied` is past its retention window: drop it
    # silently, because announcing `:expired` would contradict the resolution the operator already
    # saw and the waiting agent already acted on.
    {still_pending, terminal} = Enum.split_with(elapsed, &(&1.status == :pending))
    Enum.each(terminal, &:ets.delete(@pending_table, &1.approval_id))

    # Every elapsed pending row is expired — no claim, no index inspection, no three-way analysis.
    # Running in the writer means no resolution can be in flight: whatever `approve/4` or `deny/2`
    # did, it finished before this call started and left the row `:approved`/`:denied` (handled
    # above), and whatever they do next starts after this call returns. The elaborate version this
    # replaces existed only to guess at concurrent mutators that can no longer exist.
    pending_idx_removed =
      Enum.reduce(still_pending, 0, fn row, acc ->
        :ets.delete(@pending_table, row.approval_id)

        # Drop this row's index — but only while it still points HERE. A newer approval may already
        # own the key, and that one is live. Counted, because the return value claims to be every
        # row removed and an index row is a row.
        acc + :ets.select_delete(@pending_table, [{{idx_key(row), row.approval_id}, [], [true]}])
      end)

    expired = still_pending
    expired_ids = Enum.map(expired, & &1.approval_id)

    # Announce the genuine expiries, exactly as `approve/4` and `deny/2` announce theirs. Dropping
    # a pending row silently strands both consumers: an agent long-polling `wait_approval` sits
    # until its own timeout with no answer, and the SPA keeps rendering a row whose countdown has
    # run out. A resolution nobody is told about is not a resolution.
    Enum.each(expired, fn row ->
      broadcast_resolved(row.user_id, row.approval_id, :expired)
    end)

    orphan_idx =
      :ets.foldl(
        fn
          {{:idx, _u, _p, _h} = k, id}, acc ->
            if :ets.member(@pending_table, id), do: acc, else: [k | acc]

          _other, acc ->
            acc
        end,
        [],
        @pending_table
      )

    Enum.each(orphan_idx, &:ets.delete(@pending_table, &1))

    grace_expired =
      :ets.foldl(
        fn {k, %{expires_at_ms: e}}, acc ->
          if e <= now, do: [k | acc], else: acc
        end,
        [],
        @grace_table
      )

    Enum.each(grace_expired, &:ets.delete(@grace_table, &1))

    # Claim rows abandoned by both the writer and their caller. Owned by `Writer` (this runs inside
    # it) because that is where the table's invariants live; see `sweep_stale_claims/2`.
    stale_claims = Writer.sweep_stale_claims(now, @claim_gc_ms)

    # Everything this call removed, including the terminal records collected above — a sweep that
    # under-reports its own work makes "is anything leaking?" unanswerable from the number.
    length(expired_ids) + pending_idx_removed + length(terminal) + length(orphan_idx) +
      length(grace_expired) + stale_claims
  end

  @doc false
  @spec reset_all() :: :ok
  def reset_all do
    ensure_table()
    :ets.delete_all_objects(@pending_table)
    :ets.delete_all_objects(@grace_table)
    :ok
  end

  # --- notification -----------------------------------------------------------

  # Off the caller's path (a webhook is up to two 10s attempts), and ONLY on first create — the
  # idempotent retry path never reaches here. The code rides the payload so a channel that shows
  # the message body (ntfy) and one that ships JSON (webhook) both carry it; approval is in the SPA
  # (ntfy has no action buttons), so the link points there.
  defp notify(row) do
    payload = notification_payload(row)

    row.user_id
    |> Alerts.list_notification_channels()
    |> Enum.each(fn channel ->
      Task.Supervisor.start_child(Termelix.TaskSupervisor, fn ->
        Notifier.send_notification(channel, payload)
      end)
    end)
  rescue
    error ->
      Logger.warning("web approval notify failed: #{Exception.message(error)}")
      :ok
  end

  defp notification_payload(row) do
    link = approval_link()

    %{
      hostName: row.host_name,
      hostId: row.host_id,
      ruleName: "Web approval required",
      triggerType: "web_approval",
      severity: "warning",
      approvalId: row.approval_id,
      code: row.code,
      message:
        "Agent access to #{row.host_name} needs approval. Code: #{row.code}. Approve at #{link}"
    }
  end

  # `/web-approvals` is the API route (claimed in the router ahead of the SPA fallback), so linking
  # an operator there hands them JSON — or a 401 in a browser without the cookie — never the app.
  # The SPA has no router and deep-links by query param; `?view=` is also wrong, because that puts
  # it into fullscreen single-feature mode. `?attention=approvals` is the param the SPA reads on
  # mount to preselect the Needs-You panel.
  defp approval_link do
    base = String.trim_trailing(TermelixWeb.Endpoint.url(), "/")
    base <> "/?attention=approvals"
  rescue
    _ -> "the Termelix web app"
  end

  # --- broadcast --------------------------------------------------------------

  # Broadcasts are best-effort by design — grace is the durable truth and a missed message costs an
  # agent one timeout — and they run AFTER the state is committed. So they must not raise: a
  # PubSub failure here would surface as "the approval failed" to an operator whose approval had in
  # fact been granted, which is the one lie this module must not tell.
  defp safe_broadcast(topic, message) do
    Phoenix.PubSub.broadcast(Termelix.PubSub, topic, message)
    :ok
  rescue
    error ->
      Logger.error("web-approval broadcast failed on #{topic}: #{Exception.message(error)}")
      :ok
  catch
    kind, reason ->
      Logger.error("web-approval broadcast #{kind} on #{topic}: #{inspect(reason)}")
      :ok
  end

  defp broadcast_requested(row) do
    safe_broadcast(topic(row.user_id), {:approval_requested, view(row)})
  end

  # BOTH topics: the per-approval one wakes the blocked agent, the per-user one updates the SPA.
  defp broadcast_resolved(user_id, approval_id, decision) do
    msg = {:approval_resolved, approval_id, decision}
    safe_broadcast(approval_topic(approval_id), msg)
    safe_broadcast(topic(user_id), msg)
  end

  # --- rows / views -----------------------------------------------------------

  defp build_pending(key, host, principal, approval_id, now) do
    ttl_ms = Settings.web_approval_ttl_seconds() * 1000
    wall = DateTime.utc_now()

    %{
      approval_id: approval_id,
      user_id: key.userId,
      key_id: key.id,
      key_prefix: key.keyPrefix,
      principal: principal,
      host_id: host.id,
      host_name: host.name || "Host ##{host.id}",
      code: mint_code(),
      scope_requested: "this_host",
      status: :pending,
      code_attempts: 0,
      created_at: iso(wall),
      expires_at: iso(DateTime.add(wall, div(ttl_ms, 1000), :second)),
      expires_at_ms: now + ttl_ms
    }
  end

  defp idx_key(row), do: {:idx, row.user_id, row.principal, row.host_id}

  # The human-door listing / SSE view — carries the code (the stream is per-user + authenticated).
  defp view(row) do
    %{
      approvalId: row.approval_id,
      hostId: row.host_id,
      hostName: row.host_name,
      code: row.code,
      agentKeyPrefix: row.key_prefix,
      scopeRequested: row.scope_requested,
      status: to_string(row.status),
      createdAt: row.created_at,
      expiresAt: row.expires_at
    }
  end

  # The 202 / MCP isError payload half (shared field set built by `Termelix.Agent.approval_payload/1`).
  defp view_meta(row) do
    %{
      approvalId: row.approval_id,
      code: row.code,
      hostId: row.host_id,
      expiresAt: row.expires_at,
      scope: row.scope_requested
    }
  end

  # --- mint -------------------------------------------------------------------

  defp mint_approval_id, do: :crypto.strong_rand_bytes(16) |> Base.url_encode64(padding: false)

  # 4 random bytes → 8 upper-hex chars → "A3F9-2C1B". Unbiased: hex divides 256 evenly, so there is
  # no modulo and no rejection sampling to get wrong.
  defp mint_code do
    <<a::binary-size(4), b::binary-size(4)>> = :crypto.strong_rand_bytes(4) |> Base.encode16()
    a <> "-" <> b
  end

  defp iso(dt), do: dt |> DateTime.truncate(:second) |> DateTime.to_iso8601()

  defp now_ms, do: System.monotonic_time(:millisecond)
end
