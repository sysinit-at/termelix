defmodule Termelix.TicketRequests do
  @moduledoc """
  Break-glass access requests — the human workflow in front of `Termelix.AccessTickets`.

  An on-call engineer REQUESTS temporary access to a host; an admin APPROVES (setting the uses and
  duration) or DENIES; the requester ACTIVATES when ready, which is the moment the clock starts and
  a ticket (plus its one-time secret) is minted.

  ## Approve is not activate

  Approval records the grant and starts nothing — no ticket, no clock. Activation is what mints the
  ticket, so a request approved on Monday and activated on Friday spends its window from Friday. The
  granted duration is RE-CAPPED against live policy at activation, so tightening the cap between
  approval and activation is honoured.

  ## Auto-approve

  A request auto-approves — inserted straight as `approved`, no admin, no notification — when the
  requester already has access to the host: as its owner, as an admin, or through any active
  `host_access` grant (`Rbac.access_authority/2`). Break-glass is for the engineer who does NOT
  already have access; someone who does should not have to wait on an admin to get a scoped,
  expiring credential.

  Nobody reviewed such a request, so it is worth what the access behind it is worth. Activation
  asks again: without the access it is refused, and the ticket ends with a time-limited grant.

  ## One pending per target

  A partial UNIQUE index on `(requester_id, host_id) WHERE state='pending'` makes
  "one pending request per (requester, host)" atomic: a concurrent duplicate loses to the index and
  is returned as `{:error, :already_pending}`.
  """

  import Ecto.Query, only: [from: 2]

  require Logger

  alias Termelix.{AccessTickets, Alerts, Rbac, Repo, Settings}
  alias Termelix.Alerts.Notifier
  alias Termelix.Schema.{Host, TicketRequest, User}

  # How long a pending/approved request stands before the sweep marks it expired. Housekeeping, not
  # a security cap (the ticket's OWN expiry is what bounds access), so a fixed generous horizon.
  @request_ttl_seconds 7 * 86_400

  # --- requesting -------------------------------------------------------------

  @doc """
  File a break-glass request. `attrs` (string or atom keys): `durationSeconds`, `scopes` (list),
  optional `reason`.

  Auto-approves when the requester already has standing access (see the moduledoc). Enforces the
  per-user pending cap and one-pending-per-target. A NEW (non-auto-approved) request notifies admins
  off the caller's path; an auto-approved one does not. Returns `{:ok, request}`.
  """
  @spec request(User.t(), term(), map()) ::
          {:ok, TicketRequest.t()}
          | {:error,
             :host_not_found
             | :invalid_host_id
             | :scopes_required
             | :duration_required
             | {:unknown_scopes, [String.t()]}
             | :too_many_pending
             | :already_pending
             | Ecto.Changeset.t()}
  def request(%User{} = requester, host_id, attrs) do
    with {:ok, host_id} <- parse_host_id(host_id),
         %Host{} = _host <- fetch_host(host_id),
         {:ok, scopes} <- validate_scopes(attrs),
         {:ok, duration} <- fetch_duration(attrs),
         :ok <- under_pending_cap(requester.id) do
      auto? = Rbac.access_authority(requester, host_id) != :none
      insert_request(requester, host_id, scopes, duration, attrs, auto?)
    end
  end

  defp insert_request(requester, host_id, scopes, duration, attrs, auto?) do
    now = iso_now()
    capped = min(duration, Settings.ticket_max_duration_seconds())

    base = %{
      id: Termelix.Id.generate(),
      requesterId: requester.id,
      hostId: host_id,
      scopes: Jason.encode!(scopes),
      requestedDurationSeconds: duration,
      reason: reason(attrs),
      createdAt: now,
      expiresAt: expiry_iso()
    }

    attrs_for_state =
      if auto? do
        # Auto-approved skips the admin step, so the duration is capped now (approve would have
        # done it); uses stay nil = unlimited-within-window until/unless an admin narrows a real
        # request. The clock still only starts at activation.
        Map.merge(base, %{state: "approved", grantedDurationSeconds: capped, reviewedAt: now})
      else
        Map.put(base, :state, "pending")
      end

    %TicketRequest{}
    |> TicketRequest.changeset(attrs_for_state)
    |> Repo.insert()
    |> case do
      {:ok, request} ->
        unless auto?, do: notify_admins(request)
        {:ok, request}

      {:error, changeset} ->
        if pending_unique_violation?(changeset),
          do: {:error, :already_pending},
          else: {:error, changeset}
    end
  end

  # --- reviewing (admin) ------------------------------------------------------

  @doc """
  Approve a pending request. Uses are ADMIN-controlled (`grantedUses`, capped at
  `ticket_max_uses`, absent ⇒ unlimited, anything but a positive number is `:invalid_uses`); the
  granted duration is `min(grantedDuration ‖ requested, ticket_max_duration_seconds)`. NO ticket is
  minted and the clock does NOT start — approval is a grant, not access. Returns `{:ok, request}`.
  """
  @spec approve(User.t(), String.t(), map()) ::
          {:ok, TicketRequest.t()}
          | {:error, :not_found | :not_pending | :invalid_uses | Ecto.Changeset.t()}
  def approve(%User{} = admin, request_id, attrs \\ %{}) do
    case Repo.get(TicketRequest, request_id) do
      nil -> {:error, :not_found}
      %TicketRequest{state: "pending"} = request -> do_approve(admin, request, attrs)
      %TicketRequest{} -> {:error, :not_pending}
    end
  end

  defp do_approve(admin, request, attrs) do
    uses_keys = ["grantedUses", :grantedUses, "granted_uses", :granted_uses]

    with {:ok, uses} <- AccessTickets.parse_uses(attrs, uses_keys) do
      base =
        get_int(attrs, [
          "grantedDuration",
          :grantedDuration,
          "granted_duration",
          :granted_duration
        ])

      requested = request.requestedDurationSeconds
      granted_duration = min(base || requested, Settings.ticket_max_duration_seconds())

      request
      |> TicketRequest.changeset(%{
        state: "approved",
        grantedDurationSeconds: granted_duration,
        grantedUses: uses && min(uses, Settings.ticket_max_uses()),
        reviewedBy: admin.id,
        reviewedAt: iso_now()
      })
      |> Repo.update()
    end
  end

  @doc "Deny a pending request with a reason. Returns `{:ok, request}`."
  @spec deny(User.t(), String.t(), term()) ::
          {:ok, TicketRequest.t()} | {:error, :not_found | :not_pending | Ecto.Changeset.t()}
  def deny(%User{} = admin, request_id, reason) do
    case Repo.get(TicketRequest, request_id) do
      nil ->
        {:error, :not_found}

      %TicketRequest{state: "pending"} = request ->
        request
        |> TicketRequest.changeset(%{
          state: "denied",
          denyReason: to_string_or_nil(reason),
          reviewedBy: admin.id,
          reviewedAt: iso_now()
        })
        |> Repo.update()

      %TicketRequest{} ->
        {:error, :not_pending}
    end
  end

  # --- activating (requester) -------------------------------------------------

  @doc """
  Activate an approved request — ONLY the requester, ONLY from `approved`. This is where the clock
  starts: the granted duration is RE-CAPPED against CURRENT policy, a ticket is minted with
  `owner_id = host.userId`, `created_by = reviewed_by`, `request_id`, and the granted uses, and the
  request moves to `activated` with `ticket_id`/`activated_at` set. Returns `{:ok, request, secret}`
  — the secret ONCE.
  """
  @spec activate(User.t(), String.t()) ::
          {:ok, TicketRequest.t(), String.t()}
          | {:error,
             :not_found
             | :forbidden
             | :not_approved
             | :expired
             | :access_ended
             | :host_not_found
             | Ecto.Changeset.t()}
  def activate(%User{} = requester, request_id) do
    case Repo.get(TicketRequest, request_id) do
      nil ->
        {:error, :not_found}

      %TicketRequest{requesterId: rid} when rid != requester.id ->
        {:error, :forbidden}

      %TicketRequest{state: state} when state != "approved" ->
        {:error, :not_approved}

      %TicketRequest{} = request ->
        do_activate(requester, request)
    end
  end

  # Approved -> activated must be won atomically BEFORE a ticket is minted, or two concurrent
  # activations of the same request both pass the (racy) state check above, both mint a ticket, and
  # the admin's use cap is spent twice. The `update_all` re-checks `state == "approved"` (and that
  # the request has not itself expired) directly against the row, so only one caller's `count` comes
  # back 1; the loser gets a proper error instead of a second ticket. Everything — the state flip,
  # the mint, and (were it to fail) the rollback of both — runs inside one transaction, and this repo
  # opens `:immediate` transactions, so the re-check below serializes against a concurrent activator
  # rather than racing it.
  defp do_activate(requester, request) do
    now_iso = iso_now()

    Repo.transaction(fn ->
      {count, _} =
        Repo.update_all(
          from(r in TicketRequest,
            where: r.id == ^request.id and r.state == "approved" and r.expiresAt > ^now_iso
          ),
          set: [state: "activated", activatedAt: now_iso]
        )

      if count == 1 do
        mint_for_activation(request, now_iso, granted_duration(requester, request))
      else
        Repo.rollback(activation_conflict(request, now_iso))
      end
    end)
    |> case do
      {:ok, {:ok, updated, secret}} -> {:ok, updated, secret}
      {:error, reason} -> {:error, reason}
    end
  end

  # An admin's approval stands on its own. An auto-approved request (nobody reviewed it) rests on
  # the requester's own access, which can have ended since, and which ends when a grant does.
  defp granted_duration(_requester, %{reviewedBy: reviewer} = request) when is_binary(reviewer),
    do: request.grantedDurationSeconds

  defp granted_duration(requester, request) do
    case Rbac.access_authority(requester, request.hostId) do
      :none -> Repo.rollback(:access_ended)
      authority -> Rbac.cap_duration(authority, request.grantedDurationSeconds)
    end
  end

  defp mint_for_activation(request, activated_at, granted_duration) do
    case Rbac.get_host(request.hostId) do
      nil ->
        Repo.rollback(:host_not_found)

      %Host{} = host ->
        # Re-cap against live policy — `create_ticket/1` caps again too, but reading it here keeps
        # the intent explicit at the point the clock starts.
        capped = min(granted_duration, Settings.ticket_max_duration_seconds())

        params = %{
          owner_id: host.userId,
          created_by: request.reviewedBy,
          host_id: request.hostId,
          scopes: decode_list(request.scopes),
          duration_seconds: capped,
          max_uses: request.grantedUses,
          request_id: request.id
        }

        case AccessTickets.create_ticket(params) do
          {:ok, ticket, secret} ->
            {:ok, updated} =
              request
              |> TicketRequest.changeset(%{
                state: "activated",
                ticketId: ticket.id,
                activatedAt: activated_at
              })
              |> Repo.update()

            {:ok, updated, secret}

          {:error, changeset} ->
            Repo.rollback(changeset)
        end
    end
  end

  # The atomic flip already told us WHY it lost (`count == 0`): either the row was not in
  # `"approved"` state at that instant (someone else activated/denied it, or it raced this same
  # requester) or its `expiresAt` had already passed. `request` is the pre-transaction read, so a
  # concurrent winner shows up here as "still approved, not expired" — reported as `:not_approved`,
  # the same catch-all the pre-check above already uses for that family of states.
  defp activation_conflict(request, now_iso) do
    if request.state == "approved" and request.expiresAt <= now_iso do
      :expired
    else
      :not_approved
    end
  end

  # --- listing / sweep --------------------------------------------------------

  @doc "A requester's own requests, newest first (public shapes)."
  @spec list_for_requester(String.t()) :: [map()]
  def list_for_requester(user_id) do
    Repo.all(
      from r in TicketRequest,
        where: r.requesterId == ^user_id,
        order_by: [desc: r.createdAt]
    )
    |> Enum.map(&to_public/1)
  end

  @doc "All pending requests, newest first — the admin review queue (public shapes)."
  @spec list_pending() :: [map()]
  def list_pending do
    Repo.all(
      from r in TicketRequest,
        where: r.state == "pending",
        order_by: [desc: r.createdAt]
    )
    |> Enum.map(&to_public/1)
  end

  @doc "Mark stale pending/approved requests past their `expires_at` as expired. Returns the count."
  @spec sweep_expired(DateTime.t()) :: non_neg_integer()
  def sweep_expired(now \\ DateTime.utc_now()) do
    now_iso = DateTime.to_iso8601(now)

    {count, _} =
      Repo.update_all(
        from(r in TicketRequest,
          where: r.state in ["pending", "approved"] and r.expiresAt <= ^now_iso
        ),
        set: [state: "expired"]
      )

    count
  end

  @doc "The public shape of a request — flat camelCase, no secret (there is none until activation)."
  @spec to_public(TicketRequest.t()) :: map()
  def to_public(%TicketRequest{} = r) do
    %{
      id: r.id,
      requesterId: r.requesterId,
      hostId: r.hostId,
      scopes: decode_list(r.scopes),
      requestedDurationSeconds: r.requestedDurationSeconds,
      grantedDurationSeconds: r.grantedDurationSeconds,
      grantedUses: r.grantedUses,
      reason: r.reason,
      state: r.state,
      denyReason: r.denyReason,
      reviewedBy: r.reviewedBy,
      reviewedAt: r.reviewedAt,
      activatedAt: r.activatedAt,
      ticketId: r.ticketId,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt
    }
  end

  # --- internals --------------------------------------------------------------

  defp under_pending_cap(user_id) do
    pending =
      Repo.aggregate(
        from(r in TicketRequest, where: r.requesterId == ^user_id and r.state == "pending"),
        :count,
        :id
      )

    if pending >= Settings.ticket_max_pending_per_user(),
      do: {:error, :too_many_pending},
      else: :ok
  end

  # Fan out OFF the caller's path — each channel is up to two 10s HTTP attempts, and a request must
  # not block on an admin's webhook. Copies `Termelix.AgentInbox`'s notify discipline. Only for a
  # NEW request that actually needs review; auto-approved requests never notify.
  defp notify_admins(request) do
    host_name = Alerts.host_display_name(request.hostId) || "Host ##{request.hostId}"
    payload = notification_payload(request, host_name)

    admins()
    |> Enum.flat_map(&Alerts.list_notification_channels(&1.id))
    |> Enum.each(fn channel ->
      Task.Supervisor.start_child(Termelix.TaskSupervisor, fn ->
        Notifier.send_notification(channel, payload)
      end)
    end)
  rescue
    error ->
      Logger.warning("ticket request notify failed: #{Exception.message(error)}")
      :ok
  end

  defp admins, do: Repo.all(from u in User, where: u.isAdmin == true)

  defp notification_payload(request, host_name) do
    %{
      hostName: host_name,
      hostId: request.hostId,
      ruleName: "Access request",
      triggerType: "ticket_request",
      severity: "info",
      message: "#{request.requesterId} requested access to #{host_name}",
      timestamp: request.createdAt,
      requestId: request.id
    }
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
    case Enum.reject(scopes, &(&1 in Termelix.ApiKeys.scopes())) do
      [] -> {:ok, scopes}
      unknown -> {:error, {:unknown_scopes, unknown}}
    end
  end

  defp fetch_duration(attrs) do
    case get_int(attrs, [
           "durationSeconds",
           :durationSeconds,
           "duration_seconds",
           :duration_seconds,
           "duration",
           :duration
         ]) do
      n when is_integer(n) and n > 0 -> {:ok, n}
      _ -> {:error, :duration_required}
    end
  end

  defp reason(attrs), do: to_string_or_nil(get(attrs, ["reason", :reason]))

  defp parse_host_id(id) do
    case parse_int(id) do
      n when is_integer(n) -> {:ok, n}
      nil -> {:error, :invalid_host_id}
    end
  end

  defp get_int(attrs, keys), do: parse_int(get(attrs, keys))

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

  defp to_string_or_nil(nil), do: nil
  defp to_string_or_nil(s), do: to_string(s)

  defp expiry_iso do
    DateTime.utc_now() |> DateTime.add(@request_ttl_seconds, :second) |> DateTime.to_iso8601()
  end

  defp iso_now, do: DateTime.utc_now() |> DateTime.to_iso8601()

  defp pending_unique_violation?(changeset) do
    Enum.any?(changeset.errors, fn
      {:requesterId, {"has already been taken", _}} -> true
      _ -> false
    end)
  end

  defp decode_list(nil), do: []

  defp decode_list(json) do
    case Jason.decode(json) do
      {:ok, list} when is_list(list) -> list
      _ -> []
    end
  end
end
