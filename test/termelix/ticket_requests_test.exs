defmodule Termelix.TicketRequestsTest do
  @moduledoc """
  The break-glass state machine: request → approve → activate (or deny), auto-approval when the
  requester already has standing access, one-pending-per-target, and the invariant that the clock
  starts at ACTIVATION (not approval) with the duration re-capped against live policy.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{AccessTickets, Accounts, Hosts, Rbac, Revocation, Settings, TicketRequests}
  alias Termelix.Schema.{AccessTicket, ApiKey, HostAccess, TicketRequest}

  setup do
    {:ok, admin, true} = Accounts.register_user("req-admin-#{unique()}", "correct horse battery")

    {:ok, owner, false} =
      Accounts.register_user("req-owner-#{unique()}", "a good long passphrase")

    {:ok, requester, false} =
      Accounts.register_user("req-user-#{unique()}", "another passphrase ok")

    {:ok, granted, false} =
      Accounts.register_user("req-grant-#{unique()}", "yet another passphrase")

    {:ok, host} = create_host(owner.id, "prod-01")
    {:ok, host_b} = create_host(owner.id, "prod-02")

    # `granted` holds a standing connect-level grant on `host` — the auto-approve condition.
    Rbac.upsert_host_access(%{
      hostId: host.id,
      grantedBy: owner.id,
      permissionLevel: "connect",
      expiresAt: nil,
      targetType: :user,
      targetUserId: granted.id
    })

    %{
      admin: admin,
      owner: owner,
      requester: requester,
      granted: granted,
      host: host,
      host_b: host_b
    }
  end

  defp unique, do: System.unique_integer([:positive])

  defp create_host(user_id, name) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: 22,
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  defp file(requester, host, opts \\ []) do
    TicketRequests.request(requester, host.id, %{
      scopes: Keyword.get(opts, :scopes, ["tmux:read"]),
      durationSeconds: Keyword.get(opts, :duration, 1800),
      reason: Keyword.get(opts, :reason, "on-call incident")
    })
  end

  describe "request/3" do
    test "a requester with no access files a PENDING request", ctx do
      assert {:ok, request} = file(ctx.requester, ctx.host)
      assert request.state == "pending"
      assert request.reviewedBy == nil
      assert request.grantedDurationSeconds == nil
    end

    test "a requester with standing host access is AUTO-APPROVED, no admin", ctx do
      assert {:ok, request} = file(ctx.granted, ctx.host)
      assert request.state == "approved"
      # Auto-approve caps the duration at request time (approve would have); uses stay unlimited.
      assert request.grantedDurationSeconds != nil
      assert request.grantedUses == nil
    end

    test "the host owner (who can manage sharing) is auto-approved too", ctx do
      assert {:ok, request} = file(ctx.owner, ctx.host)
      assert request.state == "approved"
    end

    test "validates host, scopes, and duration", ctx do
      assert {:error, :host_not_found} =
               TicketRequests.request(ctx.requester, 999_999, %{
                 scopes: ["tmux:read"],
                 durationSeconds: 60
               })

      assert {:error, :scopes_required} =
               TicketRequests.request(ctx.requester, ctx.host.id, %{
                 scopes: [],
                 durationSeconds: 60
               })

      assert {:error, :duration_required} =
               TicketRequests.request(ctx.requester, ctx.host.id, %{scopes: ["tmux:read"]})
    end

    test "one pending request per (requester, host) — the partial unique index", ctx do
      assert {:ok, _} = file(ctx.requester, ctx.host)
      # The second pending insert for the same target loses to the partial unique index.
      assert {:error, :already_pending} = file(ctx.requester, ctx.host)
    end

    test "the per-user pending cap is enforced across targets", ctx do
      Settings.put_value("ticket_max_pending_per_user", "1")

      assert {:ok, _} = file(ctx.requester, ctx.host)
      assert {:error, :too_many_pending} = file(ctx.requester, ctx.host_b)
    end
  end

  describe "approve / deny (admin)" do
    test "approve records the grant but mints NO ticket and starts NO clock", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)

      assert {:ok, approved} =
               TicketRequests.approve(ctx.admin, request.id, %{
                 grantedUses: 3,
                 grantedDuration: 1800
               })

      assert approved.state == "approved"
      assert approved.grantedUses == 3
      assert approved.reviewedBy == ctx.admin.id
      # Approve is not activate: no ticket, no ticketId.
      assert approved.ticketId == nil
      assert Repo.aggregate(AccessTicket, :count, :id) == 0
    end

    test "approve caps granted uses and duration at live policy", ctx do
      Settings.put_value("ticket_max_uses", "2")
      Settings.put_value("ticket_max_duration_seconds", "120")
      {:ok, request} = file(ctx.requester, ctx.host, duration: 100_000)

      {:ok, approved} =
        TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 50, grantedDuration: 100_000})

      assert approved.grantedUses == 2
      assert approved.grantedDurationSeconds == 120
    end

    test "a use limit that is not a positive number is refused and leaves the request pending",
         ctx do
      {:ok, request} = file(ctx.requester, ctx.host)

      for bad <- [0, -1, "3x"] do
        assert {:error, :invalid_uses} =
                 TicketRequests.approve(ctx.admin, request.id, %{"grantedUses" => bad})

        assert Repo.get(TicketRequest, request.id).state == "pending"
      end

      assert {:ok, %{grantedUses: nil}} =
               TicketRequests.approve(ctx.admin, request.id, %{"grantedUses" => nil})
    end

    test "deny records a reason and blocks activation", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)

      assert {:ok, denied} = TicketRequests.deny(ctx.admin, request.id, "not during freeze")
      assert denied.state == "denied"
      assert denied.denyReason == "not during freeze"

      assert {:error, :not_approved} = TicketRequests.activate(ctx.requester, request.id)
    end

    test "approve/deny only apply to a pending request", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      {:ok, _} = TicketRequests.deny(ctx.admin, request.id, "no")

      assert {:error, :not_pending} = TicketRequests.approve(ctx.admin, request.id, %{})
      assert {:error, :not_found} = TicketRequests.approve(ctx.admin, "no-such-id", %{})
    end
  end

  describe "activate (requester) — the clock starts here" do
    test "only the requester activates, only from approved, and it mints the ticket + secret",
         ctx do
      {:ok, request} = file(ctx.requester, ctx.host, scopes: ["tmux:read", "tmux:write"])

      {:ok, _} =
        TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 3, grantedDuration: 1800})

      # A pending/approved request cannot be activated by anyone else.
      assert {:error, :forbidden} = TicketRequests.activate(ctx.owner, request.id)

      assert {:ok, activated, secret} = TicketRequests.activate(ctx.requester, request.id)
      assert activated.state == "activated"
      assert activated.ticketId != nil
      assert activated.activatedAt != nil
      assert String.starts_with?(secret, "tmxs_")

      # The minted ticket acts AS the host owner (so its derived key passes allows_host?), and
      # records the approver as its creator.
      ticket = Repo.get(AccessTicket, activated.ticketId)
      assert ticket.ownerId == ctx.owner.id
      assert ticket.createdBy == ctx.admin.id
      assert ticket.usesLeft == 3

      # And the minted secret really redeems.
      assert {:ok, %{token: "tmxk_" <> _}} = AccessTickets.redeem(secret, %{ip: "203.0.113.20"})
    end

    test "activating a merely-pending request is refused", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      assert {:error, :not_approved} = TicketRequests.activate(ctx.requester, request.id)
    end

    test "the granted duration is RE-CAPPED against CURRENT policy at activation", ctx do
      {:ok, request} = file(ctx.requester, ctx.host, duration: 100_000)
      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{grantedDuration: 100_000})

      # Tighten the cap AFTER approval but BEFORE activation — the activated ticket must reflect the
      # lower cap, because activation is when the clock (and the horizon) is set.
      Settings.put_value("ticket_max_duration_seconds", "60")

      {:ok, activated, _secret} = TicketRequests.activate(ctx.requester, request.id)
      ticket = Repo.get(AccessTicket, activated.ticketId)

      {:ok, expires, _} = DateTime.from_iso8601(ticket.expiresAt)
      assert DateTime.diff(expires, DateTime.utc_now()) <= 65
    end

    # Nobody reviewed an auto-approved request, so it cannot be worth more than the grant behind it.
    test "an auto-approved request ends with the grant behind it", ctx do
      share = %{
        hostId: ctx.host.id,
        grantedBy: ctx.owner.id,
        permissionLevel: "connect",
        targetType: :user,
        targetUserId: ctx.granted.id
      }

      ends_at = DateTime.utc_now() |> DateTime.add(600, :second) |> DateTime.to_iso8601()
      {access_id, _created?} = Rbac.upsert_host_access(Map.put(share, :expiresAt, ends_at))
      {:ok, first} = file(ctx.granted, ctx.host)
      {:ok, second} = file(ctx.granted, ctx.host)

      assert {:ok, %{ticketId: ticket_id}, _secret} =
               TicketRequests.activate(ctx.granted, first.id)

      assert Repo.get(AccessTicket, ticket_id).expiresAt <= ends_at

      Rbac.revoke_host_access(access_id, ctx.host.id)
      assert TicketRequests.activate(ctx.granted, second.id) == {:error, :access_ended}
      assert Repo.get(TicketRequest, second.id).state == "approved"
    end

    test "an activated ticket ends with the grant when nobody reviewed the request", ctx do
      {:ok, request} = file(ctx.granted, ctx.host)
      {:ok, %{ticketId: ticket_id}, secret} = TicketRequests.activate(ctx.granted, request.id)
      assert {:ok, _} = AccessTickets.redeem(secret, %{ip: "203.0.113.40"})

      # Not through `Rbac.revoke_host_access/2`: a grant can also run out or end with a role.
      Repo.delete_all(from(ha in HostAccess, where: ha.hostId == ^ctx.host.id))

      assert {:error, :revoked} = AccessTickets.redeem(secret, %{ip: "203.0.113.40"})
      assert Repo.get(AccessTicket, ticket_id).redeemedCount == 1
    end

    test "a ticket an admin approved does not depend on a grant", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{})
      {:ok, %{ticketId: ticket_id}, secret} = TicketRequests.activate(ctx.requester, request.id)

      # Neither the end of another user's grant nor the end of the admin's sessions touches it.
      [%{id: access_id}] = Repo.all(from ha in HostAccess, where: ha.hostId == ^ctx.host.id)
      Rbac.revoke_host_access(access_id, ctx.host.id)
      Revocation.revoke_user(ctx.admin.id, :test)

      assert Repo.get(AccessTicket, ticket_id).isActive == true
      assert {:ok, _} = AccessTickets.redeem(secret, %{ip: "203.0.113.41"})
    end

    test "concurrent activations of one approved request mint exactly one ticket", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 1})

      results =
        1..5
        |> Enum.map(fn _ ->
          Task.async(fn -> TicketRequests.activate(ctx.requester, request.id) end)
        end)
        |> Enum.map(&Task.await(&1, 5_000))

      assert Enum.count(results, &match?({:ok, _request, _secret}, &1)) == 1
      assert Enum.count(results, &match?({:error, _}, &1)) == 4
      assert Repo.aggregate(AccessTicket, :count, :id) == 1
    end

    test "an approved request past its own expiresAt cannot activate", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 1})

      past = DateTime.utc_now() |> DateTime.add(-60, :second) |> DateTime.to_iso8601()

      Repo.update_all(from(r in TicketRequest, where: r.id == ^request.id),
        set: [expiresAt: past]
      )

      assert {:error, :expired} = TicketRequests.activate(ctx.requester, request.id)
      assert Repo.aggregate(AccessTicket, :count, :id) == 0
      assert Repo.get(TicketRequest, request.id).state == "approved"
    end
  end

  describe "listing and sweep" do
    test "list_for_requester and list_pending", ctx do
      {:ok, mine} = file(ctx.requester, ctx.host)

      assert [listed] = TicketRequests.list_for_requester(ctx.requester.id)
      assert listed.id == mine.id

      assert Enum.any?(TicketRequests.list_pending(), &(&1.id == mine.id))
    end

    test "sweep marks stale pending/approved requests expired", ctx do
      {:ok, request} = file(ctx.requester, ctx.host)
      past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()

      Repo.update_all(from(r in TicketRequest, where: r.id == ^request.id),
        set: [expiresAt: past]
      )

      assert TicketRequests.sweep_expired() >= 1
      assert Repo.get(TicketRequest, request.id).state == "expired"
    end
  end

  describe "revocation reaches the break-glass edge" do
    test "revoking the requester cuts the ticket their activation minted, and its derived key",
         ctx do
      {:ok, request} = file(ctx.requester, ctx.host)

      {:ok, _} =
        TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 3, grantedDuration: 1800})

      {:ok, activated, secret} = TicketRequests.activate(ctx.requester, request.id)
      {:ok, %{token: _}} = AccessTickets.redeem(secret, %{ip: "203.0.113.21"})

      # The minted ticket is OWNED by the host owner, so an owner-scoped sweep of the requester
      # would miss it — revoking the requester must still follow their activated requests to it.
      stopped = Revocation.revoke_user(ctx.requester.id, :test)
      assert stopped.tickets >= 1

      assert Repo.get(AccessTicket, activated.ticketId).isActive == false

      derived = Repo.one(from k in ApiKey, where: k.name == ^("ticket:" <> activated.ticketId))
      assert derived.isActive == false
    end
  end
end
