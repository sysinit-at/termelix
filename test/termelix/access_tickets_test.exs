defmodule Termelix.AccessTicketsTest do
  @moduledoc """
  A ticket is a scoped, expiring, use-limited credential redeemable by whoever holds the secret,
  and the whole design rests on redemption minting a REAL `api_keys` row. These tests pin the parts
  that make that safe: the no-oracle gate order, the atomic use-decrement that cannot be raced, the
  fail-closed expiry, the owner-status checks, and the revocation cascade that keeps a pulled ticket
  from leaving a working derived key behind.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{
    AccessTickets,
    Accounts,
    ApiKeys,
    Hosts,
    LoginProtection,
    Rbac,
    Revocation,
    Settings
  }

  alias Termelix.Schema.AccessTicket

  setup do
    {:ok, admin, true} = Accounts.register_user("tkt-admin-#{unique()}", "correct horse battery")

    {:ok, owner, false} =
      Accounts.register_user("tkt-owner-#{unique()}", "another long passphrase")

    {:ok, stranger, false} =
      Accounts.register_user("tkt-strg-#{unique()}", "yet another passphrase")

    {:ok, host} = create_host(owner.id, "prod-db-01")
    {:ok, other_host} = create_host(owner.id, "prod-db-02")

    %{admin: admin, owner: owner, stranger: stranger, host: host, other_host: other_host}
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

  defp mint(owner, host, opts \\ []) do
    AccessTickets.mint(owner, %{
      hostId: host.id,
      scopes: Keyword.get(opts, :scopes, ["tmux:read", "tmux:write"]),
      durationSeconds: Keyword.get(opts, :duration, 1800),
      maxUses: Keyword.get(opts, :max_uses, 3)
    })
  end

  describe "mint/2 — authorization and shaping" do
    test "the host owner mints a ticket and gets the secret exactly once", ctx do
      assert {:ok, ticket, secret} = mint(ctx.owner, ctx.host)

      # owner_id is ALWAYS the host owner (the authority the derived key acts as); created_by is
      # the minter — here the same person, but distinct fields.
      assert ticket.ownerId == ctx.owner.id
      assert ticket.createdBy == ctx.owner.id
      assert ticket.hostId == ctx.host.id
      assert String.starts_with?(secret, "tmxs_")

      # The secret is never stored, only its hash; the public shape carries a prefix and nothing
      # replayable.
      assert ticket.secretHash == ApiKeys.hash(secret)
      public = AccessTickets.to_public(ticket)
      assert public.secretPrefix == ticket.secretPrefix
      refute Map.has_key?(public, :secretHash)
      refute Map.has_key?(public, :secret)
    end

    test "a stranger cannot mint for a host they do not own", ctx do
      assert {:error, :forbidden} = mint(ctx.stranger, ctx.host)
    end

    test "minting for a nonexistent host is refused before authorization", ctx do
      assert {:error, :host_not_found} =
               AccessTickets.mint(ctx.owner, %{
                 hostId: 999_999,
                 scopes: ["tmux:read"],
                 durationSeconds: 60
               })
    end

    test "scopes are validated like an API key's", ctx do
      assert {:error, :scopes_required} =
               AccessTickets.mint(ctx.owner, %{
                 hostId: ctx.host.id,
                 scopes: [],
                 durationSeconds: 60
               })

      assert {:error, {:unknown_scopes, ["hosts:write"]}} =
               AccessTickets.mint(ctx.owner, %{
                 hostId: ctx.host.id,
                 scopes: ["hosts:write"],
                 durationSeconds: 60
               })
    end

    test "a ticket must name a duration — there are no immortal tickets", ctx do
      assert {:error, :duration_required} =
               AccessTickets.mint(ctx.owner, %{hostId: ctx.host.id, scopes: ["tmux:read"]})
    end

    test "duration and uses are capped at live policy", ctx do
      Settings.put_value("ticket_max_duration_seconds", "60")
      Settings.put_value("ticket_max_uses", "2")

      assert {:ok, ticket, _secret} = mint(ctx.owner, ctx.host, duration: 100_000, max_uses: 100)

      assert ticket.maxUses == 2
      assert ticket.usesLeft == 2
      {:ok, expires, _} = DateTime.from_iso8601(ticket.expiresAt)
      # Capped to ~60s, not the requested ~28h.
      assert DateTime.diff(expires, DateTime.utc_now()) <= 65
    end

    test "an absent maxUses means unlimited (nil), bounded only by expiry", ctx do
      assert {:ok, ticket, _secret} =
               AccessTickets.mint(ctx.owner, %{
                 hostId: ctx.host.id,
                 scopes: ["tmux:read"],
                 durationSeconds: 300
               })

      assert ticket.usesLeft == nil
      assert ticket.maxUses == nil
    end

    # 0, -1 and "3x" used to mean "no limit".
    test "a limit that is not a positive number is refused, not read as unlimited", ctx do
      for bad <- [0, -1, "0", "3x", "", 2.5, false] do
        assert {:error, :invalid_uses} = mint(ctx.owner, ctx.host, max_uses: bad)
      end

      assert AccessTickets.list_all() == []

      assert {:ok, %{maxUses: 5}, _secret} = mint(ctx.owner, ctx.host, max_uses: 5)
      assert {:ok, %{maxUses: 5}, _secret} = mint(ctx.owner, ctx.host, max_uses: "5")
      assert {:ok, %{maxUses: nil}, _secret} = mint(ctx.owner, ctx.host, max_uses: nil)
    end

    test "list_for_owner returns owned tickets, public shapes only", ctx do
      {:ok, ticket, _secret} = mint(ctx.owner, ctx.host)

      assert [listed] = AccessTickets.list_for_owner(ctx.owner.id)
      assert listed.id == ticket.id
      refute Map.has_key?(listed, :secretHash)
    end
  end

  describe "the atomic use-decrement — the TOCTOU fix" do
    test "the conditional update_all decrements exactly once on a 1-use ticket", ctx do
      {:ok, ticket, _secret} = mint(ctx.owner, ctx.host, max_uses: 1)

      # The exact query redeem/2 runs, called twice with no thread race: the second call must find
      # no row to decrement (uses_left already 0) and touch nothing.
      dec = fn id ->
        Repo.update_all(
          from(t in AccessTicket,
            where: t.id == ^id and t.isActive == true and (is_nil(t.usesLeft) or t.usesLeft > 0)
          ),
          inc: [usesLeft: -1, redeemedCount: 1]
        )
      end

      assert {1, _} = dec.(ticket.id)
      assert {0, _} = dec.(ticket.id)

      reloaded = Repo.get(AccessTicket, ticket.id)
      assert reloaded.usesLeft == 0
      assert reloaded.redeemedCount == 1
    end

    test "an unlimited ticket (NULL uses_left) stays redeemable and unlimited", ctx do
      {:ok, ticket, secret} =
        AccessTickets.mint(ctx.owner, %{
          hostId: ctx.host.id,
          scopes: ["tmux:read"],
          durationSeconds: 300
        })

      for _ <- 1..3 do
        assert {:ok, %{token: "tmxk_" <> _}} = AccessTickets.redeem(secret, %{ip: "203.0.113.1"})
      end

      reloaded = Repo.get(AccessTicket, ticket.id)
      # NULL + -1 = NULL: unlimited stays unlimited, and the redeemed count still grows.
      assert reloaded.usesLeft == nil
      assert reloaded.redeemedCount == 3
    end

    test "a 1-use ticket redeems once, then is exhausted", ctx do
      {:ok, _ticket, secret} = mint(ctx.owner, ctx.host, max_uses: 1)

      assert {:ok, %{token: "tmxk_" <> _}} = AccessTickets.redeem(secret, %{ip: "203.0.113.2"})
      assert {:error, :exhausted} = AccessTickets.redeem(secret, %{ip: "203.0.113.2"})
    end
  end

  describe "redeem/2 — the no-oracle gate" do
    test "a nonexistent secret and a revoked ticket are told apart only AFTER the hash matches",
         ctx do
      # A secret that never existed is `:invalid` — the same refusal a mistyped one gets, no oracle.
      assert {:error, :invalid} = AccessTickets.redeem("tmxs_nope", %{ip: "203.0.113.3"})

      # A ticket whose hash matches has proved possession, so a specific reason is safe: revoked.
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host)
      {:ok, _} = AccessTickets.revoke(ctx.owner, ticket.id)
      assert {:error, :revoked} = AccessTickets.redeem(secret, %{ip: "203.0.113.3"})
    end

    test "a blocked IP is refused BEFORE any secret lookup", ctx do
      Settings.put_value("lp_ip_max_attempts", "1")
      ip = "198.51.100.77"
      # One failure trips the IP block for this address.
      LoginProtection.record_failure(ip, "whoever")

      {:ok, _ticket, secret} = mint(ctx.owner, ctx.host)

      # A VALID secret is still refused with a block (not redeemed), and a garbage secret gets the
      # same block rather than `:invalid` — proving the IP gate runs before the hash lookup.
      assert {:error, {:blocked, _}} = AccessTickets.redeem(secret, %{ip: ip})
      assert {:error, {:blocked, _}} = AccessTickets.redeem("tmxs_nope", %{ip: ip})
    end
  end

  describe "redeem/2 — expiry is fail-closed" do
    test "a past expiry is expired", ctx do
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host)
      past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()
      Repo.update_all(from(t in AccessTicket, where: t.id == ^ticket.id), set: [expiresAt: past])

      assert {:error, :expired} = AccessTickets.redeem(secret, %{ip: "203.0.113.4"})
    end

    test "an unparseable expiry is treated as expired, not immortal", ctx do
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host)

      Repo.update_all(
        from(t in AccessTicket, where: t.id == ^ticket.id),
        set: [expiresAt: "not-a-date"]
      )

      assert {:error, :expired} = AccessTickets.redeem(secret, %{ip: "203.0.113.4"})
    end
  end

  describe "redeem/2 — owner account status" do
    test "a locked-out owner's ticket cannot be redeemed", ctx do
      Settings.put_value("lp_user_max_attempts", "1")
      {:ok, _ticket, secret} = mint(ctx.owner, ctx.host)

      # Lock the OWNER account (a non-admin, so lockable) from some unrelated address; the redeemer
      # comes from a different IP, so it is the account lockout — checked by username at step 4 —
      # that refuses, not an IP block.
      LoginProtection.record_failure("198.51.100.9", ctx.owner.username)

      assert {:error, :locked} = AccessTickets.redeem(secret, %{ip: "203.0.113.5"})
    end

    test "a deleted owner's ticket cannot be redeemed", ctx do
      {:ok, _ticket, secret} = mint(ctx.owner, ctx.host)

      Repo.delete_all(from(u in Termelix.Schema.User, where: u.id == ^ctx.owner.id))

      # The users FK is ON DELETE CASCADE, so deleting the owner sweeps the ticket (→ :invalid);
      # were the row to somehow survive, the owner-status gate refuses it (:owner_unavailable).
      # Either way redemption is refused — the property under test.
      assert {:error, reason} = AccessTickets.redeem(secret, %{ip: "203.0.113.6"})
      assert reason in [:invalid, :owner_unavailable]
    end

    test "an owner who no longer owns the bound host is refused, and no use is burned", ctx do
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host, max_uses: 3)
      Repo.delete_all(from(h in Termelix.Schema.Host, where: h.id == ^ctx.host.id))

      assert {:error, :host_unavailable} = AccessTickets.redeem(secret, %{ip: "203.0.113.7"})

      reloaded = Repo.get(AccessTicket, ticket.id)
      assert reloaded.usesLeft == 3
    end
  end

  # The ticket acts as the host owner. Before, nothing looked at the person who had minted it, so a
  # ticket kept its full length after its minter had lost the right to hand out access.
  describe "a ticket ends with the right it was minted on" do
    defp share(ctx, user, level) do
      {access_id, _created?} =
        Rbac.upsert_host_access(%{
          hostId: ctx.host.id,
          grantedBy: ctx.owner.id,
          permissionLevel: level,
          expiresAt: nil,
          targetType: :user,
          targetUserId: user.id
        })

      access_id
    end

    defp assert_refused_without_a_use(ticket, secret) do
      assert {:error, :revoked} = AccessTickets.redeem(secret, %{ip: "203.0.113.30"})
      assert Repo.get(AccessTicket, ticket.id).usesLeft == ticket.usesLeft
    end

    test "a grant that no longer allows sharing refuses the redemption", ctx do
      access_id = share(ctx, ctx.stranger, "manage")
      {:ok, ticket, secret} = mint(ctx.stranger, ctx.host)
      assert {:ok, _} = AccessTickets.redeem(secret, %{ip: "203.0.113.30"})
      ticket = Repo.get(AccessTicket, ticket.id)

      Rbac.update_host_access_grant(access_id, ctx.host.id, %{permissionLevel: "edit"})
      assert_refused_without_a_use(ticket, secret)
    end

    test "revoking the grant ends the ticket and the key it gave out", ctx do
      access_id = share(ctx, ctx.stranger, "manage")
      {:ok, ticket, secret} = mint(ctx.stranger, ctx.host)
      {:ok, owners, owners_secret} = mint(ctx.owner, ctx.host)
      {:ok, %{token: token}} = AccessTickets.redeem(secret, %{ip: "203.0.113.31"})
      assert {:ok, _} = ApiKeys.authenticate(token)

      Rbac.revoke_host_access(access_id, ctx.host.id)

      assert Repo.get(AccessTicket, ticket.id).isActive == false
      assert {:error, :invalid} = ApiKeys.authenticate(token)
      # The owner's ticket on the same host rests on something else.
      assert Repo.get(AccessTicket, owners.id).isActive == true
      assert {:ok, _} = AccessTickets.redeem(owners_secret, %{ip: "203.0.113.31"})
    end

    # A role hands out the grant to everybody who has it, so losing the role is losing the grant.
    for {name, function} <- [
          {"taking the role from the minter", :remove_role_from_user},
          {"deleting the role", :delete_role}
        ] do
      test "#{name} ends the ticket and the key it gave out", ctx do
        {:ok, role_id} =
          Rbac.create_role(%{
            name: "ops-#{unique()}",
            displayName: "Ops",
            description: nil,
            permissions: nil
          })

        :ok = Rbac.assign_role_to_user(ctx.stranger.id, role_id, ctx.owner.id)

        Rbac.upsert_host_access(%{
          hostId: ctx.host.id,
          grantedBy: ctx.owner.id,
          permissionLevel: "manage",
          expiresAt: nil,
          targetType: :role,
          targetRoleId: role_id
        })

        {:ok, ticket, secret} = mint(ctx.stranger, ctx.host)
        {:ok, owners, _secret} = mint(ctx.owner, ctx.host)
        {:ok, %{token: token}} = AccessTickets.redeem(secret, %{ip: "203.0.113.34"})
        assert {:ok, _} = ApiKeys.authenticate(token)

        case unquote(function) do
          :remove_role_from_user -> :ok = Rbac.remove_role_from_user(ctx.stranger.id, role_id)
          :delete_role -> :ok = Rbac.delete_role(role_id)
        end

        assert Repo.get(AccessTicket, ticket.id).isActive == false
        assert {:error, :invalid} = ApiKeys.authenticate(token)
        assert Repo.get(AccessTicket, owners.id).isActive == true
      end
    end

    test "a minter without an account refuses the redemption", ctx do
      share(ctx, ctx.stranger, "manage")
      {:ok, ticket, secret} = mint(ctx.stranger, ctx.host)
      Repo.delete_all(from(u in Termelix.Schema.User, where: u.id == ^ctx.stranger.id))
      assert_refused_without_a_use(ticket, secret)
    end

    test "revoking the minter ends their tickets on hosts of others", ctx do
      share(ctx, ctx.stranger, "manage")
      {:ok, ticket, secret} = mint(ctx.stranger, ctx.host)
      {:ok, %{token: token}} = AccessTickets.redeem(secret, %{ip: "203.0.113.32"})

      assert Revocation.revoke_user(ctx.stranger.id, :test).tickets == 1
      assert Repo.get(AccessTicket, ticket.id).isActive == false
      assert {:error, :invalid} = ApiKeys.authenticate(token)
    end

    test "an admin's ticket on the host of another user works", ctx do
      {:ok, _ticket, secret} = mint(ctx.admin, ctx.host)
      assert {:ok, _} = AccessTickets.redeem(secret, %{ip: "203.0.113.33"})
    end
  end

  describe "the revocation cascade keeps PromptQueue.reauthorize honest" do
    test "revoking a ticket deactivates its derived key, so reauthorize sees :revoked", ctx do
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host)
      {:ok, %{token: token}} = AccessTickets.redeem(secret, %{ip: "203.0.113.8"})

      derived = derived_key(ticket.id)
      assert derived.isActive == true
      # A live derived key authenticates, exactly as a human-minted key does.
      assert {:ok, _} = ApiKeys.authenticate(token)

      {:ok, %{derivedKeys: n}} = AccessTickets.revoke(ctx.owner, ticket.id)
      assert n >= 1

      # The derived key is now inactive — the exact condition PromptQueue re-checks at flush, so a
      # prompt held under this key would be dropped rather than delivered.
      assert {:error, :revoked} = ApiKeys.reauthorize(derived.id)
      assert {:error, :invalid} = ApiKeys.authenticate(token)
    end

    test "revoking the owner sweeps their tickets and the derived keys those minted", ctx do
      {:ok, ticket, secret} = mint(ctx.owner, ctx.host)
      {:ok, %{token: _}} = AccessTickets.redeem(secret, %{ip: "203.0.113.9"})

      stopped = Revocation.revoke_user(ctx.owner.id, :test)
      assert stopped.tickets >= 1

      assert Repo.get(AccessTicket, ticket.id).isActive == false
      assert derived_key(ticket.id).isActive == false
    end

    test "a revoked ticket's row survives so the audit trail still explains it", ctx do
      {:ok, ticket, _secret} = mint(ctx.owner, ctx.host)
      {:ok, _} = AccessTickets.revoke(ctx.owner, ticket.id)

      reloaded = Repo.get(AccessTicket, ticket.id)
      assert reloaded != nil
      assert reloaded.isActive == false
    end
  end

  defp derived_key(ticket_id) do
    Repo.one(from k in Termelix.Schema.ApiKey, where: k.name == ^("ticket:" <> ticket_id))
  end
end
