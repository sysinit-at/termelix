defmodule Termelix.RbacTest do
  @moduledoc """
  Context-level coverage for the `Termelix.Rbac` write paths that now run through changesets
  and unique constraints: role creation/update and user-role assignment.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts, Rbac}
  alias Termelix.Schema.HostAccess

  @password "correct horse battery staple"

  setup do
    {:ok, user, _first?} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  defp role_attrs(name, overrides \\ %{}) do
    Map.merge(%{name: name, displayName: "Ops", description: nil, permissions: nil}, overrides)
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

  describe "create_role/1" do
    test "a malformed name fails validation", %{user: _user} do
      assert {:error, %Ecto.Changeset{} = changeset} = Rbac.create_role(role_attrs("Bad Name"))
      assert {"has invalid format", _} = changeset.errors[:name]

      assert {:error, %Ecto.Changeset{} = blank} = Rbac.create_role(role_attrs(""))

      assert Enum.any?(Keyword.get_values(blank.errors, :name), fn {message, _} ->
               message == "can't be blank"
             end)
    end

    test "a duplicate name maps to the unique constraint", %{user: _user} do
      assert {:ok, id} = Rbac.create_role(role_attrs("ops"))
      assert is_integer(id)

      assert {:error, %Ecto.Changeset{} = changeset} = Rbac.create_role(role_attrs("ops"))
      assert {"has already been taken", _} = changeset.errors[:name]
    end
  end

  describe "update_role/2" do
    test "unknown role is :not_found; otherwise the update applies", %{user: _user} do
      assert {:error, :not_found} = Rbac.update_role(999_999, %{displayName: "x"})

      {:ok, id} = Rbac.create_role(role_attrs("ops"))
      assert {:ok, role} = Rbac.update_role(id, %{displayName: "Operators"})
      assert role.displayName == "Operators"
    end
  end

  describe "assign_role_to_user/3" do
    test "a duplicate assignment maps to :already_assigned", %{user: user} do
      {:ok, role_id} = Rbac.create_role(role_attrs("ops"))

      assert :ok = Rbac.assign_role_to_user(user.id, role_id, user.id)
      assert {:error, :already_assigned} = Rbac.assign_role_to_user(user.id, role_id, user.id)
      assert [^role_id] = Rbac.list_user_role_ids(user.id)
    end
  end

  describe "upsert_host_access/1" do
    setup %{user: owner} do
      {:ok, host} = create_host(owner.id, "host-#{unique()}")
      {:ok, target, _first?} = Accounts.register_user("target-#{unique()}", @password)
      %{host: host, target: target}
    end

    defp grant_attrs(host, owner, target) do
      %{
        hostId: host.id,
        grantedBy: owner.id,
        permissionLevel: "connect",
        expiresAt: nil,
        targetType: :user,
        targetUserId: target.id
      }
    end

    test "concurrent upserts for the same target leave exactly one row", ctx do
      attrs = grant_attrs(ctx.host, ctx.user, ctx.target)

      1..8
      |> Enum.map(fn _ -> Task.async(fn -> Rbac.upsert_host_access(attrs) end) end)
      |> Enum.map(&Task.await(&1, 5_000))

      assert Repo.aggregate(
               from(ha in HostAccess,
                 where: ha.hostId == ^ctx.host.id and ha.userId == ^ctx.target.id
               ),
               :count,
               :id
             ) == 1
    end

    test "can_manage_host_sharing/2 answers consistently even over a legacy duplicate", ctx do
      # `host_access` carries no unique index (see `upsert_host_access/1`'s doc) — a database
      # upgraded from an older Termelix, or a race predating this fix, can hold more than one
      # row for the same (host, user). Simulate that directly (bypassing the upsert) and pin
      # that reading it no longer depends on SQLite's arbitrary row order.
      Repo.insert!(%HostAccess{
        hostId: ctx.host.id,
        userId: ctx.target.id,
        grantedBy: ctx.user.id,
        permissionLevel: "connect",
        expiresAt: nil,
        createdAt: "2020-01-01T00:00:00Z",
        accessCount: 0
      })

      Repo.insert!(%HostAccess{
        hostId: ctx.host.id,
        userId: ctx.target.id,
        grantedBy: ctx.user.id,
        permissionLevel: "manage",
        expiresAt: nil,
        createdAt: "2020-01-02T00:00:00Z",
        accessCount: 0
      })

      results = for _ <- 1..20, do: Rbac.can_manage_host_sharing(ctx.target, ctx.host.id)
      assert Enum.uniq(results) == [{true, false}]
    end
  end
end
