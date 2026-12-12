defmodule Termelix.OpenTabsTest do
  @moduledoc """
  `Termelix.OpenTabs.upsert_for_user/2` is a client-supplied-id upsert: it must be safe against
  two concurrent requests for the same id (an atomic `on_conflict`, not a check-then-insert race)
  and must never let a caller adopt a row another user already owns.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, OpenTabs, Repo}
  alias Termelix.Schema.UserOpenTab

  setup do
    {:ok, alice, _} = Accounts.register_user("alice", "correct horse battery staple")
    {:ok, bob, _} = Accounts.register_user("bob", "correct horse battery staple")
    %{alice: alice, bob: bob}
  end

  defp tab_params(id, overrides \\ %{}) do
    Map.merge(
      %{"id" => id, "tabType" => "terminal", "label" => "web-1", "tabOrder" => 1},
      overrides
    )
  end

  describe "upsert_for_user/2 concurrency" do
    test "two concurrent upserts of the same id both succeed and leave one row", %{alice: alice} do
      id = "tab-race-1"

      [t1, t2] =
        [1, 2]
        |> Enum.map(fn n ->
          Task.async(fn ->
            OpenTabs.upsert_for_user(alice.id, tab_params(id, %{"tabOrder" => n}))
          end)
        end)
        |> Task.await_many(5_000)

      assert t1 == :ok
      assert t2 == :ok

      assert Repo.all(from t in UserOpenTab, where: t.id == ^id) |> length() == 1
    end
  end

  describe "upsert_for_user/2 ownership" do
    test "an id owned by another user is refused and left unchanged", %{alice: alice, bob: bob} do
      id = "tab-owned-by-bob"
      assert OpenTabs.upsert_for_user(bob.id, tab_params(id, %{"label" => "bob's tab"})) == :ok

      assert OpenTabs.upsert_for_user(alice.id, tab_params(id, %{"label" => "alice's tab"})) ==
               {:error, :foreign_id}

      assert %UserOpenTab{userId: bob_id, label: "bob's tab"} =
               Repo.get_by(UserOpenTab, id: id)

      assert bob_id == bob.id
    end

    test "an id not yet in use inserts normally", %{alice: alice} do
      assert OpenTabs.upsert_for_user(alice.id, tab_params("tab-fresh")) == :ok
      assert %UserOpenTab{userId: user_id} = Repo.get_by(UserOpenTab, id: "tab-fresh")
      assert user_id == alice.id
    end

    test "backendSessionId is preserved when omitted and overwritten when present", %{
      alice: alice
    } do
      id = "tab-session"
      assert OpenTabs.upsert_for_user(alice.id, tab_params(id)) == :ok

      :ok =
        OpenTabs.upsert_for_user(
          alice.id,
          tab_params(id, %{"backendSessionId" => "sess-1"})
        )

      assert Repo.get_by(UserOpenTab, id: id).backendSessionId == "sess-1"

      # Omitting the key on the next upsert must not clear it.
      :ok = OpenTabs.upsert_for_user(alice.id, tab_params(id, %{"label" => "renamed"}))
      assert Repo.get_by(UserOpenTab, id: id).backendSessionId == "sess-1"

      :ok =
        OpenTabs.upsert_for_user(alice.id, tab_params(id, %{"backendSessionId" => nil}))

      assert Repo.get_by(UserOpenTab, id: id).backendSessionId == nil
    end
  end
end
