defmodule Termelix.EtsOwnerTest do
  @moduledoc """
  The rate-limiter and HTTP-cache tables must be owned by the supervised
  `Termelix.EtsOwner` GenServer — not by a transient request process, whose death would
  destroy the table (and every budget / anti-replay marker in it). Also asserts they
  are `:public`, so request processes can still read and write them.

  The rest of this file pins the two ways that ownership was still losable: a sweep that
  raises taking the owner (and all ten tables) down, and a request process winning the
  create race during a restart window and becoming the owner itself.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Termelix.EtsOwner

  @tables [:termelix_rate_limiter, :termelix_http_cache]

  defmodule RaisingSweeper do
    @moduledoc false
    def sweep_expired, do: raise(ArgumentError, "bad match spec")
  end

  defmodule ExitingSweeper do
    @moduledoc false
    def sweep_expired, do: exit(:boom)
  end

  test "the shared ETS tables are owned by the node-lifetime EtsOwner and are public" do
    owner = Process.whereis(Termelix.EtsOwner)
    assert is_pid(owner)

    for table <- @tables do
      assert :ets.info(table, :owner) == owner
      assert :ets.info(table, :protection) == :public
    end
  end

  describe "sweep isolation" do
    test "a sweeper that raises is contained and logged, not propagated" do
      log = capture_log(fn -> assert EtsOwner.sweep_tenant(RaisingSweeper) == :ok end)

      assert log =~ "EtsOwner sweep failed"
      assert log =~ "bad match spec"
    end

    test "a sweeper that exits is contained too" do
      log = capture_log(fn -> assert EtsOwner.sweep_tenant(ExitingSweeper) == :ok end)
      assert log =~ "EtsOwner sweep failed"
    end

    test "a full sweep round leaves the owner alive and every table still owned by it" do
      owner = Process.whereis(EtsOwner)
      send(owner, :sweep)
      # A synchronous call after the cast-like message proves the sweep was processed.
      assert :sys.get_state(owner) == %{}
      assert Process.alive?(owner)

      for table <- @tables, do: assert(:ets.info(table, :owner) == owner)
    end
  end

  describe "heir adoption" do
    test "heir_opt/0 names the running owner" do
      assert [{:heir, pid, :adopted}] = EtsOwner.heir_opt()
      assert pid == Process.whereis(EtsOwner)
    end

    test "heir_opt/0 is empty inside the owner itself — :ets.new/2 rejects an heir equal to the owner" do
      owner = Process.whereis(EtsOwner)
      test_pid = self()

      # `:sys.replace_state/2` runs the fun INSIDE the target process, which is the only way
      # to observe what `heir_opt/0` answers when `self()` is already the owner.
      :sys.replace_state(owner, fn state ->
        send(test_pid, {:inside_owner, EtsOwner.heir_opt()})
        state
      end)

      assert_receive {:inside_owner, []}
    end

    test "a table created by a short-lived process survives that process and lands on the owner" do
      table = :"heir_probe_#{System.unique_integer([:positive])}"
      owner = Process.whereis(EtsOwner)
      test_pid = self()

      creator =
        spawn(fn ->
          :ets.new(table, [:named_table, :public, :set] ++ EtsOwner.heir_opt())
          :ets.insert(table, {:budget, 42})
          send(test_pid, {:created, self()})

          receive do
            :die -> :ok
          end
        end)

      assert_receive {:created, ^creator}
      assert :ets.info(table, :owner) == creator

      ref = Process.monitor(creator)
      send(creator, :die)
      assert_receive {:DOWN, ^ref, :process, ^creator, _}

      # Ownership moves during the creator's termination, so it has already changed by the
      # time the DOWN lands — no polling needed. This is the whole point: a request process
      # that wins the create race can no longer take the budgets with it when it finishes.
      assert :ets.info(table, :owner) == owner
      assert :ets.lookup(table, :budget) == [{:budget, 42}]

      :ets.delete(table)
    end
  end
end
