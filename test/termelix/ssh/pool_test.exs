defmodule Termelix.SSH.PoolTest do
  @moduledoc """
  Pool Registry-key derivation (which credential sets share a pooled connection) and what a
  checkout refused by the `ConnSupervisor` bound leaves behind.

  Not `async`: the exhaustion tests fill the node's real `Termelix.SSH.ConnSupervisor`, and a
  checkout in a concurrently running test would be refused by our fillers rather than by
  anything it did.
  """
  use ExUnit.Case, async: false

  alias Termelix.SSH.Pool

  @supervisor Termelix.SSH.ConnSupervisor

  # A stand-in for `Termelix.SSH.Conn` registered the same way (`ConnRegistry`, keyed
  # `{pid, %{owner_id: ...}}`) but with a `terminate/2` that sleeps for a fixed, deterministic
  # duration instead of dialling anything — enough to prove `close_user_conns/1`'s
  # concurrency without a real SSH handshake.
  defmodule SlowCloser do
    @moduledoc false
    use GenServer

    def start_link({key, owner_id, sleep_ms}) do
      GenServer.start_link(__MODULE__, sleep_ms,
        name: {:via, Registry, {Termelix.SSH.ConnRegistry, key, %{owner_id: owner_id}}}
      )
    end

    @impl true
    def init(sleep_ms), do: {:ok, sleep_ms}

    @impl true
    def terminate(_reason, sleep_ms), do: Process.sleep(sleep_ms)
  end

  defp opts(overrides) do
    Map.merge(
      %{
        host: "10.0.0.1",
        port: 22,
        username: "root",
        password: nil,
        private_key: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIB...\n-----END-----",
        key_password: "secret"
      },
      Map.new(overrides)
    )
  end

  test "identical credentials map to the same key" do
    assert Pool.key_for(opts([])) == Pool.key_for(opts([]))
  end

  test "a different PEM passphrase yields a different key (passphrase is part of identity)" do
    # Same host+port+username+encrypted private_key, differing only in :key_password: the
    # encrypted key alone must not check out a connection authenticated with its passphrase.
    refute Pool.key_for(opts(key_password: "secret")) ==
             Pool.key_for(opts(key_password: "other"))
  end

  test "a missing passphrase differs from a present one" do
    refute Pool.key_for(opts(key_password: nil)) ==
             Pool.key_for(opts(key_password: "secret"))
  end

  describe "a full pool" do
    setup do
      ref = :telemetry_test.attach_event_handlers(self(), [[:termelix, :overload]])
      on_exit(fn -> :telemetry.detach(ref) end)
      :ok
    end

    test "refuses the checkout with :pool_exhausted and reports it as an overload" do
      fill_supervisor(@supervisor)

      # No host is dialled: the supervisor refuses before a `Conn` exists, which is what makes
      # this deterministic — and why the failure must not be reported as a connection failure.
      assert Pool.checkout(opts(owner_id: "user-42"), 100) == {:error, :pool_exhausted}

      assert_receive {[:termelix, :overload], _ref, %{count: 1}, meta}

      assert meta == %{resource: :ssh_conn, scope: :node, limit: nil, user_id: "user-42"}
    end

    test "carries no credential into the event, only the owner" do
      # The event is copied to every attached handler and ends up in log lines, and `conn_opts`
      # holds the password, the private key and its passphrase. A regression here leaks a secret
      # into the metrics pipeline, so it is asserted on the key set, not on a sample.
      fill_supervisor(@supervisor)

      assert {:error, :pool_exhausted} =
               Pool.checkout(opts(owner_id: "user-42", password: "hunter2"), 100)

      assert_receive {[:termelix, :overload], _ref, _measurements, meta}
      assert Map.keys(meta) |> Enum.sort() == [:limit, :resource, :scope, :user_id]
    end

    test "an unowned checkout still reports, with a nil user" do
      # `:owner_id` is absent on internal probes. Dropping the event when it is missing would
      # hide exactly the traffic most likely to be exhausting the pool.
      fill_supervisor(@supervisor)

      assert Pool.checkout(opts([]), 100) == {:error, :pool_exhausted}
      assert_receive {[:termelix, :overload], _ref, _measurements, %{user_id: nil}}
    end
  end

  describe "close_user_conns/1" do
    test "closes several slow connections concurrently, not one at a time" do
      owner = "user-#{System.unique_integer([:positive])}"
      sleep_ms = 300
      count = 5

      pids =
        for n <- 1..count do
          key = "close_user_conns-#{owner}-#{n}"

          {:ok, pid} =
            DynamicSupervisor.start_child(@supervisor, %{
              id: {SlowCloser, key},
              start: {SlowCloser, :start_link, [{key, owner, sleep_ms}]},
              restart: :temporary,
              shutdown: 5_000
            })

          pid
        end

      refs = Enum.map(pids, &Process.monitor/1)

      started = System.monotonic_time(:millisecond)
      assert Pool.close_user_conns(owner) == count
      elapsed = System.monotonic_time(:millisecond) - started

      # Sequential closing would cost count * sleep_ms (1500 ms); concurrent costs ~one
      # sleep_ms. The upper bound leaves generous room for scheduler noise while still
      # rejecting anything close to sequential.
      assert elapsed < sleep_ms * 2

      Enum.each(refs, fn ref ->
        assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 1_000
      end)
    end

    test "returns 0 without touching the supervisor when the user owns nothing" do
      assert Pool.close_user_conns("user-with-no-conns-#{System.unique_integer([:positive])}") ==
               0
    end
  end

  # Start throwaway children until the supervisor refuses one, rather than starting exactly
  # `max_children`: the number is configured in application.ex, other tests may hold pooled
  # connections of their own, and a hardcoded 100 would start passing for the wrong reason the
  # day it moves.
  defp fill_supervisor(supervisor) do
    spec = %{id: :filler, start: {Agent, :start_link, [fn -> :filler end]}, restart: :temporary}

    pids = start_fillers(supervisor, spec, [])
    on_exit(fn -> Enum.each(pids, &DynamicSupervisor.terminate_child(supervisor, &1)) end)
    pids
  end

  defp start_fillers(supervisor, spec, acc) do
    case DynamicSupervisor.start_child(supervisor, spec) do
      {:ok, pid} -> start_fillers(supervisor, spec, [pid | acc])
      {:error, :max_children} -> acc
    end
  end
end
