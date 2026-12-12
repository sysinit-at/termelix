defmodule Termelix.WebApprovalTest do
  @moduledoc """
  Feature 4's core: the gate's decision, the pending store's idempotency and bounds, the
  code-bound approve/deny, the scoped grace, and the agent's long-poll — every "human approves"
  here is a `WebApproval.approve/4` call, because the human is the one part a test can play.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Agent, ApiKeys, Hosts, RateLimiter, WebApproval}
  alias Termelix.AccessTickets.Approval
  alias Termelix.Schema.ApiKey

  @pending_table :termelix_web_approvals
  @grace_table :termelix_web_approval_grace

  setup do
    WebApproval.reset_all()
    Application.put_env(:termelix, :web_approval_enabled, true)

    on_exit(fn ->
      Application.delete_env(:termelix, :web_approval_enabled)
      Application.delete_env(:termelix, :web_approval_default_on)
      WebApproval.reset_all()
    end)

    {:ok, user, _} = Accounts.register_user("wa-#{u()}", "password-123-abc")
    {:ok, other, _} = Accounts.register_user("wa-o-#{u()}", "password-123-abc")
    {:ok, host} = create_host(user.id, "h1")
    {:ok, host2} = create_host(user.id, "h2")

    {:ok, key, _} =
      ApiKeys.create(user.id, %{
        name: "k",
        scopes: ["tmux:read", "tmux:write", "tmux:wait"],
        host_ids: [host.id, host2.id]
      })

    %{user: user, other: other, host: host, host2: host2, key: key}
  end

  defp u, do: System.unique_integer([:positive])

  defp create_host(user_id, name, extra \\ %{}) do
    Hosts.create_host(
      user_id,
      Map.merge(
        %{
          name: name,
          ip: "127.0.0.1",
          port: 22,
          username: "tester",
          authType: "password",
          password: "secret",
          enableTmuxMonitor: true
        },
        extra
      )
    )
  end

  # A hand-built key that needs no DB row — enough for `principal/1`, `has_grace?/2`,
  # `ensure_pending/2`.
  defp bare_key(user_id, id, opts \\ []) do
    %ApiKey{
      userId: user_id,
      id: id,
      keyPrefix: Keyword.get(opts, :prefix, "tmx_abc"),
      name: Keyword.get(opts, :name, "k")
    }
  end

  defp code_of({:error, {:approval_required, meta}}), do: meta.code
  defp id_of({:error, {:approval_required, meta}}), do: meta.approvalId

  # Monotonic time can be negative, so "expired" is not `0` — it is well below the current clock.
  defp past_ms, do: System.monotonic_time(:millisecond) - 1_000_000_000

  # Runs `Writer.run/1` against a stand-in registered under the writer's name. `behaviour` is handed
  # the calling pid and the request's ref and decides what the stand-in does with the request —
  # accept it, die on it, or sit on it — which is how a death mid-mutation can be told apart from a
  # death holding untouched work. Restores the real writer before returning, whatever happened.
  defp run_against(behaviour) do
    real = Process.whereis(Termelix.WebApproval.Writer)
    Process.unregister(Termelix.WebApproval.Writer)

    fake =
      spawn(fn ->
        receive do
          {:"$gen_call", {caller, _tag}, {:run, _fun, ref}} -> behaviour.(caller, ref)
        end
      end)

    monitor = Process.monitor(fake)
    Process.register(fake, Termelix.WebApproval.Writer)

    try do
      Termelix.WebApproval.Writer.run(fn -> :must_never_run end)
    after
      Process.exit(fake, :kill)

      # The name is released as the process terminates and the DOWN is sent after that, so the real
      # writer can be re-registered here without racing the stand-in's exit.
      assert_receive {:DOWN, ^monitor, :process, ^fake, _reason}
      Process.register(real, Termelix.WebApproval.Writer)
    end
  end

  describe "code generation" do
    test "every code is GROUPED upper-hex, and a large sample is unique and unbiased" do
      codes =
        for i <- 1..300 do
          bare_key("codes-#{i}", i)
          |> WebApproval.ensure_pending(%{id: 1, name: "h"})
          |> code_of()
        end

      # Format: "A3F9-2C1B" — two 4-hex groups.
      assert Enum.all?(codes, &(&1 =~ ~r/^[0-9A-F]{4}-[0-9A-F]{4}$/))
      # Unbiased: hex divides 256, so there is no rejection and every nibble is reachable — the
      # observable proxy is that across the sample all 16 hex digits actually appear.
      seen = codes |> Enum.join() |> String.replace("-", "") |> String.graphemes() |> MapSet.new()
      assert MapSet.size(seen) == 16
      # Unique: 32 bits of entropy over 300 samples collides with vanishing probability.
      assert length(Enum.uniq(codes)) == 300
    end
  end

  describe "code acceptance across the UI seam" do
    test "the ungrouped form the UI submits is accepted, as are case and spacing variants", ctx do
      # The dash is a readability affordance, not entropy. The SPA renders two 4-char fields and
      # submitted "A3F92C1B" while the server minted and compared "A3F9-2C1B" — so every correct
      # approval was rejected. Both sides were tested; the contract across the seam was not. These
      # are the forms a human can plausibly produce from the code their agent showed them.
      Application.put_env(:termelix, :web_approval_default_on, true)

      # Each pending carries its own code, so the variant is derived from the CURRENT one.
      transforms = [
        {"canonical", & &1},
        {"ungrouped (what the UI submits)", &String.replace(&1, "-", "")},
        {"lower-case ungrouped", &(&1 |> String.replace("-", "") |> String.downcase())},
        {"spaced instead of dashed", &String.replace(&1, "-", " ")}
      ]

      for {label, transform} <- transforms do
        pending = Approval.gate(ctx.key, ctx.host)
        variant = transform.(code_of(pending))

        assert {:ok, _} =
                 WebApproval.approve(ctx.user.id, id_of(pending), variant, "this_host"),
               "the server refused the #{label} form — a correct code as a human would type it"

        WebApproval.revoke_user(ctx.user.id)
      end
    end

    test "a wrong code is still refused, and normalising cannot make a short code match", ctx do
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)

      assert {:error, :code_mismatch} =
               WebApproval.approve(ctx.user.id, id_of(pending), "0000-0000", "this_host")

      assert {:error, :code_mismatch} =
               WebApproval.approve(ctx.user.id, id_of(pending), "----", "this_host")
    end
  end

  describe "the shared writer survives what callers send it" do
    test "a non-string code cannot take the writer down", ctx do
      # Serialising made every mutation share one process, so a crash that used to cost one request
      # now costs every approval on the node — and a repeated one exhausts the runtime supervisor's
      # restart intensity, taking the Endpoint and the ETS owner with it. `to_string(%{})` raises,
      # and an authenticated `{"code": {}}` reached it.
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)
      id = id_of(pending)
      writer = Process.whereis(Termelix.WebApproval.Writer)

      for bad <- [%{"a" => 1}, %{}, {:tuple, 1}, self()] do
        assert {:error, reason} = WebApproval.approve(ctx.user.id, id, bad, "this_host")
        assert reason in [:code_mismatch, :approval_unavailable]
      end

      # Same process, still serving — not restarted, not dead.
      assert Process.whereis(Termelix.WebApproval.Writer) == writer
      assert Process.alive?(writer)

      # ...and the approval is untouched and still answerable with the real code.
      assert {:ok, _} = WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")
    end

    test "a failed revocation is an error, never a zero count", ctx do
      # A security teardown that fails must not be indistinguishable from "there was nothing to
      # revoke" — that is how a revoked user keeps a live approval and nobody finds out.
      # Unregistering the name makes the call fail deterministically (`:noproc`) without killing a
      # supervised process or waiting out a timeout.
      Application.put_env(:termelix, :web_approval_default_on, true)
      _pending = Approval.gate(ctx.key, ctx.host)

      writer = Process.whereis(Termelix.WebApproval.Writer)
      Process.unregister(Termelix.WebApproval.Writer)

      try do
        assert {:error, :approval_unavailable} = WebApproval.revoke_user(ctx.user.id)
        # A sweep, by contrast, is internal bookkeeping retried on the next tick — 0 plus a log.
        assert WebApproval.sweep_expired() == 0
      after
        Process.register(writer, Termelix.WebApproval.Writer)
      end

      # And with the writer back, revocation really does clear and report.
      assert %{pending_approvals: _, grace_entries: _} = WebApproval.revoke_user(ctx.user.id)
    end

    test "an isolated failure returns the caller's own shape, not one imposed on all", ctx do
      # The sweep returns a count and revocation returns a map; a single error shape for every
      # caller would make a failure indistinguishable from a legitimate result of another type.
      assert is_integer(WebApproval.sweep_expired())
      assert %{pending_approvals: _, grace_entries: _} = WebApproval.revoke_user(ctx.user.id)
    end

    test "the same death is backlog or indeterminate depending on whether the work began" do
      # Both stand-ins die the same way, with the same exit reason. Nothing about `:killed` — or
      # about `:noproc`, which is an ordinary exit reason and not a private signal meaning "never
      # delivered" — distinguishes them. Only which side won the claim does.
      #
      # Claimed the request, then died: the callback had begun and its fate is unknown.
      assert run_against(fn _caller, ref ->
               [_claim] = :ets.take(Termelix.WebApproval.Writer.claims_table(), ref)
               exit(:killed)
             end) == {:error, :indeterminate}

      # Died holding an unclaimed request: nothing ran, and the caller reclaims it to keep it so.
      assert run_against(fn _caller, _ref -> exit(:killed) end) == {:error, :backlog}
    end

    test "a writer too backlogged to answer reports backlog, not indeterminate" do
      # The common production failure: the writer is alive but busy, so the call times out with the
      # request still queued. Inference had to call that `:indeterminate` and hand the operator a
      # reconciliation for a mutation that never began.
      assert run_against(fn _caller, _ref ->
               receive do: (:never -> :never)
             end) == {:error, :backlog}
    end

    test "a claim table that vanishes cannot take the writer with it", ctx do
      # `EtsOwner.heir_opt/0` returns [] while the owner is itself restarting, so a claim table
      # created in that window belongs to the request process that made it and dies with it. The
      # writer resolves every request by reading that table — and a bare `:ets.take` on a deleted
      # table raises, OUTSIDE the callback guard, killing the one process every approval on the node
      # goes through. Deleting the table is the same event from the writer's side.
      Application.put_env(:termelix, :web_approval_default_on, true)
      writer = Process.whereis(Termelix.WebApproval.Writer)
      claims = Termelix.WebApproval.Writer.claims_table()

      :ets.delete(claims)

      # Spoken in the writer's own request protocol on purpose: every public entry point calls
      # `ensure_table/0` first and would put the table straight back, which is exactly why the
      # dangerous window is the one where the table dies AFTER a request is already in flight.
      assert {:error, :backlog} =
               GenServer.call(
                 Termelix.WebApproval.Writer,
                 {:run, fn -> :must_never_run end, make_ref()},
                 5_000
               )

      # Still the same process, still serving: not restarted, not dead.
      assert Process.whereis(Termelix.WebApproval.Writer) == writer
      assert Process.alive?(writer)

      # And with the table back, mutations work again with no intervention.
      WebApproval.ensure_table()
      pending = Approval.gate(ctx.key, ctx.host)
      assert {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "all")
    end

    test "a resolved request leaves no claim behind", ctx do
      # The claim table takes a row per mutation, so a path that forgets to resolve one turns a
      # correctness mechanism into an unbounded table on the approval hot path.
      Application.put_env(:termelix, :web_approval_default_on, true)
      claims = Termelix.WebApproval.Writer.claims_table()

      pending = Approval.gate(ctx.key, ctx.host)
      assert {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "all")
      assert WebApproval.sweep_expired() >= 0
      assert %{} = WebApproval.revoke_user(ctx.user.id)

      assert :ets.info(claims, :size) == 0
    end

    test "a caller that gave up takes its claim with it, so late work cannot run" do
      # The heart of it: a request the caller has abandoned is still sitting in the writer's
      # mailbox, and the writer must not perform it once the caller has reported "nothing changed".
      # A deadline made that likely; the claim makes it so, because taking the row IS the decision
      # and there is no window between deciding and acting for a descheduled process to fall into.
      claims = Termelix.WebApproval.Writer.claims_table()
      test_pid = self()
      real = Process.whereis(Termelix.WebApproval.Writer)
      Process.unregister(Termelix.WebApproval.Writer)

      # Sits on the request until released, which is the writer being too busy to dequeue it.
      fake =
        spawn(fn ->
          receive do
            {:"$gen_call", _from, {:run, _fun, ref}} ->
              send(test_pid, {:queued, ref})
              receive do: (:go -> :ok)
              send(test_pid, {:writer_got, :ets.take(claims, ref)})
          end
        end)

      monitor = Process.monitor(fake)
      Process.register(fake, Termelix.WebApproval.Writer)

      try do
        assert Termelix.WebApproval.Writer.run(fn -> :must_never_run end) == {:error, :backlog}
        assert_received {:queued, _ref}

        # The caller has given up and reclaimed. Release the stand-in: it finds nothing to run.
        send(fake, :go)
        assert_receive {:writer_got, []}
      after
        Process.exit(fake, :kill)
        assert_receive {:DOWN, ^monitor, :process, ^fake, _reason}
        Process.register(real, Termelix.WebApproval.Writer)
      end
    end

    test "a failed teardown never reaches telemetry as a number", ctx do
      # Telemetry measurements are numbers by contract, and `:error` is an atom: a reporter that
      # sums or last_values them breaks on it. So a failed web-approval teardown is ABSENT from
      # the measurements rather than present as a zero — an absent key cannot be misread as
      # "there was nothing to revoke", which is the whole reason it stopped being a count.
      handler = "revocation-swept-#{System.unique_integer([:positive])}"
      test_pid = self()

      :telemetry.attach(
        handler,
        [:termelix, :revocation, :swept],
        fn _event, measurements, metadata, _config ->
          send(test_pid, {:swept, measurements, metadata})
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler) end)

      writer = Process.whereis(Termelix.WebApproval.Writer)
      Process.unregister(Termelix.WebApproval.Writer)

      try do
        Termelix.Revocation.revoke_user(ctx.user.id, :test)
      after
        Process.register(writer, Termelix.WebApproval.Writer)
      end

      assert_receive {:swept, measurements, metadata}
      refute Map.has_key?(measurements, :web_approvals)
      assert metadata.web_approvals_failed
      assert Enum.all?(Map.values(measurements), &is_number/1)
    end
  end

  describe "expiry announces itself" do
    test "a swept pending broadcasts its resolution", ctx do
      # Deleting the row silently strands both consumers: an agent long-polling `wait_approval`
      # sits until its own timeout, and the SPA keeps rendering a row whose countdown ran out.
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)
      id = id_of(pending)

      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(ctx.user.id))

      # Sweep with a clock far enough ahead that the pending has lapsed.
      WebApproval.sweep_expired(System.monotonic_time(:millisecond) + 86_400_000)

      assert_receive {:approval_resolved, ^id, :expired}, 1_000
      assert WebApproval.list_pending(ctx.user.id) == []
    end

    test "a sweep that wins the race leaves approve with nothing to resurrect", ctx do
      # The row is the mutex. Both `approve/4` and the sweep take it with `:ets.take/2`, so whoever
      # gets there first wins and the loser finds an empty table. Before that, approve READ the row,
      # the sweep deleted it and broadcast `:expired`, and approve then re-inserted the row it had
      # read and broadcast `:approved` — a resurrected record and two contradictory resolutions for
      # one id. Sweeping first here is the deterministic form of that interleaving.
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)
      id = id_of(pending)
      code = code_of(pending)

      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(ctx.user.id))
      WebApproval.sweep_expired(System.monotonic_time(:millisecond) + 86_400_000)
      assert_receive {:approval_resolved, ^id, :expired}, 1_000

      # The sweep won: approving now finds nothing, and nothing contradicts the expiry.
      assert {:error, :approval_not_found} =
               WebApproval.approve(ctx.user.id, id, code, "this_host")

      refute_receive {:approval_resolved, ^id, :approved}, 200
      assert WebApproval.get_pending(ctx.user.id, id) == :error
      # And no grace was written off the back of a resolution that never happened.
      assert {:error, {:approval_required, _}} = Approval.gate(ctx.key, ctx.host)
    end

    test "a sweep of an EXPIRED approval cannot steal its replacement's claim", ctx do
      # The index key is per (user, principal, host), NOT per approval, and `indexed_live/2` drops
      # a stale one so a fresh gate can mint a replacement under the SAME key. An unqualified claim
      # therefore let a sweeper holding the OLD, expired approval consume the NEW one's index: the
      # new record stayed visible but could never be approved, and the agent's retry minted a
      # duplicate. The claim is qualified by approval id, so the sweep simply loses.
      Application.put_env(:termelix, :web_approval_default_on, true)

      old = Approval.gate(ctx.key, ctx.host)
      old_row = elem(:ets.lookup(:termelix_web_approvals, id_of(old)) |> hd(), 1)

      # Age the OLD approval out in place, then let a gate mint its replacement (N) under the same
      # index key — exactly the interleaving the sweeper's snapshot straddles.
      :ets.insert(
        :termelix_web_approvals,
        {old_row.approval_id, %{old_row | expires_at_ms: past_ms()}}
      )

      new = Approval.gate(ctx.key, ctx.host)
      new_id = id_of(new)
      refute new_id == id_of(old), "the expired approval should have been replaced"

      # Now the sweeper runs holding the OLD row. It must not touch N's claim.
      WebApproval.sweep_expired()

      # N is still approvable — which is only true if its index survived.
      assert {:ok, _} = WebApproval.approve(ctx.user.id, new_id, code_of(new), "this_host")

      # ...AND the old record must be COLLECTED, not merely left alone. A replaced approval can
      # never win its own claim again, so a sweep that only skips it leaks one row per
      # expiry→retry cycle, forever.
      assert :ets.lookup(:termelix_web_approvals, old_row.approval_id) == [],
             "the replaced approval leaked — it can never be claimed, so nothing else will collect it"
    end

    test "a replaced expired approval still tells its waiter it expired", ctx do
      # The abandoned record is unresolvable, so there is no decision to contradict — and an agent
      # that was long-polling it deserves the answer rather than a silent disappearance.
      Application.put_env(:termelix, :web_approval_default_on, true)

      old = Approval.gate(ctx.key, ctx.host)
      old_id = id_of(old)
      old_row = elem(:ets.lookup(:termelix_web_approvals, old_id) |> hd(), 1)
      :ets.insert(:termelix_web_approvals, {old_id, %{old_row | expires_at_ms: past_ms()}})

      # A replacement takes over the index.
      _new = Approval.gate(ctx.key, ctx.host)

      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(ctx.user.id))
      WebApproval.sweep_expired()

      assert_receive {:approval_resolved, ^old_id, :expired}, 1_000
    end

    test "an ALREADY-approved row is swept silently, never re-resolved as expired", ctx do
      # Approved and denied rows are retained so a waiter can still read the decision. Sweeping
      # every elapsed row regardless of status announced a second, contradictory `:expired` for an
      # approval the operator had already answered and the agent had already acted on.
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)
      id = id_of(pending)
      {:ok, _} = WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")

      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(ctx.user.id))
      WebApproval.sweep_expired(System.monotonic_time(:millisecond) + 86_400_000)

      # The row is gone (its retention window has passed) but nothing contradicted the approval.
      refute_receive {:approval_resolved, ^id, :expired}, 200
      assert WebApproval.get_pending(ctx.user.id, id) == :error
    end
  end

  describe "gate/2" do
    test "the kill switch makes it a first-line no-op even on a protected host", ctx do
      Application.put_env(:termelix, :web_approval_default_on, true)
      Application.put_env(:termelix, :web_approval_enabled, false)
      assert Approval.gate(ctx.key, ctx.host) == :ok
    end

    test "an explicit host flag ON gates; OFF never gates even under the global default", ctx do
      {:ok, on} = create_host(ctx.user.id, "on", %{requireWebApproval: true})
      {:ok, off} = create_host(ctx.user.id, "off", %{requireWebApproval: false})
      Application.put_env(:termelix, :web_approval_default_on, true)

      assert {:error, {:approval_required, _}} = Approval.gate(ctx.key, on)
      # Explicit false wins over the global default being on.
      assert Approval.gate(ctx.key, off) == :ok
    end

    test "a nil host flag follows the global default", ctx do
      # host.requireWebApproval is nil by default.
      Application.put_env(:termelix, :web_approval_default_on, false)
      assert Approval.gate(ctx.key, ctx.host) == :ok

      Application.put_env(:termelix, :web_approval_default_on, true)
      assert {:error, {:approval_required, _}} = Approval.gate(ctx.key, ctx.host)
    end

    test "a live grace is the gate's fast yes", ctx do
      Application.put_env(:termelix, :web_approval_default_on, true)
      pending = Approval.gate(ctx.key, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "this_host")

      assert Approval.gate(ctx.key, ctx.host) == :ok
    end
  end

  describe "the per-host budget is checked before the gate" do
    # `Agent.gated/3` runs `RateLimiter.check_orchestrate/2` BEFORE `Approval.gate/2` for
    # `tmux:write`, precisely so a hot-looping caller over budget never reaches the shared
    # `WebApproval.Writer` — the one process every human approval on the node serialises
    # through. Fill the (user, host) orchestrate bucket directly (the limit is a fixed 60/min
    # compile-time constant, so this is the seam rather than 60 real calls) and prove the burst
    # is refused `:rate_limited` with NO pending approval ever minted — then, as a control, show
    # the same call against a fresh (un-exhausted) bucket on the SAME protected host really does
    # reach the gate and mint one, so the "0 pending" above is not an artifact of the test's own
    # wiring.
    test "a burst over budget is refused before any pending approval is minted", ctx do
      # Both hosts are already in `ctx.key`'s allowlist (see setup) — protect them without
      # minting a fresh key, so `authorize/3` gets as far as `gated/3` for each.
      {:ok, host} = Hosts.update_host(ctx.user.id, ctx.host.id, %{requireWebApproval: true})
      Application.put_env(:termelix, :web_approval_default_on, false)

      for _ <- 1..60, do: RateLimiter.record_orchestrate(ctx.key.userId, host.id)

      results = for _ <- 1..5, do: Agent.dispatch(ctx.key, host.id, "%1", "echo hi")

      assert Enum.all?(results, &(&1 == {:error, :rate_limited}))
      assert WebApproval.list_pending(ctx.user.id) == []

      # Control: the same verb, a different protected host under the SAME key, budget NOT
      # exhausted — the gate is reached and mints a pending, so the refusal above is the budget
      # check acting, not a test that would never have minted anything anyway.
      {:ok, fresh_host} =
        Hosts.update_host(ctx.user.id, ctx.host2.id, %{requireWebApproval: true})

      assert {:error, {:approval_required, _meta}} =
               Agent.dispatch(ctx.key, fresh_host.id, "%1", "echo hi")

      assert length(WebApproval.list_pending(ctx.user.id)) == 1
    end
  end

  describe "ensure_pending idempotency + bounds" do
    test "two calls yield ONE row with the SAME id and only ONE notification", ctx do
      stub = __MODULE__.NotifyStub
      Application.put_env(:termelix, :alerts_req_options, plug: {Req.Test, stub})
      on_exit(fn -> Application.delete_env(:termelix, :alerts_req_options) end)

      test = self()

      Req.Test.stub(stub, fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        send(test, {:notified, body})
        Req.Test.json(conn, %{ok: true})
      end)

      Req.Test.set_req_test_to_shared()

      {:ok, _} =
        Termelix.Alerts.create_notification_channel(%{
          userId: ctx.user.id,
          name: "wh",
          type: "webhook",
          config: Jason.encode!(%{"url" => "https://example.com/hook"}),
          enabled: true
        })

      first = WebApproval.ensure_pending(ctx.key, ctx.host)
      second = WebApproval.ensure_pending(ctx.key, ctx.host)

      assert id_of(first) == id_of(second)
      assert length(WebApproval.list_pending(ctx.user.id)) == 1

      code = code_of(first)
      assert_receive {:notified, body}, 1_000
      # The code rides the payload so a webhook (JSON) and an ntfy (message) both carry it.
      assert body =~ code
      # Idempotent second call sends NO new notification.
      refute_receive {:notified, _}, 200
    end

    test "the per-user pending cap refuses past the ceiling", ctx do
      # 16 distinct principals against one host, all under this user, fill the cap.
      for i <- 1..16 do
        assert {:error, {:approval_required, _}} =
                 WebApproval.ensure_pending(bare_key(ctx.user.id, 10_000 + i), ctx.host)
      end

      assert {:error, :too_many_pending_approvals} =
               WebApproval.ensure_pending(bare_key(ctx.user.id, 99_999), ctx.host)
    end

    test "list_pending drops an expired row and sweep clears row + index", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)
      assert length(WebApproval.list_pending(ctx.user.id)) == 1

      # Backdate expiry: list_pending filters it out live.
      {:ok, row} = WebApproval.get_pending(ctx.user.id, id)
      :ets.insert(@pending_table, {id, %{row | expires_at_ms: past_ms()}})
      assert WebApproval.list_pending(ctx.user.id) == []

      # Sweeping from a far-future clock removes the record AND its orphaned index.
      future = System.monotonic_time(:millisecond) + 1_000_000
      assert WebApproval.sweep_expired(future) >= 1
      assert :ets.lookup(@pending_table, id) == []
      assert :ets.match_object(@pending_table, {{:idx, :_, :_, :_}, :_}) == []
    end
  end

  describe "grace" do
    test "a this_host grant matches only that host", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "this_host")

      assert WebApproval.has_grace?(ctx.key, ctx.host)
      refute WebApproval.has_grace?(ctx.key, ctx.host2)
    end

    test "an all_hosts grant matches every host", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "all_hosts")

      assert WebApproval.has_grace?(ctx.key, ctx.host)
      assert WebApproval.has_grace?(ctx.key, ctx.host2)
    end

    test "a ticket principal shares grace across two derived keys", ctx do
      {:ok, k1, _} =
        ApiKeys.create(
          ctx.user.id,
          %{name: "ticket:TT", scopes: ["tmux:write"], host_ids: [ctx.host.id]},
          token_prefix: "tmxk_"
        )

      {:ok, k2, _} =
        ApiKeys.create(
          ctx.user.id,
          %{name: "ticket:TT", scopes: ["tmux:write"], host_ids: [ctx.host.id]},
          token_prefix: "tmxk_"
        )

      assert WebApproval.principal(k1) == {:ticket, "TT"}
      assert WebApproval.principal(k1) == WebApproval.principal(k2)

      pending = WebApproval.ensure_pending(k1, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "this_host")

      # The SECOND derived key inherits the grace — anti-fatigue for standing delegation.
      assert WebApproval.has_grace?(k2, ctx.host)
    end

    test "grace is a fixed window from grant — never extended on use", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "this_host")

      gkey = {ctx.user.id, WebApproval.principal(ctx.key)}
      [{^gkey, %{expires_at_ms: e1}}] = :ets.lookup(@grace_table, gkey)

      # Reading grace (the gate's hot path) must not push the window forward.
      for _ <- 1..5, do: WebApproval.has_grace?(ctx.key, ctx.host)
      [{^gkey, %{expires_at_ms: e2}}] = :ets.lookup(@grace_table, gkey)
      assert e1 == e2
    end

    test "expired grace stops covering and is swept", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      {:ok, _} = WebApproval.approve(ctx.user.id, id_of(pending), code_of(pending), "this_host")

      gkey = {ctx.user.id, WebApproval.principal(ctx.key)}
      [{^gkey, entry}] = :ets.lookup(@grace_table, gkey)
      :ets.insert(@grace_table, {gkey, %{entry | expires_at_ms: past_ms()}})

      refute WebApproval.has_grace?(ctx.key, ctx.host)
      assert WebApproval.sweep_expired(System.monotonic_time(:millisecond)) >= 1
      assert :ets.lookup(@grace_table, gkey) == []
    end
  end

  describe "approve / deny" do
    test "a correct code writes grace and broadcasts on both topics", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.topic(ctx.user.id))
      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.approval_topic(id))

      assert {:ok, _view} = WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")

      assert WebApproval.has_grace?(ctx.key, ctx.host)
      # Per-approval topic (wakes the agent) AND per-user topic (updates the SPA).
      assert_receive {:approval_resolved, ^id, :approved}
      assert_receive {:approval_resolved, ^id, :approved}
    end

    test "a wrong code is a mismatch, writes no grace, and the attempt cap retires it", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      assert {:error, :code_mismatch} =
               WebApproval.approve(ctx.user.id, id, "0000-0000", "this_host")

      refute WebApproval.has_grace?(ctx.key, ctx.host)

      # Five wrong codes retire the pending; a correct code afterwards finds nothing.
      for _ <- 1..4, do: WebApproval.approve(ctx.user.id, id, "0000-0000", "this_host")

      assert {:error, :approval_not_found} =
               WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")

      assert WebApproval.list_pending(ctx.user.id) == []
    end

    test "deny writes no grace and wakes a waiter", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)
      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.approval_topic(id))

      assert {:ok, _} = WebApproval.deny(ctx.user.id, id)
      refute WebApproval.has_grace?(ctx.key, ctx.host)
      assert_receive {:approval_resolved, ^id, :denied}
    end

    test "another user's id is not found; an expired one is 410-shaped", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      assert {:error, :approval_not_found} =
               WebApproval.approve(ctx.other.id, id, code_of(pending), "this_host")

      {:ok, row} = WebApproval.get_pending(ctx.user.id, id)
      :ets.insert(@pending_table, {id, %{row | expires_at_ms: past_ms()}})

      assert {:error, :approval_expired} =
               WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")
    end
  end

  describe "wait_approval (Agent)" do
    test "a resolution that lands after the wait starts still returns approved", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      task = Task.async(fn -> Agent.wait_approval(ctx.key, id, timeout_ms: 5_000) end)
      # Let the waiter get going, then approve. Either the receive or the subscribe-before-check
      # re-read catches it — the invariant is there is no interleaving that loses the wakeup.
      {:ok, _} = WebApproval.approve(ctx.user.id, id, code_of(pending), "this_host")

      assert {:ok, %{approvalId: ^id, decision: "approved", timedOut: false}} =
               Task.await(task, 6_000)
    end

    test "a timeout is a 200-shaped result that echoes the clamp", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      assert {:ok, result} =
               Agent.wait_approval(ctx.key, id, timeout_ms: 50, timeout_clamped: true)

      assert result.approvalId == id
      assert result.timedOut == true
      assert result.effectiveTimeoutMs == 50
      assert result.timeoutClamped == true
    end

    test "the pane wait ceiling refuses with 429", ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      # Pre-load the per-pane counter to its ceiling (4) for this approval's synthetic pane key.
      Agent.ensure_wait_table()
      :ets.insert(:termelix_agent_waits, {{:pane, ctx.user.id, "approval:" <> id}, 4})

      assert {:error, :too_many_waits_pane} = Agent.wait_approval(ctx.key, id, timeout_ms: 50)
    end

    test "a foreign user, and a same-user key with a different principal, are both not found",
         ctx do
      pending = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(pending)

      {:ok, other_key, _} =
        ApiKeys.create(ctx.other.id, %{name: "ok", scopes: ["tmux:wait"], host_ids: []})

      assert {:error, :approval_not_found} = Agent.wait_approval(other_key, id, timeout_ms: 50)

      {:ok, sibling, _} =
        ApiKeys.create(ctx.user.id, %{name: "sib", scopes: ["tmux:wait"], host_ids: [ctx.host.id]})

      # Same user, different key ⇒ different {:key, id} principal ⇒ not this key's approval.
      assert {:error, :approval_not_found} = Agent.wait_approval(sibling, id, timeout_ms: 50)
    end
  end

  describe "revoke_user" do
    test "drops pending + grace and wakes a blocked waiter", ctx do
      p1 = WebApproval.ensure_pending(ctx.key, ctx.host)
      id = id_of(p1)
      {:ok, _} = WebApproval.approve(ctx.user.id, id, code_of(p1), "this_host")
      # A fresh pending on host2 (grace is host1-only) to have something live to revoke.
      p2 = WebApproval.ensure_pending(ctx.key, ctx.host2)
      id2 = id_of(p2)

      # A blocked `wait_approval` is subscribed to the per-approval topic; standing in for it here
      # deterministically (no spawn-timing race) proves revocation delivers the wake.
      Phoenix.PubSub.subscribe(Termelix.PubSub, WebApproval.approval_topic(id2))

      counts = WebApproval.revoke_user(ctx.user.id)
      assert counts.pending_approvals >= 1
      assert counts.grace_entries >= 1

      assert_receive {:approval_resolved, ^id2, :revoked}
      assert WebApproval.list_pending(ctx.user.id) == []
      refute WebApproval.has_grace?(ctx.key, ctx.host)
    end
  end
end
