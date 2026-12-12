defmodule Termelix.WebApproval.Writer do
  @moduledoc """
  The single process every `Termelix.WebApproval` MUTATION runs in. Reads do not come here.

  ## Why this exists

  The pending table has five independent mutators — the gate minting a pending, a human approving
  or denying, the attempt cap retiring a record, and the sweeper expiring one — and they were
  racing each other through lock-free ETS. Five rounds of review found five different
  interleavings, and each fix was a cleverer primitive that closed one and opened the next:

    * broadcast on expiry → announced expiry for rows that were already approved;
    * take the record as a mutex → made the record briefly invisible, so a waiter's ownership
      check reported "no such approval" for one merely being answered;
    * take the index instead → an unqualified take let a sweeper consume a *replacement's* claim;
    * qualify the take → a replaced approval could then never win its own claim, and leaked;
    * decide from the index's observable state → a resolver that has ALREADY taken the index is
      mid-flight and leaves no trace in ETS at all, so the sweep could still expire a row that was
      about to be approved.

  That last one is the tell: the offending state — "a resolution is in progress" — is not in ETS,
  so no amount of inspecting ETS can find it. The class is not fixable by choosing a better atomic
  primitive; it is fixable by removing the concurrency. One writer, one mutation at a time, and the
  interleavings simply cannot be constructed.

  ## What this costs, and what it does not

  Nothing hot. Approvals happen at human frequency — a person reading a code off their agent's
  output and typing it — so serialising them is free. **Reads stay lock-free**: `has_grace?/2` (on
  the agent hot path, every gated verb), `get_pending/2`, and `list_pending/1` still read the public
  ETS tables directly and never call here. That was the reason the tables are public in the first
  place, and it is preserved.

  Work that touches the database deliberately stays with the CALLER — notification fan-out reads a
  user's channels — both because a writer must not block on I/O and because under the test sandbox
  only the calling process owns the connection.
  """
  use GenServer
  require Logger

  @call_timeout 5_000

  # One row per in-flight request, `{ref, deadline_ms}`, taken by whichever of the writer and the
  # caller gets there first. Public because both of them write it, and node-lifetime (owned and
  # heired by `Termelix.EtsOwner` like the approval tables) because the caller must still be able to
  # resolve its request after the writer has died.
  @claims :termelix_web_approval_claims

  @doc false
  @spec claims_table() :: atom()
  def claims_table, do: @claims

  @doc """
  Create the claim table if absent. Idempotent, and called both by `Termelix.WebApproval` alongside
  its own tables and by `run/1` itself — a request that could not record its claim would have to
  raise in the caller, and `run/1`'s whole contract is that it answers rather than raises.
  """
  @spec ensure_claims() :: :ok
  def ensure_claims do
    :ets.new(
      @claims,
      [:named_table, :public, :set, {:write_concurrency, true}] ++ Termelix.EtsOwner.heir_opt()
    )

    :ok
  rescue
    ArgumentError -> :ok
  end

  @doc """
  Drop claim rows left behind by requests that neither side ever resolved, `gc_after_ms` past their
  deadline. Returns how many went. Called from the approval sweep, which already runs in here.

  A row survives normal operation for microseconds — one of the two parties takes it. One outlives
  its deadline only if *neither* did: the caller died holding it and the writer died before
  dequeuing. Rare, permanent, and worth collecting rather than keeping for the node's lifetime.

  Collected long after the deadline rather than at it, because taking a claim is how a caller says
  "nothing ran": a sweep that took one out from under a caller still waiting would make that caller
  report an unknown outcome for a mutation that never began.
  """
  @spec sweep_stale_claims(integer(), non_neg_integer()) :: non_neg_integer()
  def sweep_stale_claims(now, gc_after_ms) do
    :ets.select_delete(@claims, [{{:_, :"$1"}, [{:"=<", :"$1", now - gc_after_ms}], [true]}])
  rescue
    ArgumentError -> 0
  end

  # Every claim-table access is total, and none of them may raise. The table is node-lifetime and
  # heired, but `Termelix.EtsOwner.heir_opt/0` returns `[]` while the owner is itself restarting, so
  # a table created in that window belongs to whichever request process happened to make it and dies
  # with it. Two things follow, and both are the reason these three functions exist rather than bare
  # `:ets` calls: the writer must not die because a caller's table went away, and no caller may be
  # told "nothing changed" merely because the evidence disappeared.
  defp record_claim(ref, deadline) do
    :ets.insert(@claims, {ref, deadline})
    :ok
  rescue
    ArgumentError -> :no_table
  end

  defp take_claim(ref) do
    case :ets.take(@claims, ref) do
      [{^ref, deadline}] -> {:won, deadline}
      [] -> :lost
    end
  rescue
    ArgumentError -> :no_table
  end

  defp drop_claim(ref) do
    :ets.delete(@claims, ref)
    :ok
  rescue
    ArgumentError -> :ok
  end

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc """
  Run `fun` in the writer process and return its value, or `default` if it could not be run.

  The closure crosses a process boundary, which is safe here and nowhere near distribution: this
  release runs `RELEASE_DISTRIBUTION=none`, so caller and writer are always the same node running
  the same code.

  ## Nothing a caller sends may take this process down

  Serialising made every mutation share one process, which also means a crash that used to cost one
  request now costs everyone's approvals — and a repeated one exhausts the runtime supervisor's
  restart intensity and takes the Endpoint and the ETS owner with it. An authenticated `"code": {}`
  was enough: it reached `to_string/1`, which raises.

  So the callback is isolated. A raise, throw or exit is logged and returned as the caller's
  `default`; the writer keeps running. Input is validated at the boundary as well — this is the
  backstop for what validation misses, not a substitute for it.

  ## A caller that has given up must not have its work done anyway

  `GenServer.call/3` abandons the caller on timeout but leaves the message queued, so a mutation
  could run minutes later — approving after the operator was told it failed, or minting a pending
  whose notification is never sent because the caller that owed it is long gone. The claim below is
  what prevents that: a caller takes its own request back on the way out, and the writer runs
  nothing it cannot claim.

  ## `:backlog` is a claim about the world, so exactly one side is allowed to make it

  `:backlog` says *nothing changed*, and a caller is entitled to act on that — retry, report
  failure, leave the state alone. Getting it wrong is how an operator is told their approval failed
  while access was in fact granted. Two earlier attempts at this were not sound:

    * **Inferring it from the exit reason** (`:noproc` means "never delivered"). `:noproc` is an
      ordinary exit reason, not a private signal from `gen_server` — a writer that dies *of*
      `:noproc` is indistinguishable from one that was never there — and the argument rested on the
      internal order of `whereis`/`monitor`/`send` inside OTP's `gen.erl`, which no behaviour
      documents.
    * **Announcing it with a marker sent before the callback**, with the writer declining work
      inside a 50ms margin of the caller's deadline so the marker would land while the caller was
      still listening. That is a *timing argument*: it makes the bad interleaving unlikely, not
      impossible. A writer descheduled between its deadline check and its `send` still starts a
      mutation the caller has already reported as "nothing changed". A margin is not a proof.

  What settles it is a single atomic operation both sides race for. Every request carries a unique
  ref with a claim row in `#{inspect(@claims)}`, and both the writer and the caller resolve the
  request by `:ets.take/2` on that ref. ETS makes the take atomic and isolated, so **exactly one of
  them gets the row**:

    * the writer takes it → it owns the request and runs the callback; a caller that has given up
      lost the race, and its `[]` means the work began → `:indeterminate`
    * the caller takes it → the writer, whenever it dequeues, finds `[]` and skips the callback
      entirely, so nothing ran → `:backlog`

  There is no window between "decide" and "act", because the take *is* the decision. It also
  subsumes the deadline that used to keep abandoned work from running late: a caller that times out
  claims its own request on the way out, so a request sitting in the mailbox behind a slow mutation
  cannot be performed for a caller that is no longer listening.

  The deadline is still carried, now as an optimisation rather than the mechanism — a writer that
  wins the take on work whose deadline has passed skips it rather than doing work nobody awaits,
  and answering `:backlog` there is true because winning the take is what makes it true.
  """
  @spec run((-> result)) ::
          {:ok, result} | {:error, :backlog} | {:error, :failed} | {:error, :indeterminate}
        when result: term()
  def run(fun) when is_function(fun, 0) do
    ensure_claims()
    ref = make_ref()
    deadline = System.monotonic_time(:millisecond) + @call_timeout

    case record_claim(ref, deadline) do
      :ok ->
        dispatch(fun, ref)

      :no_table ->
        # Without a claim there is no way to settle who ran what, and the writer refuses requests
        # it cannot claim for exactly that reason. So nothing will run, and nothing changed.
        Logger.error("web-approval claim table unavailable: refusing the mutation")
        {:error, :backlog}
    end
  end

  defp dispatch(fun, ref) do
    GenServer.call(__MODULE__, {:run, fun, ref}, @call_timeout)
  catch
    :exit, reason ->
      case take_claim(ref) do
        {:won, _deadline} ->
          # Won the race. The writer will find nothing when it dequeues and will skip the callback,
          # so this is not a guess about what happened — it is what makes it so.
          Logger.error("web-approval writer never started the mutation: #{inspect(reason)}")
          {:error, :backlog}

        :lost ->
          # The writer holds this request and has begun the callback. Whether it finished is
          # exactly what cannot be known from here.
          Logger.error(
            "web-approval writer did not answer a started mutation: #{inspect(reason)}"
          )

          {:error, :indeterminate}

        :no_table ->
          # The table went with whatever process created it. Losing the evidence is not the same as
          # winning the race: the writer may well have claimed this request and run it, so the one
          # answer that is certainly wrong here is "nothing changed".
          Logger.error("web-approval claim table vanished mid-request: #{inspect(reason)}")
          {:error, :indeterminate}
      end
  else
    reply ->
      # The writer took the claim before replying; this is belt-and-braces for the paths that reply
      # without having run anything.
      drop_claim(ref)
      reply
  end

  @impl true
  def init(_opts), do: {:ok, %{}}

  @impl true
  def handle_call({:run, fun, ref}, from, state) do
    case take_claim(ref) do
      {:won, deadline} ->
        # This request is ours to run. Nobody else can now report anything about it, which is what
        # makes both answers below true rather than probable.
        if System.monotonic_time(:millisecond) >= deadline do
          Logger.warning("web-approval writer skipped a mutation whose caller had timed out")
          {:reply, {:error, :backlog}, state}
        else
          {:reply, guarded(fun, from), state}
        end

      :lost ->
        # The caller took its claim back on the way out. It has already reported that nothing
        # changed, so nothing may change.
        Logger.warning("web-approval writer skipped a mutation its caller had abandoned")
        {:reply, {:error, :backlog}, state}

      :no_table ->
        # Ownership cannot be established, so the callback must not run — but this process must
        # not die of it either. It is the singleton whose loss costs every approval on the node,
        # and a request process racing a table's lifetime must never be able to end it.
        Logger.error("web-approval claim table unavailable: skipping the mutation")
        {:reply, {:error, :backlog}, state}
    end
  end

  defp guarded(fun, from) do
    {:ok, fun.()}
  rescue
    error ->
      Logger.error(
        "web-approval mutation raised (caller #{inspect(from)}): " <>
          Exception.format(:error, error, __STACKTRACE__)
      )

      {:error, :failed}
  catch
    kind, reason ->
      Logger.error(
        "web-approval mutation #{kind} (caller #{inspect(from)}): " <>
          Exception.format(kind, reason, __STACKTRACE__)
      )

      {:error, :failed}
  end
end
