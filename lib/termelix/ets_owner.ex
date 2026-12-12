defmodule Termelix.EtsOwner do
  @moduledoc """
  Node-lifetime owner of the process-less ETS tables that several modules share — rate-limit
  buckets, the HTTP cache, file-manager and OIDC flow state, WebSocket tickets, the
  tmux-availability cache and more. `init/1` below is the roster and `@sweepers` is the subset
  that expires; neither is restated here, because a list (or a count) kept by hand in prose is
  a list that goes stale without anything failing.

  All these tables are `:named_table, :public`. They used to be created lazily by
  whichever request process touched them first, which made them children of a
  transient Bandit connection: when that process died BEAM destroyed the table with
  it, wiping every login/registration/TOTP budget and the TOTP anti-replay markers.
  Nothing swept stale rows either, so attacker-supplied usernames (each minting a
  `{:login, ip, username}` bucket) were an unbounded-memory foothold. Creating the
  tables in this supervised GenServer's `init/1` ties their lifetime to the
  application instead of to a request.

  A 60-second timer sweeps expired rows from each table via each module's
  `sweep_expired/1` (`:ets.select_delete`), so lapsed rate-limit buckets, cache
  entries and OIDC flow states are erased rather than merely ignored on the next read.

  `Termelix.Oidc`'s table is the newest tenant: its flow state used to be five rows per
  unauthenticated `GET /users/oidc/authorize` in the `settings` table, permanent and
  sharing that table with every user's wrapped DEK. It belongs here for the same reason
  the rate-limit buckets do — unauthenticated writers need a bound and a sweeper.

  ## Two ways the original bug could come back, and what stops each

  **A sweep that raises.** The sweeps used to run bare and in sequence in `handle_info/2`,
  so one malformed row or a bad match spec in *any* tenant killed this process — and with
  it every table it owns, including the rate-limit budgets and TOTP anti-replay markers whose
  survival is the whole point of the module. Each tenant is swept inside its own
  `try/rescue` now: a broken sweeper loses its own garbage collection and says so, and every
  other table is untouched.

  **A request process winning the create race.** Every tenant keeps an idempotent
  `ensure_table/0` fallback, so during the window between this process dying and the
  supervisor restarting it a Bandit request process can create — and therefore *own* — a
  table. When that request finishes, BEAM destroys the table with it: exactly the
  transient-owner bug this module exists to kill, wearing a different hat. So
  `ensure_table/0` now names this GenServer as the table's **heir**
  (`Termelix.EtsOwner.heir_opt/0`), and the `ETS-TRANSFER` clause below adopts anything
  that falls in.

  That narrows the window; it does not close it, and the residual is worth naming.
  `heir_opt/0` returns `[]` when this process is not running — which is precisely the restart
  window the paragraph above is about — so a table created *inside* it has no heir and still
  dies with the request that made it. What the heir does buy is the other half of the race: a
  request process that creates a table while the owner is alive hands it over instead of taking
  it to the grave, and the first creation after the owner is back is covered again. One restart
  can still cost one table's contents; it can no longer leave that table permanently owned by
  whatever request happened to touch it first.
  """

  use GenServer
  require Logger

  @sweep_interval_ms 60_000

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc """
  `:ets.new/2` options that make this GenServer the heir of a table created by someone else.

  Returns `[]` when the owner is not running or is itself the caller (a table cannot inherit
  to its own owner), so tenants can splice it into their option list unconditionally.
  """
  @spec heir_opt() :: [{:heir, pid(), term()}]
  def heir_opt do
    case Process.whereis(__MODULE__) do
      pid when is_pid(pid) and pid != self() -> [{:heir, pid, :adopted}]
      _ -> []
    end
  end

  @impl true
  def init(_opts) do
    # Owning process is this GenServer, so the tables live as long as the node.
    Termelix.RateLimiter.ensure_table()
    Termelix.HttpCache.ensure_table()
    Termelix.FileManagerSessions.ensure_table()
    Termelix.Oidc.ensure_table()
    Termelix.WsTickets.ensure_table()
    # Feature 4's two tables (pending approvals + grace). Node-lived and non-durable, like the
    # WS-ticket table: a pending exists only while an agent is long-polling, so a restart is a
    # retried call, not lost state.
    Termelix.WebApproval.ensure_table()
    # Human step-up graces and SFTP open markers (connect policy). Node-lived, not durable: a
    # restart only means the user steps up again.
    Termelix.StepUp.ensure_table()

    # Whether a host has tmux. Cached — including the negative answer — because otherwise every
    # terminal open pays an extra SSH round trip on the one latency number users actually feel.
    Termelix.Tmux.Availability.ensure_table()
    TermelixWeb.EventController.ensure_counter_table()
    Termelix.Agent.ensure_wait_table()
    Termelix.ApiKeys.Usage.ensure_table()
    Termelix.AgentHooks.Tokens.Usage.ensure_table()
    # Ground truth from agent hooks, keyed {user, host, pane}. Node-lived like the rate buckets:
    # a request process creating it would tie its lifetime to that request.
    Termelix.Tmux.HookState.ensure_table()
    Termelix.Settings.Cache.ensure_table()
    # Last reachability observation per user, so `GET /status` is a table read rather than a
    # message to a prober that may be inside a five-second TCP connect.
    Termelix.Metrics.Reachability.ensure_table()
    # Last tmux observation per watcher, so a snapshot read never waits behind an SSH poll.
    Termelix.Tmux.Watcher.ensure_table()
    # Redacted prompt-queue listing, so `PromptQueue.list/2` never waits behind a delivery.
    Termelix.PromptQueue.ensure_table()
    schedule_sweep()
    {:ok, %{}}
  end

  # Tenants swept every interval. Named rather than inlined so the isolation below applies
  # to each identically and adding a tenant cannot accidentally add an unguarded one.
  @sweepers [
    Termelix.RateLimiter,
    Termelix.HttpCache,
    Termelix.FileManagerSessions,
    Termelix.Oidc,
    Termelix.WsTickets,
    Termelix.WebApproval,
    Termelix.StepUp,
    Termelix.Tmux.Availability,
    Termelix.Tmux.HookState,
    Termelix.Metrics.Reachability,
    Termelix.Tmux.Watcher,
    Termelix.PromptQueue
  ]

  @impl true
  def handle_info(:sweep, state) do
    Enum.each(@sweepers, &sweep_tenant/1)
    schedule_sweep()
    {:noreply, state}
  end

  # A table this process created is being handed back by a process that inherited nothing —
  # or, the case that matters, a table a request process created during a restart window and
  # named us heir of (see the moduledoc). Adopting it makes the security state node-lived
  # again instead of dying with the next request.
  def handle_info({:"ETS-TRANSFER", table, from, _data}, state) do
    Logger.info("EtsOwner adopted ETS table #{inspect(table)} from #{inspect(from)}")
    {:noreply, state}
  end

  @doc false
  # One tenant's failure is its own. Sweeping is garbage collection: losing a round of it
  # costs memory, while losing this process costs every rate-limit budget and TOTP
  # anti-replay marker in the node (see the moduledoc). Public so the isolation can be
  # tested against a deliberately broken sweeper — no real tenant can be made to raise on
  # demand, and an untested rescue is a rescue nobody knows is inverted.
  @spec sweep_tenant(module()) :: :ok
  def sweep_tenant(module) do
    _swept = module.sweep_expired()
    :ok
  rescue
    error ->
      Logger.error(
        "EtsOwner sweep failed for #{inspect(module)}: #{Exception.message(error)}; " <>
          "other tables were swept normally"
      )

      :ok
  catch
    kind, reason ->
      Logger.error("EtsOwner sweep failed for #{inspect(module)}: #{inspect({kind, reason})}")
      :ok
  end

  defp schedule_sweep, do: Process.send_after(self(), :sweep, @sweep_interval_ms)
end
