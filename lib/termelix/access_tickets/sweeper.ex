defmodule Termelix.AccessTickets.Sweeper do
  @moduledoc """
  Nothing else ever calls `Termelix.TicketRequests.sweep_expired/1` or
  `Termelix.AccessTickets.sweep_expired/1` outside their own tests, so without this process a
  pending/approved break-glass request never becomes `"expired"` and an access ticket past its
  own `expiresAt` never has `isActive` flipped to `false` — the pending-review queue only grows,
  and stale tickets keep listing as live (redemption itself stays fail-closed on expiry either
  way; this is housekeeping, not the security boundary).

  One process, one interval, sweeping both tables — they are the same lifecycle (a request
  outliving its horizon and a ticket outliving its own) and neither sweep is expensive enough to
  earn a process of its own.

  Also prunes `Termelix.LoginProtection`'s retention tables (`failed_login_attempts` past
  `lp_retention_days`, lapsed `ip_blocks` / `user_lockouts` past their grace period) — a third
  unbounded-growth table set with no timer of its own, and the same "housekeeping, not the
  security boundary" shape as the two above: `LoginProtection.check/3` already treats a lapsed
  row as inactive regardless of whether this has run yet.

  ## Configuration

      config :termelix, ticket_sweep_interval_ms: 300_000   # or 0 / :disabled to switch off

  Disabled means no timer is ever armed. Test is disabled by default (compile time, matching
  `Termelix.OpsReport` and `Termelix.Tmux.ControlMode`): tests drive `sweep/1` directly, which
  is also how the horizon behaviour is exercised without waiting on a clock.
  """
  use GenServer

  require Logger

  alias Termelix.{AccessTickets, LoginProtection, TicketRequests}

  @default_interval_ms if Mix.env() == :test, do: :disabled, else: 5 * 60_000

  @doc false
  def start_link(opts \\ []) do
    {name, opts} = Keyword.pop(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @doc """
  Sweep both tables now and return `%{requests: n, tickets: n}`.

  Public so the horizon behaviour is testable directly, without the interval — and each sweep
  is wrapped so a Repo blip (a checkout timeout, a connection that went away) costs one tick,
  never this process.
  """
  @spec sweep() :: %{
          requests: non_neg_integer(),
          tickets: non_neg_integer(),
          login_protection: %{
            attempts: non_neg_integer(),
            ip_blocks: non_neg_integer(),
            user_lockouts: non_neg_integer()
          }
        }
  def sweep do
    %{
      requests: sweep_requests(),
      tickets: sweep_tickets(),
      login_protection: sweep_login_protection()
    }
  end

  defp sweep_requests do
    TicketRequests.sweep_expired()
  rescue
    error ->
      Logger.warning("ticket request sweep failed: #{Exception.message(error)}")
      0
  catch
    kind, reason ->
      Logger.warning("ticket request sweep failed: #{inspect({kind, reason})}")
      0
  end

  defp sweep_tickets do
    AccessTickets.sweep_expired()
  rescue
    error ->
      Logger.warning("access ticket sweep failed: #{Exception.message(error)}")
      0
  catch
    kind, reason ->
      Logger.warning("access ticket sweep failed: #{inspect({kind, reason})}")
      0
  end

  defp sweep_login_protection do
    LoginProtection.prune()
  rescue
    error ->
      Logger.warning("login protection prune failed: #{Exception.message(error)}")
      %{attempts: 0, ip_blocks: 0, user_lockouts: 0}
  catch
    kind, reason ->
      Logger.warning("login protection prune failed: #{inspect({kind, reason})}")
      %{attempts: 0, ip_blocks: 0, user_lockouts: 0}
  end

  @impl true
  def init(opts) do
    interval_ms = Keyword.get_lazy(opts, :interval_ms, &configured_interval/0)
    {:ok, %{interval_ms: interval_ms, timer: schedule(interval_ms)}}
  end

  @impl true
  def handle_info(:sweep, state) do
    sweep()
    {:noreply, %{state | timer: schedule(state.interval_ms)}}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp schedule(interval_ms) when is_integer(interval_ms),
    do: Process.send_after(self(), :sweep, interval_ms)

  defp schedule(_disabled), do: nil

  defp configured_interval do
    case Application.get_env(:termelix, :ticket_sweep_interval_ms, @default_interval_ms) do
      ms when is_integer(ms) and ms > 0 -> ms
      _other -> :disabled
    end
  end
end
