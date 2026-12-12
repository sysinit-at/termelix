defmodule Termelix.LoginProtection.Cache do
  @moduledoc """
  The lock-free read path for `Termelix.LoginProtection.check/3`.

  A public named ETS table mirroring the ACTIVE rows of `ip_blocks` and `user_lockouts`, so the
  hot login check is one `:ets.lookup/2` and never a database read. Rows:

    * `{:ip, remote_ip}` -> `expires_at_ms` (epoch milliseconds)
    * `{:user, username_lower}` -> `expires_at_ms | :manual`

  This GenServer OWNS the table (creates it in `init/1`) and warms it from the database on boot,
  so a restart of the whole node — or of this process — reconstructs the active blocks. The
  owner names `Termelix.EtsOwner` as heir (`heir_opt/0`), so a crash of THIS process hands the
  table (and its warmed state) to the owner rather than destroying it; the supervisor then
  restarts this GenServer, whose `ensure_table/0` finds the table already present and is a no-op.
  That is the same survives-a-restart property `Termelix.RateLimiter` gets from being owned by
  `Termelix.EtsOwner` directly, reached the other way round because this tenant needs an `init/1`
  to warm from the DB.

  `sweep_expired/1` runs on a self-scheduled 60s timer (real wall-clock) and removes lapsed
  rows. It is pure garbage collection: `check/3` already treats a lapsed row as inactive and
  deletes it lazily, so a missed sweep costs memory, never correctness. The reads and writes are
  wrapped in `try/rescue` for the boot window before the table exists.

  ## `init/1` never touches the database

  `warm/1` runs a `Repo.all` over both tables, so it moved out of `init/1` into
  `handle_continue/2` — a blocking Repo call in `init/1` would wedge whichever supervisor starts
  this process on it, per the project's GenServer convention. The table is still created
  synchronously in `init/1` (that's local ETS, not I/O), so `get_ip/1` / `get_user/1` are safe
  to call before the warm finishes: a miss just returns `nil`, and `LoginProtection.check/3`
  already treats a cache miss as "not blocked" — the identical answer it gives a genuinely
  lapsed row. The one difference is transient: an IP or account that was actively blocked before
  a restart gets a brief unblocked window until the continue runs, which on a live node is
  scheduled the instant `init/1` returns, before this process handles anything else (writes go
  through `record_failure/3`, which sets the DB row AND the cache in lock-step, so once warm has
  run the two can never disagree). The durable truth was never at risk — only enforcement of it,
  for a window measured in one Repo round trip.
  """
  use GenServer
  require Logger

  alias Termelix.Repo
  alias Termelix.Schema.{IpBlock, UserLockout}

  @table :termelix_login_protection
  @sweep_interval_ms 60_000

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl true
  def init(_opts) do
    # `ensure_table/0` is local ETS, not I/O — it stays here so `get_ip/1` / `get_user/1` are
    # answerable (with a `nil` miss) the moment this process is registered. `warm/1` is a
    # `Repo.all`, so it waits for `handle_continue/2` — see the moduledoc's "`init/1` never
    # touches the database" section for why a miss during that window is safe.
    ensure_table()
    schedule_sweep()
    {:ok, %{}, {:continue, :warm}}
  end

  @impl true
  def handle_continue(:warm, state) do
    warm()
    {:noreply, state}
  end

  @doc """
  Create the ETS table if it does not exist yet, naming `Termelix.EtsOwner` as heir so the table
  survives a restart of this GenServer. Idempotent: the `ArgumentError` raised when the named
  table already exists means the owner or another caller beat us to it.
  """
  @spec ensure_table() :: :ok
  def ensure_table do
    :ets.new(
      @table,
      [:named_table, :public, :set, {:read_concurrency, true}] ++
        Termelix.EtsOwner.heir_opt()
    )

    :ok
  rescue
    ArgumentError -> :ok
  end

  # --- direct-ETS reads (used by LoginProtection.check/3, lock-free) ----------

  @doc "Active-block expiry (epoch ms) for `remote_ip`, or `nil` when the cache has no entry."
  @spec get_ip(String.t()) :: integer() | nil
  def get_ip(remote_ip), do: lookup({:ip, remote_ip})

  @doc "Lockout state for `username_lower`: `expires_at_ms`, `:manual`, or `nil`."
  @spec get_user(String.t()) :: integer() | :manual | nil
  def get_user(username_lower), do: lookup({:user, username_lower})

  defp lookup(key) do
    case :ets.lookup(@table, key) do
      [{^key, value}] -> value
      _ -> nil
    end
  rescue
    ArgumentError -> nil
  end

  # --- writes (used by record_failure / clear / admin ops) --------------------

  @doc "Cache an active IP block for `remote_ip` expiring at `expires_at_ms`."
  @spec put_ip(String.t(), integer()) :: :ok
  def put_ip(remote_ip, expires_at_ms), do: insert({:ip, remote_ip}, expires_at_ms)

  @doc "Cache an active user lockout for `username_lower` (`expires_at_ms` or `:manual`)."
  @spec put_user(String.t(), integer() | :manual) :: :ok
  def put_user(username_lower, expires), do: insert({:user, username_lower}, expires)

  defp insert(key, value) do
    ensure_table()
    :ets.insert(@table, {key, value})
    :ok
  end

  @doc "Drop the cached IP block for `remote_ip`."
  @spec delete_ip(String.t()) :: :ok
  def delete_ip(remote_ip), do: delete({:ip, remote_ip})

  @doc "Drop the cached user lockout for `username_lower`."
  @spec delete_user(String.t()) :: :ok
  def delete_user(username_lower), do: delete({:user, username_lower})

  defp delete(key) do
    ensure_table()
    :ets.delete(@table, key)
    :ok
  rescue
    ArgumentError -> :ok
  end

  # --- warm + sweep -----------------------------------------------------------

  @doc """
  Load the currently-active `ip_blocks` and `user_lockouts` rows into the cache. Called from
  `init/1`; safe to call again (it only inserts, never removes).
  """
  @spec warm(integer()) :: :ok
  def warm(now_ms \\ System.system_time(:millisecond)) do
    ensure_table()

    for %IpBlock{remoteIp: ip, expiresAt: exp} <- Repo.all(IpBlock) do
      case iso_to_ms(exp) do
        ms when is_integer(ms) and ms > now_ms -> put_ip(ip, ms)
        _ -> :ok
      end
    end

    for %UserLockout{usernameLower: ul, expiresAt: exp} <- Repo.all(UserLockout) do
      cond do
        is_nil(exp) -> put_user(ul, :manual)
        true -> maybe_put_user(ul, iso_to_ms(exp), now_ms)
      end
    end

    :ok
  rescue
    error ->
      Logger.warning("LoginProtection.Cache warm failed: #{Exception.message(error)}")
      :ok
  end

  defp maybe_put_user(ul, ms, now_ms) when is_integer(ms) and ms > now_ms, do: put_user(ul, ms)
  defp maybe_put_user(_ul, _ms, _now_ms), do: :ok

  @doc """
  Delete every cached row whose expiry has lapsed as of `now_ms`. `:manual` user rows never
  expire and are left untouched. Returns the number of rows removed.
  """
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(now_ms \\ System.system_time(:millisecond)) do
    ensure_table()
    # Only integer-expiry rows are candidates; `:manual` never lapses. A guard `value < now_ms`
    # over the 2-tuple rows deletes exactly the lapsed ones.
    spec = [{{:_, :"$1"}, [{:is_integer, :"$1"}, {:<, :"$1", now_ms}], [true]}]
    :ets.select_delete(@table, spec)
  rescue
    ArgumentError -> 0
  end

  @doc false
  @spec reset_all() :: :ok
  def reset_all do
    ensure_table()
    :ets.delete_all_objects(@table)
    :ok
  end

  @impl true
  def handle_info(:sweep, state) do
    sweep_expired()
    schedule_sweep()
    {:noreply, state}
  end

  # No ETS-TRANSFER clause: the heir is `Termelix.EtsOwner`, not this process (see the moduledoc),
  # so a crash hands the table to the owner and a restart's `ensure_table/0` simply finds it
  # present. This GenServer is never itself an heir, and so never receives the transfer.

  defp schedule_sweep, do: Process.send_after(self(), :sweep, @sweep_interval_ms)

  defp iso_to_ms(nil), do: nil

  defp iso_to_ms(iso) when is_binary(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _offset} -> DateTime.to_unix(dt, :millisecond)
      _ -> nil
    end
  end
end
