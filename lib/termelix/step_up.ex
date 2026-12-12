defmodule Termelix.StepUp do
  @moduledoc """
  Node-lived store for human step-up proofs (see `docs/notes/HUMAN_CONNECT_POLICY.md`).

  A **grace** says "this auth session proved presence for this host recently". `POST
  /users/step-up` writes it and `Termelix.ConnectPolicy.StepUp` reads it. The window is fixed
  from the grant (`Settings.human_step_up_grace_minutes/0`) and is not extended on use.

  An **open marker** says "this auth session opened the file manager on this host after the gate
  passed". SFTP data calls carry no session of their own, so the marker is what lets them run
  without a fresh step-up for the life of the browsing session. It has an idle window that each
  data call renews, like `Termelix.FileManagerSessions`.

  Both live in one ETS table owned by `Termelix.EtsOwner` and swept there, the same way as the
  web-approval grace. Nothing goes to the DB: a restart only means the user steps up again.

  Rows are `{{kind, user_id, auth_session_id, host_id}, expires_at_ms}` with `kind` in
  `:grace | :open`. Keyed on the auth session on purpose: a step-up on one device must not open
  the host for another session of the same account, which is what a stolen cookie is.
  """

  @table :termelix_step_up
  @open_idle_ms 30 * 60_000

  @type kind :: :grace | :open

  @doc "Create the ETS table if absent. Idempotent; called by `Termelix.EtsOwner.init/1`."
  @spec ensure_table() :: :ok
  def ensure_table do
    :ets.new(
      @table,
      [:named_table, :public, :set, {:read_concurrency, true}] ++ Termelix.EtsOwner.heir_opt()
    )

    :ok
  rescue
    ArgumentError -> :ok
  end

  @doc "Write a grace for `{user_id, auth_session_id, host_id}` lasting `ttl_ms`."
  @spec grant(String.t(), String.t() | nil, integer(), pos_integer(), integer()) :: :ok
  def grant(user_id, auth_session_id, host_id, ttl_ms, now \\ now_ms()) do
    put(:grace, user_id, auth_session_id, host_id, now + ttl_ms)
  end

  @doc "Whether a live grace covers `{user_id, auth_session_id, host_id}`."
  @spec has_grace?(String.t(), String.t() | nil, integer(), integer()) :: boolean()
  def has_grace?(user_id, auth_session_id, host_id, now \\ now_ms()),
    do: live?(:grace, user_id, auth_session_id, host_id, now)

  @doc "Record that this auth session opened the file manager on `host_id` (idle window starts now)."
  @spec mark_open(String.t(), String.t() | nil, integer(), integer()) :: :ok
  def mark_open(user_id, auth_session_id, host_id, now \\ now_ms()) do
    put(:open, user_id, auth_session_id, host_id, now + @open_idle_ms)
  end

  @doc "Whether a live open marker exists. A live marker is renewed (the idle window restarts)."
  @spec touch_open(String.t(), String.t() | nil, integer(), integer()) :: boolean()
  def touch_open(user_id, auth_session_id, host_id, now \\ now_ms()) do
    if live?(:open, user_id, auth_session_id, host_id, now) do
      mark_open(user_id, auth_session_id, host_id, now)
      true
    else
      false
    end
  end

  @doc "Drop every grace and open marker `user_id` holds. Returns how many rows went."
  @spec revoke_user(String.t()) :: non_neg_integer()
  def revoke_user(user_id) do
    ensure_table()
    :ets.select_delete(@table, [{{{:_, user_id, :_, :_}, :_}, [], [true]}])
  end

  @doc "Drop the graces and open markers of one auth session. A nil session id drops nothing."
  @spec revoke_session(String.t(), String.t() | nil) :: non_neg_integer()
  def revoke_session(_user_id, nil), do: 0

  def revoke_session(user_id, auth_session_id) do
    ensure_table()
    :ets.select_delete(@table, [{{{:_, user_id, auth_session_id, :_}, :_}, [], [true]}])
  end

  @doc "Remove expired rows. Driven every 60s by `Termelix.EtsOwner`."
  @spec sweep_expired(integer()) :: non_neg_integer()
  def sweep_expired(now \\ now_ms()) do
    ensure_table()
    :ets.select_delete(@table, [{{:_, :"$1"}, [{:"=<", :"$1", now}], [true]}])
  end

  @doc false
  @spec reset_all() :: :ok
  def reset_all do
    ensure_table()
    :ets.delete_all_objects(@table)
    :ok
  end

  @doc "The clock the store uses, in milliseconds. Monotonic, so wall-clock jumps cannot extend a grace."
  @spec now_ms() :: integer()
  def now_ms, do: System.monotonic_time(:millisecond)

  defp put(kind, user_id, auth_session_id, host_id, expires_at) do
    ensure_table()
    :ets.insert(@table, {{kind, user_id, auth_session_id, host_id}, expires_at})
    :ok
  end

  defp live?(kind, user_id, auth_session_id, host_id, now) do
    ensure_table()

    case :ets.lookup(@table, {kind, user_id, auth_session_id, host_id}) do
      [{_key, expires_at}] -> expires_at > now
      [] -> false
    end
  end
end
