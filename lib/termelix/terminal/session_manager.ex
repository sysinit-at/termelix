defmodule Termelix.Terminal.SessionManager do
  @moduledoc """
  Creates, looks up, and lists persistent terminal sessions (Registry + DynamicSupervisor).

  ## Why the registry *value* carries state

  Every list used to be an unfiltered `Registry.select/2` over the whole node followed by an
  `Enum.filter` in the caller, and the cap check then issued one blocking `Session.info/1` per
  session of that user. That is the Node answer to a question BEAM already answers: a match
  spec runs inside the registry and returns only the rows that match, and `update_value/3`
  keeps the fields a reader needs out of the owning process entirely. `Termelix.Tunnels`
  already did it this way — the codebase contained both answers to the same question.

  Concretely it matters because both are on the connect path: with ten sessions open, listing
  cost ten `GenServer.call`s, and any one of them stuck in an SSH handshake made the *whole*
  connect wait on it.

  So `last_detached_at` lives in the value, written by `Termelix.Terminal.Session` on attach
  and detach, and the cap reads it without talking to anyone.

  ## The cap refuses

  It used to evict: at ten sessions the oldest detached one was stopped to make room. That
  quietly destroyed whatever it was running, and the user was never told — the new session
  simply opened. A refusal is the honest answer, it self-heals (detached sessions expire on
  the usual timer), and since P4 the remote tmux session outlives the refusal anyway, so
  nothing is lost by declining to create an eleventh attachment.

  ## A refusal that says so

  Two different caps refuse here and they are not the same fact: `:session_limit` is THIS
  ACCOUNT holding ten sessions, `:max_children` is the NODE at the 200 the
  `Termelix.Terminal.SessionSupervisor` allows (application.ex). One is fixed by the user
  closing a tab, the other only by the operator. Both used to leave through the same
  `{:error, reason}` and neither was recorded anywhere, so a node sitting at its bound looked
  exactly like a node with a bug. Both refusals here now emit `[:termelix, :overload]` and log,
  and the atoms stay distinct so the socket can word the refusal for the right audience.

  "Both refusals here", not every cap in the node: the only other emitter is
  `Termelix.SSH.Pool` when the connection pool is full. The tunnel, tmux-watcher, control-mode
  and reachability supervisors have caps of their own and are still silent when they fire, so
  an absent `[:termelix, :overload]` is not evidence that nothing was refused.

  ## Creation is serialized, everything else isn't

  `create/4` reads the cap here and only registers the new session inside `Session.init/1`,
  after `DynamicSupervisor.start_child/2` returns — reading the count and reserving a slot are
  two different moments. A burst of concurrent connects from one user could all read the same
  under-cap count before any of them registered, and all pass. `Termelix.Terminal.SessionGate`
  closes that window by serializing the check-then-start through one process; every other
  operation here (`lookup/2`, `list_user_sessions/1`, `stop_user_sessions/1`) still reads the
  Registry directly and is unaffected by it.
  """

  require Logger

  alias Termelix.Terminal.{Session, SessionGate}

  @registry Termelix.Terminal.Registry
  @max_sessions_per_user 10
  # Margin above Session's own @stop_timeout_ms (5 s) — the worst case a single session's
  # `stop/1` takes before its :kill fallback lands — plus room for scheduler overhead.
  @stop_all_timeout_ms 6_000

  @doc "Sessions one user may hold at once."
  @spec max_sessions_per_user() :: pos_integer()
  def max_sessions_per_user, do: @max_sessions_per_user

  @doc """
  Create a session for a user/host. `{:ok, session_id, pid}`, or `{:error, :session_limit}`
  when the user is already at `max_sessions_per_user/0`.

  Delegates to `Termelix.Terminal.SessionGate`, which serializes the cap check and the start
  that follows it — see the moduledoc.
  """
  @spec create(String.t(), integer(), String.t(), map(), keyword()) ::
          {:ok, String.t(), pid()} | {:error, term()}
  def create(user_id, host_id, host_name, conn_opts, opts \\ []) do
    SessionGate.create(user_id, host_id, host_name, conn_opts, opts)
  end

  @doc "Look up a session pid by id, verifying ownership. Returns pid or nil."
  @spec lookup(String.t(), String.t()) :: pid() | nil
  def lookup(session_id, user_id) do
    case Registry.lookup(@registry, session_id) do
      [{pid, %{user_id: ^user_id}}] -> pid
      _ -> nil
    end
  end

  @doc """
  Like `lookup/2`, with the session's registry value: `{pid, meta}` or nil. `meta` carries
  `:host_id` and `:auth_session_id` (the `sessions` row that opened it, or nil).
  """
  @spec lookup_meta(String.t(), String.t()) :: {pid(), map()} | nil
  def lookup_meta(session_id, user_id) do
    case Registry.lookup(@registry, session_id) do
      [{pid, %{user_id: ^user_id} = meta}] -> {pid, meta}
      _ -> nil
    end
  end

  @doc """
  All live sessions of a user as `{session_id, pid, meta}` tuples.

  The `user_id` guard runs inside the registry, so a node hosting many users' sessions does
  not copy all of them into this process to throw most away.
  """
  @spec list_user_sessions(String.t()) :: [{String.t(), pid(), map()}]
  def list_user_sessions(user_id) do
    Registry.select(@registry, [
      {{:"$1", :"$2", :"$3"}, [{:==, {:map_get, :user_id, :"$3"}, user_id}],
       [{{:"$1", :"$2", :"$3"}}]}
    ])
  end

  @doc "Destroy a session by id (ownership-checked)."
  @spec destroy(String.t(), String.t()) :: :ok
  def destroy(session_id, user_id) do
    case lookup(session_id, user_id) do
      nil -> :ok
      pid -> Session.stop(pid)
    end
  end

  @doc """
  Stop every terminal session belonging to `user_id`, returning how many were stopped.

  This is the data-plane half of revocation. Deleting a user, or revoking their access, used
  to leave their live sessions running: the token was dead, so nothing *new* could be opened
  — while the shell they already had stayed connected to the host indefinitely, because
  authorization was only ever checked when a session was created.
  """
  @spec stop_user_sessions(String.t()) :: non_neg_integer()
  def stop_user_sessions(user_id) do
    sessions = list_user_sessions(user_id)

    # `Session.stop/1` can spend up to its own @stop_timeout_ms (5 s) on a wedged session
    # before its :kill fallback lands. Stopping sequentially costs one of those per session;
    # concurrently it costs one, total, regardless of how many the user has open — the same
    # reasoning as `Termelix.SSH.Pool.close_user_conns/1`.
    if sessions != [] do
      sessions
      |> Task.async_stream(
        fn {_id, pid, _meta} -> Session.stop(pid) end,
        max_concurrency: length(sessions),
        timeout: @stop_all_timeout_ms,
        on_timeout: :kill_task
      )
      |> Stream.run()

      Logger.info("revocation: stopped #{length(sessions)} terminal session(s) for #{user_id}")
    end

    length(sessions)
  end

  @doc """
  Stop the terminal sessions belonging to `user_id` that were opened by ONE auth session
  (`auth_session_id`, a `sessions` row id), returning how many were stopped.

  This is the data-plane half of *single-session* revocation (`Termelix.Revocation.revoke_session/2`),
  distinct from `stop_user_sessions/1` above: revoking one of several sessions a user holds
  ("log out this device") must not touch a shell another, still-valid session opened. `nil` is
  refused rather than matched — a terminal session created before this field existed (or from a
  caller with no auth session id, e.g. a test) also carries `auth_session_id: nil`, and a
  `nil` argument here must never mass-match every one of them.
  """
  @spec stop_auth_session(String.t(), String.t() | nil) :: non_neg_integer()
  def stop_auth_session(_user_id, nil), do: 0

  def stop_auth_session(user_id, auth_session_id) do
    sessions =
      user_id
      |> list_user_sessions()
      |> Enum.filter(fn {_id, _pid, meta} -> meta.auth_session_id == auth_session_id end)

    Enum.each(sessions, fn {_id, pid, _meta} -> Session.stop(pid) end)

    if sessions != [] do
      Logger.info(
        "revocation: stopped #{length(sessions)} terminal session(s) for #{user_id} " <>
          "(auth session #{auth_session_id})"
      )
    end

    length(sessions)
  end
end
