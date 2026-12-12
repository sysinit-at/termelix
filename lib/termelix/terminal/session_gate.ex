defmodule Termelix.Terminal.SessionGate do
  @moduledoc """
  Serializes the per-user session-cap check and the `DynamicSupervisor.start_child/2` that
  follows it — closing the TOCTOU window `Termelix.Terminal.SessionManager.create/4` used to
  leave open.

  The cap check reads the user's session count from the Registry, and the reservation only
  happens inside the new session's `init/1` (`Registry.register/3`), once
  `DynamicSupervisor.start_child/2` has actually started it. Those are two separate moments —
  a burst of concurrent connects from one user could each read the same under-cap count
  before any of them registered, and all pass: exceeding
  `SessionManager.max_sessions_per_user/0` and eating into the node-wide `max_children` bound
  along with it.

  A `GenServer`'s mailbox is a natural serialization point: every `create/4` reaches this one
  process's mailbox, so by the time the next request's cap check runs, the previous request's
  `start_child/2` call — and with it `Session.init/1`'s `Registry.register/3`, or its failure
  — has already completed. There is no window left for a concurrent request to land in.

  `Session.init/1` never blocks on the network (the SSH handshake runs in its own
  `handle_continue/2`, per the architecture rule), so serializing admission here does not
  serialize connects — only the cheap check-and-register that used to race.

  Only creation goes through this process. `lookup/2`, `list_user_sessions/1`, and
  `stop_user_sessions/1` still read the Registry directly and are unaffected.
  """

  use GenServer

  require Logger

  alias Termelix.Terminal.{Session, SessionManager}
  alias Termelix.Id

  # Bounded rather than :infinity: this process serializes EVERY user's session creation, so a
  # caller that never got a reply would wedge every other user's connect behind it. Comfortably
  # above `DynamicSupervisor.start_child/2`'s own default 5 s call timeout.
  @call_timeout 10_000

  def start_link(_opts), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)

  @doc "What `Termelix.Terminal.SessionManager.create/4` delegates to — see its moduledoc."
  @spec create(String.t(), integer(), String.t(), map(), keyword()) ::
          {:ok, String.t(), pid()} | {:error, term()}
  def create(user_id, host_id, host_name, conn_opts, opts \\ []) do
    GenServer.call(
      __MODULE__,
      {:create, user_id, host_id, host_name, conn_opts, opts},
      @call_timeout
    )
  end

  @impl true
  def init(:ok), do: {:ok, :no_state}

  @impl true
  def handle_call({:create, user_id, host_id, host_name, conn_opts, opts}, _from, state) do
    {:reply, do_create(user_id, host_id, host_name, conn_opts, opts), state}
  end

  defp do_create(user_id, host_id, host_name, conn_opts, opts) do
    with :ok <- check_user_cap(user_id) do
      id = Id.generate()

      spec =
        {Session,
         %{
           id: id,
           user_id: user_id,
           host_id: host_id,
           host_name: host_name,
           conn_opts: conn_opts,
           # Recording, when the caller asked for it. Carried here rather than inside
           # `conn_opts` because `conn_opts` is what goes to `:ssh` — putting a DEK-derived key
           # in it would mean a transcript key travelling through every connection builder and
           # into the pool key.
           record: Keyword.get(opts, :record),
           # The `sessions` row that authorized the WebSocket this session was opened from
           # (`nil` when the caller has none — see `TermelixWeb.TerminalSocket`'s state
           # default). Lives in the Registry value (`Session.init/1`) so
           # `SessionManager.stop_auth_session/2` can find and stop exactly the sessions ONE
           # auth session opened, without a call into any of them.
           auth_session_id: Keyword.get(opts, :auth_session_id)
         }}

      case DynamicSupervisor.start_child(Termelix.Terminal.SessionSupervisor, spec) do
        {:ok, pid} -> {:ok, id, pid}
        {:error, {reason, _child}} -> {:error, note_start_failure(reason, user_id)}
        {:error, reason} -> {:error, note_start_failure(reason, user_id)}
      end
    end
  end

  # Read from the registry values — no call into any session, so one session stuck in an SSH
  # handshake cannot delay another user's connect.
  defp check_user_cap(user_id) do
    limit = SessionManager.max_sessions_per_user()

    if length(SessionManager.list_user_sessions(user_id)) >= limit do
      overload(:user, limit, user_id)
      {:error, :session_limit}
    else
      :ok
    end
  end

  # `:max_children` is the supervisor's own word for "the node is full"; it is reported and then
  # handed back UNCHANGED, because `:session_limit` (per-user) and `:max_children` (node-wide)
  # are what let the socket tell a user "close a tab" apart from "ask your operator". Anything
  # else is an ordinary start failure and is not an overload — reporting those too would make the
  # event useless for the one question it exists to answer.
  defp note_start_failure(:max_children, user_id) do
    overload(:node, nil, user_id)
    :max_children
  end

  defp note_start_failure(reason, _user_id), do: reason

  # A cap that fires without a trace is indistinguishable from a bug: the user gets a refusal and
  # the operator sees nothing at all, so "we are at capacity" and "something is broken" look the
  # same from both ends. `[:termelix, :overload]` is the one event both refusals here and
  # `Termelix.SSH.Pool`'s report on, so a dashboard can ask "is this node refusing work?"
  # without knowing which of them did it.
  #
  # Ids only. This metadata is fanned out to every attached handler and lands in log lines, so
  # nothing from `conn_opts` — host, credentials, the recording key — may travel with it.
  # `limit` is nil for the node-wide bound: it is configured in application.ex and a copy of the
  # number here would be a second source of truth that silently drifts.
  defp overload(scope, limit, user_id) do
    :telemetry.execute([:termelix, :overload], %{count: 1}, %{
      resource: :terminal_session,
      scope: scope,
      limit: limit,
      user_id: user_id
    })

    Logger.warning(
      "overload: refusing a terminal session (#{scope} cap#{limit_note(limit)}) for #{user_id}"
    )
  end

  defp limit_note(nil), do: ""
  defp limit_note(limit), do: " of #{limit}"
end
