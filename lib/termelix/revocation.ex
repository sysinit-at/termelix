defmodule Termelix.Revocation do
  @moduledoc """
  Makes losing access mean losing the connections it bought.

  Authorization was only ever checked when a session or tunnel was *created*. Deleting a user,
  or revoking every one of their auth sessions, deleted rows in `sessions` — so nothing new
  could be opened — and left everything already open running: a shell on a production host,
  and forwarded ports, belonging to an account that no longer exists. A tunnel in particular
  is a listening socket on this node that anyone who can reach it may use, with no further
  authentication of its own.

  This module closes that gap. The rule is that the data plane follows the control plane: when
  the last auth session is gone, so is everything the account holds (`revoke_user/2`), and when
  one auth session is gone, so are the connections that one opened (`revoke_session/2`). "Log
  out my other devices" uses the second for each device it signs out, so the terminal the user
  is typing into stays.

  Broadcast on `Phoenix.PubSub` as well as acted on directly, so a subsystem added later
  subscribes instead of being wired into every call site — and so an operator watching the
  topic can see revocations happen.
  """

  require Logger

  alias Termelix.AccessTickets
  alias Termelix.AgentHooks.Tokens, as: HookTokens
  alias Termelix.AgentInbox
  alias Termelix.ApiKeys
  alias Termelix.Metrics.Reachability
  alias Termelix.PromptQueue
  alias Termelix.SSH.Pool
  alias Termelix.Terminal.SessionManager
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Watcher
  alias Termelix.Tunnels
  alias Termelix.StepUp
  alias Termelix.WebApproval

  @topic "revocation"

  # How many times to attempt the web-approval teardown before giving up on it. See
  # `web_approvals/2` for why retrying is safe here and nowhere else in this module.
  @revoke_attempts 3

  @doc """
  PubSub topic carrying `{:revoked, user_id, reason}` for a whole account and
  `{:session_revoked, user_id, auth_session_id}` for one auth session.
  """
  @spec topic() :: String.t()
  def topic, do: @topic

  @doc """
  Tear down everything `user_id` holds on this node, returning what was stopped.

  Idempotent, and safe to call for a user who holds nothing.
  """
  @spec revoke_user(String.t(), atom()) :: %{
          sessions: non_neg_integer(),
          tunnels: non_neg_integer(),
          pooled: non_neg_integer(),
          watchers: non_neg_integer(),
          probers: non_neg_integer(),
          inboxes: non_neg_integer(),
          queues: non_neg_integer(),
          keys: non_neg_integer(),
          tickets: non_neg_integer(),
          hook_tokens: non_neg_integer(),
          hook_state: non_neg_integer(),
          # `:error` when the teardown could not be performed — see `web_approvals/1`.
          web_approvals: non_neg_integer() | :error,
          step_ups: non_neg_integer()
        }
  def revoke_user(user_id, reason \\ :revoked) when is_binary(user_id) do
    Phoenix.PubSub.broadcast(Termelix.PubSub, @topic, {:revoked, user_id, reason})

    stopped = %{
      sessions: SessionManager.stop_user_sessions(user_id),
      tunnels: Tunnels.stop_user_tunnels(user_id),
      # Sessions and tunnels are the connections a user can SEE. The pool is the one they
      # cannot: an authenticated connection kept warm for the next sftp listing or tmux probe,
      # held 60s past its last use and indefinitely while a channel is open. Stopping the
      # visible two and leaving this behind is the difference between revocation and the
      # appearance of it.
      pooled: Pool.close_user_conns(user_id),
      # And the watchers. Least visible of the four and the easiest to forget, because a
      # watcher is not something the user opened — it is something the server started on
      # their behalf, holding their credentials and dialing their host on a timer. It also
      # deliberately does not idle out while a pane awaits input, so left alone it would
      # poll a revoked user's machine forever.
      watchers: Watcher.stop_user_watchers(user_id),
      # And the reachability prober, which has the watcher's problem in a sharper form: it
      # holds DURABLE interest whenever the account has an enabled host_offline rule, so it
      # never idle-stops on its own. Left running it would keep opening TCP connections to a
      # revoked account's fleet on a 30-second timer, indefinitely.
      probers: if(Reachability.stop(user_id), do: 1, else: 0),
      # And the awaiting-input inbox consumer. Like the watcher and prober it is something the
      # server started on the user's behalf — it dials their hosts to capture prompts and keeps
      # their watchers warm — so a revoked account's consumer must not keep running.
      inboxes: if(AgentInbox.Consumer.stop(user_id), do: 1, else: 0),
      # And the deliver-on-idle prompt queue. Like the inbox consumer it is server-started on the
      # user's behalf — it keeps their watchers warm and holds their key structs in memory to
      # re-authorize at flush — so a revoked account's queue must not keep running. Any items it
      # still held would be dropped at their next flush by the re-authorization anyway, but the
      # process itself must go now.
      queues: PromptQueue.stop_user_queues(user_id),
      # And the API keys — the surface that would have made every other one pointless. A key
      # is long-lived by design and carries no session, so stopping a user's terminals,
      # tunnels, pooled connections and watchers left the one credential that can re-open all
      # of it still working. Deactivated, not deleted: the row is the audit trail's link
      # between an action and the credential that took it.
      keys: ApiKeys.deactivate_all_for_user(user_id),
      # And the access tickets — a ticket is a credential a holder can redeem into a working agent
      # key at any time, so a revoked user's tickets must go with their keys. Three surfaces: the
      # tickets this user OWNS (the authority the ticket acts as), the tickets they minted on a host
      # of somebody else, and the tickets minted from THIS user's break-glass activations — the last
      # two are owned by the host owner, so the owner sweep alone would miss them. All three
      # cascade-deactivate the derived keys they minted, which is what makes a queued prompt held
      # under one of those keys drop at flush.
      tickets:
        AccessTickets.deactivate_all_for_owner(user_id) +
          AccessTickets.deactivate_all_minted_by(user_id) +
          AccessTickets.revoke_for_requester(user_id),
      # And the agent-hook tokens — the same reasoning as API keys, one rung narrower. Each is a
      # long-lived per-pane credential a hook feed presents to WRITE ground truth; left active, a
      # revoked account's hooks would keep injecting pane state. Deactivated, not deleted, for the
      # same audit reason.
      hook_tokens: HookTokens.deactivate_all_for_user(user_id),
      # And the ground truth those tokens wrote. It lives in ETS, not the DB, so nothing else
      # sweeps it on account teardown; a stale `:working` left behind would keep masking the
      # heuristic for a pane whose owner is gone.
      hook_state: HookState.delete_user(user_id),
      # And Feature #4's pending approvals + grace. Waking each blocked `wait_approval` first (a
      # `:revoked` resolve on the per-approval topic) matters: a held HTTP long-poll is exactly the
      # kind of survivor revocation exists to end. Grace must go too, or a revoked account's next
      # redeemed key would inherit a live grace it never earned.
      web_approvals: web_approvals(user_id),
      # And the human step-up graces (connect policy). A revoked account's grace must not
      # outlive it, or a session restored inside the window would skip the step-up.
      step_ups: StepUp.revoke_user(user_id)
    }

    # Emitted on every sweep, including the empty ones: "revocation ran and found nothing" is
    # the observation that distinguishes a working revocation from one that was never called.
    #
    # Measurements are NUMBERS by telemetry's contract — a reporter that sums, averages or
    # last_values them breaks on an atom, and `:error` is an atom. So a failed web-approval
    # teardown is omitted from the measurements entirely and flagged in the metadata: an absent
    # key cannot be misread as zero, which is the whole reason it stopped being a count.
    failed_web_approvals? = stopped.web_approvals == :error

    measurements =
      if failed_web_approvals?,
        do: Map.delete(stopped, :web_approvals),
        else: stopped

    :telemetry.execute([:termelix, :revocation, :swept], Map.put(measurements, :count, 1), %{
      user_id: user_id,
      reason: reason,
      web_approvals_failed: failed_web_approvals?
    })

    # A failure is always worth the log line, and `:error` is not a count: it compared greater than
    # zero only because atoms sort above integers, which is a log gate for a security failure
    # resting on term ordering. Both conditions are now said out loud.
    if failed_web_approvals? or Enum.any?(Map.values(stopped), &(is_integer(&1) and &1 > 0)) do
      Logger.info(
        "revocation (#{reason}) for #{user_id}: #{stopped.sessions} session(s), " <>
          "#{stopped.tunnels} tunnel(s), #{stopped.pooled} pooled connection(s), " <>
          "#{stopped.watchers} watcher(s), #{stopped.probers} prober(s), " <>
          "#{stopped.inboxes} inbox(es), #{stopped.queues} prompt queue(s), " <>
          "#{stopped.keys} api key(s), #{stopped.tickets} ticket(s), " <>
          "#{stopped.hook_tokens} hook token(s), #{stopped.hook_state} hook state(s), " <>
          "#{stopped.web_approvals} web approval(s), #{stopped.step_ups} step-up grace(s)"
      )
    end

    stopped
  end

  @doc """
  Tear down the connections ONE auth session (`sessions` row) opened, sparing the rest of the
  account's connections.

  The narrower sibling of `revoke_user/2`. Revoking a single session — "log out this device",
  `DELETE /users/sessions/:sessionId` — must leave a still-valid session's shells and tunnels
  running, so this cannot simply call `revoke_user/2`: the pool, watchers, prober, inbox,
  queue, API keys, and web approvals swept there are all keyed on `user_id` alone with no
  notion of which auth session opened them. Terminal sessions and tunnels are the two surfaces
  that DO carry it (the WebSocket upgrade and the tunnel connect request both thread the
  authorizing session id into the Registry value — see
  `Termelix.Terminal.SessionManager.stop_auth_session/2` and `Termelix.Tunnels.stop_auth_session/2`),
  so those are what this sweeps. The terminal WebSockets and event streams of the session end
  themselves on the broadcast. Idempotent, and safe to call for a session that opened nothing
  (or for `auth_session_id: nil`, which both stop functions refuse to mass-match).

  Delete the `sessions` row first. A terminal WebSocket checks the row before it opens a
  connection, so nothing new starts once this has run.
  """
  @spec revoke_session(String.t(), String.t() | nil) :: %{
          sessions: non_neg_integer(),
          tunnels: non_neg_integer(),
          step_ups: non_neg_integer()
        }
  def revoke_session(user_id, auth_session_id) when is_binary(user_id) do
    if is_binary(auth_session_id) do
      Phoenix.PubSub.broadcast(
        Termelix.PubSub,
        @topic,
        {:session_revoked, user_id, auth_session_id}
      )
    end

    stopped = %{
      sessions: SessionManager.stop_auth_session(user_id, auth_session_id),
      tunnels: Tunnels.stop_auth_session(user_id, auth_session_id),
      # Step-up graces are keyed on the auth session, so this session's go with it.
      step_ups: StepUp.revoke_session(user_id, auth_session_id)
    }

    :telemetry.execute(
      [:termelix, :revocation, :session_swept],
      Map.put(stopped, :count, 1),
      %{user_id: user_id, auth_session_id: auth_session_id}
    )

    if Enum.any?(Map.values(stopped), &(&1 > 0)) do
      Logger.info(
        "revocation (session #{auth_session_id}) for #{user_id}: " <>
          "#{stopped.sessions} terminal session(s), #{stopped.tunnels} tunnel(s)"
      )
    end

    stopped
  end

  # Pending records + grace entries, in one number for the summary. `WebApproval.revoke_user/1`
  # broadcasts the waiter wake-ups before it deletes.
  #
  # Retried, because reporting the failure accurately is not the same as handling it. Every other
  # teardown above either succeeds or raises; this one can come back "the writer was busy" and
  # leave a revoked user's grace alive for its full TTL — nothing sweeps it early, so there is no
  # self-healing to wait for. Retrying is safe precisely BECAUSE the teardown is idempotent: it
  # deletes what it finds, so a second run either finishes the job or confirms it was already done.
  # That is what separates it from `approve/4`, where a retry after an indeterminate result could
  # grant access twice.
  #
  # Immediately, with no backoff: the failure modes are a 5s call timeout or a dead writer, and a
  # sleep here would hold up a security teardown to wait for a process that either has capacity now
  # or does not.
  defp web_approvals(user_id, attempt \\ 1) do
    case WebApproval.revoke_user(user_id) do
      %{pending_approvals: pending, grace_entries: grace} ->
        pending + grace

      {:error, reason} when attempt < @revoke_attempts ->
        Logger.warning(
          "revocation: web approval teardown for #{user_id} failed " <>
            "(attempt #{attempt}/#{@revoke_attempts}, #{inspect(reason)}), retrying"
        )

        web_approvals(user_id, attempt + 1)

      {:error, reason} ->
        # `:error` rather than a number, deliberately. A failed teardown that reported `0` was
        # indistinguishable from "there was nothing to revoke" — which is how a revoked user keeps
        # a live approval and nobody finds out. The summary line shows it, and anything reading the
        # map can tell the difference.
        Logger.error(
          "revocation: web approvals NOT cleared for #{user_id} after #{@revoke_attempts} " <>
            "attempts: #{inspect(reason)} — this user may retain grace until it expires"
        )

        :error
    end
  end
end
