defmodule Termelix.AgentHooks do
  @moduledoc """
  Ingest ground-truth lifecycle events from an agent CLI's own hooks.

  The heuristic classifier (`Termelix.Tmux.Activity`) reads a pane from the outside and cannot
  tell an agent mid-task from one done-and-waiting — both are a live process burning no CPU. The
  agent's hooks fire ON the lifecycle transitions, so they know. This module takes one such
  event, decides what it means, records it as ground truth, and nudges the watcher to republish
  — WITHOUT re-polling the host, because a hook is more authoritative than anything an SSH
  overview could tell us.

  ## The pipeline

    1. `Termelix.AgentHooks.Normalizer` turns the raw payload into an agent-agnostic event (or
       `:ignore`). Dispatch is on the authenticated token's `agent_kind`, never the payload.
    2. The `reduce/3` reducer folds it against the pane's stored state — dropping stragglers and
       holding a just-ended turn against a late tool event (the done-holdoff). Pure, so it is
       arguable in a test with an injected clock.
    3. `Termelix.Tmux.HookState` stores the result.
    4. `Termelix.Tmux.Watcher.hook_event/4` reclassifies just that pane from cache and publishes
       on change — no SSH.
    5. An `:awaiting_approval` additionally creates a durable inbox item directly, with the
       hook's own prompt and options.

  ## Why no SSH on a hook

  This is the central efficiency decision. A hook is ground truth about what a pane is doing; an
  SSH overview taken in response could only be less current and would cost a round trip per
  event on the hottest path in the system. So a hook merges into the cached snapshot and
  republishes on change, and re-polling stays the watcher's own timer's job.
  """

  require Logger

  alias Termelix.AgentHooks.Normalizer
  alias Termelix.AgentHooks.Tokens
  alias Termelix.AgentInbox
  alias Termelix.Audit
  alias Termelix.Tmux.HookState
  alias Termelix.Tmux.Watcher

  # A late `PostToolUse` (:working) can arrive AFTER a `Stop` (:ready) because agent CLIs run
  # hooks in parallel. Within this window a plain :working does NOT un-finish a :ready; only a
  # genuine new turn may.
  @holdoff_ms 3_000

  @doc """
  Whether the hook ingestion endpoint is live for this instance (default off).

  A kill switch: off, the controller refuses every event, so a misbehaving fleet of hooks can be
  cut off without a redeploy. Two-tier, like `Termelix.Tmux.ControlMode.enabled?/0` — an app-env
  override wins, else the `agent_hooks_enabled` setting.
  """
  @spec enabled?() :: boolean()
  def enabled? do
    case Application.get_env(:termelix, :agent_hooks_enabled) do
      value when value in [true, "true"] -> true
      value when value in [false, "false"] -> false
      _ -> Termelix.Settings.get_value("agent_hooks_enabled") == "true"
    end
  rescue
    _error -> false
  end

  @doc """
  Ingest one event for the authenticated pane binding.

  `auth` is `Termelix.AgentHooks.Tokens.auth/0` — the `(user, host, pane, agent_kind, …)` the
  token was minted for. The payload's own `paneId` never overrides it: the caller reconciles a
  disagreement in favour of the binding before this runs.
  """
  @spec ingest(Tokens.auth(), map()) :: :ok | {:error, term()}
  def ingest(auth, payload) do
    case Normalizer.normalize(auth.agent_kind, payload) do
      :ignore -> :ok
      {:ok, normalized} -> apply_normalized(auth, normalized)
    end
  end

  # SessionEnd: the CLI is exiting. Tear the pane's ground truth down and revoke its token, then
  # nudge any RUNNING watcher so subscribers see the pane fall back to the heuristic. Deliberately
  # does NOT `ensure_started/2` — the agent is gone, so spinning up a watcher (and its SSH poll)
  # for a dead session would be exactly backwards; if nobody is watching, there is nothing to tell.
  defp apply_normalized(auth, %{phase: :session_end}) do
    HookState.delete(auth.user_id, auth.host_id, auth.pane_id)
    Tokens.revoke_for_pane(auth.user_id, auth.host_id, auth.pane_id)
    Watcher.hook_event(auth.user_id, auth.host_id, auth.pane_id, nil)
    :ok
  end

  defp apply_normalized(auth, normalized) do
    now = System.monotonic_time(:millisecond)
    stored = fetch(auth, now)

    case reduce(stored, normalized, now) do
      :drop ->
        :ok

      {:ok, entry} ->
        HookState.put(auth.user_id, auth.host_id, auth.pane_id, entry)
        Watcher.ensure_started(auth.user_id, auth.host_id)
        Watcher.hook_event(auth.user_id, auth.host_id, auth.pane_id, entry)
        maybe_inbox(auth, entry)
        :ok
    end
  end

  defp fetch(auth, now) do
    case HookState.get(auth.user_id, auth.host_id, auth.pane_id, now) do
      {:ok, entry} -> entry
      :miss -> nil
    end
  end

  @doc """
  The ordering + done-holdoff reducer. Pure: `(stored_entry | nil, normalized, now_ms)` in, a
  new `Termelix.Tmux.HookState.entry` or `:drop` out. `now_ms` is injectable so a test can place
  events inside or outside the holdoff without sleeping.

  Rules, in order:

    * a genuine `new_turn?` always wins — a fresh user prompt resets the lifecycle, even over a
      held `:ready`;
    * a straggler (a seq no newer than what we hold) is dropped — agent CLIs fire hooks in
      parallel and a slow one can arrive late;
    * within `#{@holdoff_ms}ms` of a `:ready`, a plain `:working` is dropped — a late tool event
      must not un-finish a turn that just ended;
    * otherwise the incoming event becomes the new entry.
  """
  @spec reduce(HookState.entry() | nil, Normalizer.normalized(), integer()) ::
          {:ok, HookState.entry()} | :drop
  def reduce(nil, normalized, now_ms), do: {:ok, build_entry(normalized, nil, now_ms)}

  def reduce(stored, normalized, now_ms) do
    cond do
      normalized.new_turn? -> {:ok, build_entry(normalized, stored, now_ms)}
      stale_seq?(stored, normalized) -> :drop
      holding_ready?(stored, normalized, now_ms) -> :drop
      true -> {:ok, build_entry(normalized, stored, now_ms)}
    end
  end

  # An event whose seq is not strictly newer than the stored one is a duplicate or a straggler.
  # Only enforced when BOTH carry a seq — an agent that omits it forgoes ordering protection and
  # relies on the holdoff alone.
  defp stale_seq?(%{seq: stored}, %{seq: incoming})
       when is_integer(stored) and is_integer(incoming),
       do: incoming <= stored

  defp stale_seq?(_stored, _normalized), do: false

  # A plain :working landing within the holdoff of a :ready is the parallel-hooks race: a late
  # PostToolUse behind the Stop. `new_turn?` is handled before this, so a working here is never a
  # fresh turn.
  defp holding_ready?(%{phase: :ready, received_at: at}, %{phase: :working}, now_ms),
    do: now_ms - at <= @holdoff_ms

  defp holding_ready?(_stored, _normalized, _now_ms), do: false

  defp build_entry(normalized, stored, now_ms) do
    %{
      phase: normalized.phase,
      tool: normalized.tool,
      prompt: normalized.prompt,
      options: normalized.options,
      # Carry the last-known session id / seq forward when this event omits them.
      session_id: normalized.session_id || carry(stored, :session_id),
      interrupted: normalized.interrupted,
      seq: normalized.seq || carry(stored, :seq),
      received_at: now_ms
    }
  end

  defp carry(nil, _key), do: nil
  defp carry(stored, key), do: Map.get(stored, key)

  # --- inbox + audit ----------------------------------------------------------

  # An approval is the one phase that produces an inbox item, and it is created directly from the
  # hook — no screen recapture, no guesswork about which redraw is the dialog. `:working`,
  # `:ready` and `:crashed` create nothing.
  defp maybe_inbox(auth, %{phase: :awaiting_approval} = entry) do
    AgentInbox.observe_awaiting(auth.user_id, auth.host_id, auth.pane_id, %{
      prompt_text: entry.prompt,
      options: entry.options,
      session_name: auth.session_name
    })

    audit_inbox(auth)
    :ok
  rescue
    error ->
      Logger.warning("agent hook inbox create failed: #{Exception.message(error)}")
      :ok
  end

  defp maybe_inbox(_auth, _entry), do: :ok

  # Attribute hook-driven creation to the token, parallel to the API key's `key:<prefix>` actor.
  defp audit_inbox(auth) do
    Audit.log(
      %{id: auth.user_id, username: "hook:" <> auth.token_prefix},
      "agent_inbox_create",
      "host",
      %{
        resource_id: to_string(auth.host_id),
        resource_name: auth.pane_id,
        details: Jason.encode!(%{source: "hook", agentKind: auth.agent_kind})
      }
    )
  end
end
