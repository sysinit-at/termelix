defmodule Termelix.Agent do
  @moduledoc """
  The agent verbs as plain functions: authority in, data out, no `%Plug.Conn{}` anywhere.

  This module exists because "both, over one core" has to be true of the *code*, not just of
  the description. The first attempt had `McpController` call `AgentController`'s actions and
  re-wrap what they wrote. That works under `Plug.Test`, whose adapter buffers the response —
  and fails on a real socket, where the bytes are already gone and cannot be unsent. Every MCP
  test passed while the live endpoint returned the bare REST body followed by a crash.

  So the core is a context, and the two controllers are what they should have been from the
  start: thin renderers. A door that needs a different shape reshapes the data, not the
  response.

  Every function takes the `key` and does its OWN authorization. Not because the plugs are
  wrong — the REST door still uses them — but because a second caller with a different
  transport is exactly how an authorization check gets skipped, and the check belongs where
  the verb is, not where one of its doors is.

  Every write verb also takes `opts[:dry_run]`: `true` resolves the call (authorization, target,
  budget, web-approval decision) and reports it without a side effect. See the dry-run section
  below and `docs/AGENT_INTERFACE.md` §6.1.
  """

  require Logger

  alias Termelix.{
    AgentHooks,
    AgentInbox,
    ApiKeys,
    Audit,
    Hosts,
    PromptQueue,
    RateLimiter,
    Settings,
    Tmux,
    WebApproval
  }

  alias Termelix.AccessTickets.Approval
  alias Termelix.AgentHooks.Installer
  alias Termelix.AgentHooks.Tokens
  alias Termelix.Schema.ApiKey
  alias Termelix.Tmux.{Orchestrator, Watcher}

  # One queued prompt. Generous for a single line typed into an agent's composer.
  @max_prompt_bytes 32 * 1024

  @type result :: {:ok, map()} | {:error, atom() | tuple()}

  @doc "The hosts this key may act on, and the scopes it holds."
  @spec hosts(ApiKey.t()) :: result()
  def hosts(key) do
    public = ApiKeys.to_public(key)
    allowed = MapSet.new(public.hostIds)

    hosts =
      key.userId
      |> Hosts.list_for_user(decrypt: false)
      |> Enum.filter(&MapSet.member?(allowed, &1.id))
      |> Enum.map(
        &%{id: &1.id, name: &1.name, folder: &1.folder, tmuxMonitor: &1.enableTmuxMonitor}
      )

    {:ok, %{hosts: hosts, scopes: public.scopes}}
  end

  @doc "Every pane on a host, with what it is doing."
  @spec panes(ApiKey.t(), term()) :: result()
  def panes(key, host_id) do
    with {:ok, host} <- authorize(key, host_id, "tmux:read") do
      # The watcher's cache first: an agent polling this in a loop must not become one SSH exec
      # per call. `ageMs` travels with it so the caller can judge the freshness itself.
      Watcher.ensure_started(key.userId, host.id)

      case Watcher.snapshot(key.userId, host.id) do
        {:ok, snapshot} ->
          {:ok, %{hostId: host.id, ageMs: snapshot[:age_ms], panes: flatten(snapshot)}}

        :miss ->
          case Tmux.overview(host, key.userId) do
            {:ok, overview} -> {:ok, %{hostId: host.id, ageMs: 0, panes: flatten(overview)}}
            {:error, reason} -> {:error, reason}
          end
      end
    end
  end

  @doc """
  Create or attach a named session, and say which pane to work in.

  `opts[:install_agent_hooks]` additionally puts the agent CLI's hook config on the host, so the
  pane reports its own lifecycle instead of being guessed at from the outside. Opt-in and never
  automatic: it writes to somebody's `~/.claude/settings.json`, and that is not a side effect a
  caller should discover.
  """
  @spec ensure_session(ApiKey.t(), term(), String.t(), keyword()) :: result()
  def ensure_session(key, host_id, session, opts \\ []) do
    run_or_preview(opts, fn -> run_ensure_session(key, host_id, session, opts) end, fn ->
      dry_run(key, host_id, :ensure_session, session, opts, fn host ->
        preview_ensure_session(key, host, session, opts)
      end)
    end)
  end

  defp run_ensure_session(key, host_id, session, opts) do
    with {:ok, host} <- authorize(key, host_id, "tmux:write"),
         :ok <- budget(key, host) do
      case Orchestrator.ensure_session(host, session, opts) do
        {:ok, result} ->
          audit(
            key,
            host,
            "agent_ensure_session",
            result.session,
            %{created: result.created},
            opts
          )

          {:ok,
           %{session: result.session, paneId: result.pane, created: result.created}
           |> Map.merge(install_hooks(key, host, result, opts))}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc "Read a pane's screen, with a verdict about it."
  @spec capture(ApiKey.t(), term(), String.t(), keyword()) :: result()
  def capture(key, host_id, pane, opts \\ []) do
    with {:ok, host} <- authorize(key, host_id, "tmux:read"),
         :ok <- present(pane) do
      case Orchestrator.capture(host, pane, opts) do
        {:ok, result} ->
          {:ok,
           %{paneId: pane, text: result.text, activity: result.activity, lines: result.lines}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc "Type a command into a pane and run it."
  @spec dispatch(ApiKey.t(), term(), String.t(), String.t(), keyword()) :: result()
  def dispatch(key, host_id, pane, command, opts \\ []) do
    run_or_preview(opts, fn -> run_dispatch(key, host_id, pane, command, opts) end, fn ->
      dry_run(key, host_id, :dispatch, pane, opts, fn host ->
        %{
          target: pane_target(key, host, pane),
          reasons: pane_reasons(pane) ++ command_reasons(command)
        }
      end)
    end)
  end

  defp run_dispatch(key, host_id, pane, command, opts) do
    with {:ok, host} <- authorize(key, host_id, "tmux:write"),
         :ok <- present(pane),
         :ok <- budget(key, host) do
      case Orchestrator.dispatch(host, pane, to_string(command)) do
        {:ok, result} ->
          # With the command: a machine acted on a machine with nobody watching, and "what did
          # it run" must be answerable from the log alone.
          audit(key, host, "agent_dispatch", pane, %{command: result.command}, opts)
          {:ok, %{paneId: pane}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc "Type text (and optionally Enter) into a pane — the quick-reply verb."
  @spec send_keys(ApiKey.t(), term(), String.t(), [term()], keyword()) :: result()
  def send_keys(key, host_id, pane, keys, opts \\ []) do
    run_or_preview(opts, fn -> run_send_keys(key, host_id, pane, keys, opts) end, fn ->
      dry_run(key, host_id, :send_keys, pane, opts, fn host ->
        %{
          target: Map.put(pane_target(key, host, pane), :keys, length(List.wrap(keys))),
          reasons: pane_reasons(pane) ++ keys_reasons(keys)
        }
      end)
    end)
  end

  defp run_send_keys(key, host_id, pane, keys, opts) do
    with {:ok, host} <- authorize(key, host_id, "tmux:write"),
         :ok <- present(pane),
         :ok <- budget(key, host),
         {:ok, keys} <- normalize_keys(keys) do
      case Orchestrator.send_keys(host, pane, keys) do
        :ok ->
          # The COUNT, never the text: this is the verb that answers a password prompt.
          audit(key, host, "agent_send_keys", pane, %{keys: length(keys)}, opts)
          {:ok, %{paneId: pane}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc """
  Block until a pane reaches a state.

  `{:ok, %{timedOut: true}}` rather than an error when the budget runs out: a wait that ran its
  course is a correct answer to the question asked, and an error would push a caller into a
  retry loop around something that is merely still working.
  """
  @spec wait(ApiKey.t(), term(), String.t(), keyword()) :: result()
  def wait(key, host_id, pane, opts \\ []) do
    with {:ok, host} <- authorize(key, host_id, "tmux:wait"),
         :ok <- present(pane),
         :ok <- valid_pane(pane),
         :ok <- claim_wait(key, pane) do
      try do
        do_wait(key, host, pane, opts)
      after
        release_wait(key, pane)
      end
    end
  end

  defp do_wait(key, host, pane, opts) do
    case Orchestrator.wait(key.userId, host.id, pane, opts) do
      {:ok, result} ->
        {:ok,
         put_timeout(
           %{paneId: pane, state: result.state, waitedMs: result[:waited_ms], timedOut: false},
           opts
         )}

      {:error, :timeout, result} ->
        {:ok, put_timeout(%{paneId: pane, state: result.state, timedOut: true}, opts)}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Block until a literal `match` marker appears in a pane's captured text, or timeout.

  The screen counterpart to `wait/4`: some commands never move the activity classifier yet a
  caller still wants to know when a specific line has printed. Same `tmux:wait` scope and same
  wait-cap discipline as `wait/4` — a capture loop holds a connection exactly as a state wait
  does.

  A supplied `regex` is REFUSED (`:regex_unsupported`), not compiled: a caller pattern run
  against a live stream is a ReDoS the server would wear. The marker is required and capped at
  200 characters. Marker uniqueness is the caller's contract — `capture-pane` shows the current
  screen, so a marker already visible matches immediately.

  A timeout is `{:ok, %{timedOut: true}}`, never an error, for the same reason `wait/4`'s is.
  """
  @spec wait_output(ApiKey.t(), term(), String.t(), term(), keyword()) :: result()
  def wait_output(key, host_id, pane, match, opts \\ []) do
    with {:ok, host} <- authorize(key, host_id, "tmux:wait"),
         :ok <- present(pane),
         :ok <- reject_regex(opts),
         {:ok, match} <- validate_match(match),
         :ok <- valid_pane(pane),
         :ok <- claim_wait(key, pane) do
      try do
        do_wait_output(key, host, pane, match, opts)
      after
        release_wait(key, pane)
      end
    end
  end

  defp do_wait_output(key, host, pane, match, opts) do
    result =
      Orchestrator.wait_output(key.userId, host.id, pane,
        host: host,
        match: match,
        timeout_ms: Keyword.get(opts, :timeout_ms, 300_000),
        lines: Keyword.get(opts, :lines)
      )

    case result do
      {:ok, %{matched: true} = r} ->
        {:ok,
         put_timeout(
           %{paneId: pane, matched: true, waitedMs: r[:waited_ms], timedOut: false},
           opts
         )}

      {:ok, %{state: :gone} = r} ->
        {:ok,
         put_timeout(
           %{
             paneId: pane,
             matched: false,
             state: :gone,
             waitedMs: r[:waited_ms],
             timedOut: false
           },
           opts
         )}

      {:error, :timeout, _r} ->
        {:ok, put_timeout(%{paneId: pane, matched: false, timedOut: true}, opts)}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Dispatch a command AND wait for the resulting state, in ONE call.

  The highest-value verb, and the reason it is one call and not two: a `dispatch` followed by a
  separate `wait` races the watcher's cache and can report the PREVIOUS command's completion as
  this one's. `Orchestrator.dispatch_wait/6` captures the wait's start BEFORE it issues the
  dispatch, so no pre-dispatch observation can satisfy it.

  Needs BOTH scopes: `tmux:write` for the dispatch, `tmux:wait` for the wait. The dispatch half
  is charged to the per-host orchestrate budget (as `dispatch/5` is); the wait half claims a
  wait-cap slot (as `wait/4` does). A timeout is `{:ok, %{timedOut: true}}`.
  """
  @spec dispatch_wait(ApiKey.t(), term(), String.t(), term(), [atom() | String.t()], keyword()) ::
          result()
  def dispatch_wait(key, host_id, pane, command, until, opts \\ []) do
    run_or_preview(
      opts,
      fn -> run_dispatch_wait(key, host_id, pane, command, until, opts) end,
      fn ->
        dry_run(key, host_id, :dispatch_wait, pane, opts, fn host ->
          %{
            target: pane_target(key, host, pane),
            reasons:
              pane_reasons(pane) ++ command_reasons(command) ++ wait_slot_reasons(key, pane)
          }
        end)
      end
    )
  end

  defp run_dispatch_wait(key, host_id, pane, command, until, opts) do
    with {:ok, host} <- authorize(key, host_id, "tmux:write"),
         true <- ApiKeys.has_scope?(key, "tmux:wait") || {:error, {:missing_scope, "tmux:wait"}},
         :ok <- present(pane),
         :ok <- claim_wait(key, pane) do
      # Claim the wait slot BEFORE charging the orchestrate budget, so a wait-cap breach (429)
      # short-circuits without spending a per-host command token on a dispatch that never happens.
      # Budget then runs inside the try so the slot is released even when it refuses.
      try do
        with :ok <- budget(key, host) do
          do_dispatch_wait(key, host, pane, command, until, opts)
        end
      after
        release_wait(key, pane)
      end
    end
  end

  defp do_dispatch_wait(key, host, pane, command, until, opts) do
    result =
      Orchestrator.dispatch_wait(host, key.userId, host.id, pane, to_string(command),
        until: until,
        timeout_ms: Keyword.get(opts, :timeout_ms, 300_000)
      )

    case result do
      {:ok, r} ->
        audit(key, host, "agent_dispatch_wait", pane, %{command: r.command}, opts)

        {:ok,
         put_timeout(
           %{
             paneId: pane,
             command: r.command,
             dispatchedAt: r.dispatchedAt,
             state: r.state,
             waitedMs: r[:waited_ms],
             timedOut: false
           },
           opts
         )}

      {:error, :timeout, r} ->
        # It WAS dispatched — the command ran; only the wait ran out. So the audit row is owed
        # exactly as much as on the happy path.
        audit(key, host, "agent_dispatch_wait", pane, %{command: r.command}, opts)

        {:ok,
         put_timeout(
           %{
             paneId: pane,
             command: r.command,
             dispatchedAt: r.dispatchedAt,
             state: r[:state],
             timedOut: true
           },
           opts
         )}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Block until a pending web-approval is granted or denied — Feature #4's escape hatch.

  This is the ONE agent verb that is NOT host-gated: gating it would self-block, because it is what
  an agent calls precisely when a host's write/wait verb answered 202. Authorization is on approval
  OWNERSHIP instead — the pending must exist, belong to this key's user, AND carry this key's
  principal — so a foreign or absent id is `:approval_not_found` (a 404 that is no enumeration
  oracle), never leaking that some other user has an approval by that id.

  It subscribes to the per-approval topic BEFORE reading the store (the single-lock pattern
  `Orchestrator.wait/4` uses): a resolution landing between the read and the `receive` is still in
  the mailbox and is caught. If the approval is already resolved it returns immediately; a timeout
  is `{:ok, %{approvalId, timedOut: true}}` (200, with the clamp echo), never an error — a wait that
  ran its course is a correct answer.

  Reuses the same three wait ceilings as `wait/4` through a synthetic `"approval:" <> id` pane key.
  """
  @spec wait_approval(ApiKey.t(), term(), keyword()) :: result()
  def wait_approval(key, approval_id, opts \\ [])

  def wait_approval(key, approval_id, opts) when is_binary(approval_id) do
    with {:ok, _row} <- authorize_approval(key, approval_id),
         :ok <- claim_wait(key, "approval:" <> approval_id) do
      try do
        do_wait_approval(key, approval_id, opts)
      after
        release_wait(key, "approval:" <> approval_id)
      end
    end
  end

  def wait_approval(_key, _approval_id, _opts), do: {:error, :approval_not_found}

  # Ownership AND principal, both from the same fresh read. The principal check is why a ticket
  # holder cannot wait on another of the owner's keys' approvals.
  defp authorize_approval(key, approval_id) do
    case WebApproval.get_pending(key.userId, approval_id) do
      {:ok, %{principal: principal} = row} ->
        if principal == WebApproval.principal(key),
          do: {:ok, row},
          else: {:error, :approval_not_found}

      :error ->
        {:error, :approval_not_found}
    end
  end

  defp do_wait_approval(key, approval_id, opts) do
    topic = WebApproval.approval_topic(approval_id)
    # Subscribe BEFORE checking the store — see the moduledoc / `Orchestrator.wait/4`.
    Phoenix.PubSub.subscribe(Termelix.PubSub, topic)

    try do
      case WebApproval.get_pending(key.userId, approval_id) do
        {:ok, %{status: :approved}} ->
          {:ok, resolved_payload(approval_id, "approved", opts)}

        {:ok, %{status: :denied}} ->
          {:ok, resolved_payload(approval_id, "denied", opts)}

        {:ok, %{status: :pending}} ->
          timeout_ms = Keyword.get(opts, :timeout_ms, 300_000)
          await_approval(approval_id, now_ms() + timeout_ms, opts)

        :error ->
          # It existed at `authorize_approval` and is gone now — resolved and swept, or expired.
          # The agent retries the verb and gets a fresh 202; a timed-out shape says so cleanly.
          {:ok, put_timeout(%{approvalId: approval_id, timedOut: true}, opts)}
      end
    after
      Phoenix.PubSub.unsubscribe(Termelix.PubSub, topic)
    end
  end

  defp await_approval(approval_id, deadline, opts) do
    remaining = deadline - now_ms()

    if remaining <= 0 do
      {:ok, put_timeout(%{approvalId: approval_id, timedOut: true}, opts)}
    else
      receive do
        {:approval_resolved, ^approval_id, decision} ->
          {:ok, resolved_payload(approval_id, to_string(decision), opts)}

        _other ->
          await_approval(approval_id, deadline, opts)
      after
        remaining -> {:ok, put_timeout(%{approvalId: approval_id, timedOut: true}, opts)}
      end
    end
  end

  defp resolved_payload(approval_id, decision, opts) do
    put_timeout(%{approvalId: approval_id, decision: decision, timedOut: false}, opts)
  end

  defp now_ms, do: System.monotonic_time(:millisecond)

  @doc """
  List the panes this key's hosts are blocked on, awaiting an answer.

  `tmux:read`, the same scope as reading panes: the inbox is a filtered view of pane activity.
  Only items on hosts the key is scoped to are returned. `opts[:host_id]` narrows to one host
  (and is authorized like any other host access, so an out-of-scope id is refused, not empty).
  """
  @spec inbox_list(ApiKey.t(), keyword()) :: result()
  def inbox_list(key, opts \\ []) do
    host_id = Keyword.get(opts, :host_id)

    with :ok <- authorize_list(key, host_id) do
      owned_host_ids = ApiKeys.owned_host_ids(key)

      items =
        key.userId
        |> AgentInbox.list_pending()
        |> Enum.filter(fn item ->
          MapSet.member?(owned_host_ids, item.hostId) and
            (is_nil(host_id) or item.hostId == host_id)
        end)
        |> Enum.map(&AgentInbox.to_json/1)

      {:ok, %{requests: items}}
    end
  end

  @doc """
  Answer a blocked pane deterministically.

  `choice` is `{:option, n}` | `{:text, string}` | `:dismiss`. `tmux:write`, and the item's
  host must be in scope. The re-capture 409 guard lives in `Termelix.AgentInbox.answer/4`: a
  prompt that changed or was answered at the keyboard returns `:answer_conflict` and no
  keystroke is sent.
  """
  @spec inbox_answer(ApiKey.t(), term(), term(), keyword()) :: result()
  def inbox_answer(key, item_id, choice, opts \\ []) do
    run_or_preview(opts, fn -> run_inbox_answer(key, item_id, choice, opts) end, fn ->
      # Lookup failures stay errors, exactly as on the real call. The dry run stops before
      # `AgentInbox.answer/4`: its re-capture resolves a changed prompt as answered in the
      # terminal, which is a write.
      with {:ok, id} <- inbox_item_id(item_id),
           {:ok, item} <- fetch_inbox_item(key, id) do
        dry_run(key, item.hostId, :inbox_answer, to_string(id), opts, fn _host ->
          reasons =
            case validate_choice(choice) do
              {:ok, _choice} -> []
              {:error, reason} -> [reason]
            end

          %{
            target: %{inboxItemId: id, paneId: item.paneId, status: item.status},
            reasons: reasons
          }
        end)
      end
    end)
  end

  defp run_inbox_answer(key, item_id, choice, opts) do
    with {:ok, id} <- inbox_item_id(item_id),
         {:ok, choice} <- validate_choice(choice),
         {:ok, item} <- fetch_inbox_item(key, id),
         {:ok, _host} <- authorize(key, item.hostId, "tmux:write") do
      actor = %{id: key.userId, username: "key:" <> key.keyPrefix}

      case AgentInbox.answer(key.userId, id, choice, [actor: actor] ++ opts) do
        {:ok, answered} -> {:ok, AgentInbox.to_json(answered)}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  @doc """
  Queue a single-line prompt for a pane, delivered when the pane is ready for its next instruction.

  `tmux:write`, the same scope as `dispatch/5` — a queued prompt is a dispatch with its timing
  deferred to the pane's own readiness. The text must be a single line (there is no paste-buffer
  framing, so a multi-line send would submit once per newline — refused with `:multiline_prompt`),
  and the pane must be one we can reason about (hook-managed, an agent, or a shell — refused with
  `:not_an_agent_pane` unless `opts[:allow_any_pane]`). The queue re-authorizes at delivery, so a
  key revoked while a prompt waits never delivers.

  Returns `{:ok, %{paneId, queued: n}}` when it was queued, or `{:ok, %{paneId, delivered: true}}`
  when the pane was already ready and it went straight out.
  """
  @spec enqueue_prompt(ApiKey.t(), term(), String.t(), String.t(), keyword()) :: result()
  def enqueue_prompt(key, host_id, pane, text, opts \\ []) do
    run_or_preview(opts, fn -> run_enqueue_prompt(key, host_id, pane, text, opts) end, fn ->
      dry_run(key, host_id, :enqueue_prompt, pane, opts, fn host ->
        preview_enqueue_prompt(key, host, pane, to_string(text), opts)
      end)
    end)
  end

  defp run_enqueue_prompt(key, host_id, pane, text, opts) do
    text = to_string(text)

    with {:ok, host} <- authorize(key, host_id, "tmux:write"),
         :ok <- present(pane),
         :ok <- single_line(text) do
      PromptQueue.ensure_started(key.userId)

      attrs = %{
        key_id: key.id,
        key: key,
        host_id: host.id,
        pane: pane,
        text: text,
        opts: opts
      }

      case PromptQueue.enqueue(key.userId, attrs) do
        {:ok, %{delivered: true}} -> {:ok, %{paneId: pane, delivered: true}}
        {:ok, %{queued: n}} -> {:ok, %{paneId: pane, queued: n}}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  @doc """
  The caller's queued prompts for a host — a REDACTED view.

  `tmux:read`, like reading panes: a listing of what is waiting to be delivered. It returns
  `id`, `paneId`, `ageMs`, `textLength` and a short `preview`, never the full text — a queued
  prompt may carry anything, and a listing is not the place to hand it back.
  """
  @spec list_queued(ApiKey.t(), term()) :: result()
  def list_queued(key, host_id) do
    with {:ok, host} <- authorize(key, host_id, "tmux:read") do
      {:ok, %{hostId: host.id, prompts: PromptQueue.list(key.userId, host.id)}}
    end
  end

  @doc "Cancel a queued prompt the caller owns on `host_id`. `tmux:write`. Takes `dry_run`."
  @spec cancel_queued(ApiKey.t(), term(), term(), keyword()) :: result()
  def cancel_queued(key, host_id, item_id, opts \\ []) do
    item_id = to_string(item_id)

    run_or_preview(
      opts,
      fn ->
        with {:ok, host} <- authorize(key, host_id, "tmux:write") do
          PromptQueue.cancel(key.userId, host.id, item_id)
        end
      end,
      fn ->
        dry_run(key, host_id, :cancel_queued, item_id, opts, fn host ->
          found = Enum.any?(PromptQueue.list(key.userId, host.id), &(&1.id == item_id))

          %{
            target: %{itemId: item_id, found: found},
            reasons: if(found, do: [], else: [:queued_item_not_found])
          }
        end)
      end
    )
  end

  @history_default_limit 50
  @history_max_limit 200

  @doc """
  The calling key's own recent agent actions, newest first, from the audit log. `tmux:read`.

  Scoped to the KEY, not only to its user: rows written as `"key:<prefix>"` under the key's user.
  Keys carry no admin flag, and a human who wants every key's actions has the audit page. Not
  host-gated and never gated by web approval: it is a read of what the key already did.

  `opts[:limit]` (default #{@history_default_limit}, hard cap #{@history_max_limit}) and
  `opts[:before]` (the `nextBefore` of the previous page) paginate. Only actions that were
  audited appear: a real verb is audited when it ran, a dry run always.
  """
  @spec history(ApiKey.t(), keyword()) :: result()
  def history(key, opts \\ []) do
    if ApiKeys.has_scope?(key, "tmux:read") do
      limit = history_limit(Keyword.get(opts, :limit))

      rows =
        Audit.list_for_actor(key.userId, "key:" <> key.keyPrefix,
          limit: limit + 1,
          before_id: Keyword.get(opts, :before)
        )

      {page, rest} = Enum.split(rows, limit)
      next_before = if rest == [], do: nil, else: List.last(page).id

      {:ok, %{entries: Enum.map(page, &history_entry/1), nextBefore: next_before, limit: limit}}
    else
      {:error, {:missing_scope, "tmux:read"}}
    end
  end

  defp history_limit(n) when is_integer(n) and n > 0, do: min(n, @history_max_limit)
  defp history_limit(_n), do: @history_default_limit

  # A projection, not the row: no IP address, no user agent, and the details minus the key prefix
  # the caller already holds. Details are what `audit/6` and its peers wrote for this key (a
  # command, a key COUNT, dry-run reason codes), never a secret.
  defp history_entry(row) do
    details = decode_details(row.details)
    dry_run = String.ends_with?(row.action, "_dry_run")

    %{
      id: row.id,
      verb:
        row.action |> String.replace_prefix("agent_", "") |> String.replace_suffix("_dry_run", ""),
      action: row.action,
      hostId: history_host_id(row),
      target: row.resourceName,
      dryRun: dry_run,
      outcome: history_outcome(dry_run, row.success, details),
      timestamp: row.timestamp,
      details: details
    }
  end

  defp history_outcome(true, _success, %{"wouldRun" => true}), do: "would_run"
  defp history_outcome(true, _success, _details), do: "would_not_run"
  defp history_outcome(false, false, _details), do: "error"
  defp history_outcome(false, _success, _details), do: "ok"

  defp history_host_id(%{resourceType: "host", resourceId: id}) when is_binary(id) do
    case Integer.parse(id) do
      {int, ""} -> int
      _ -> nil
    end
  end

  defp history_host_id(_row), do: nil

  defp decode_details(nil), do: nil

  defp decode_details(json) do
    case Jason.decode(json) do
      {:ok, %{} = map} -> Map.delete(map, "apiKey")
      _ -> nil
    end
  end

  # A queued prompt is typed as one line: there is no paste-buffer framing, so an embedded newline
  # would submit everything before it and run the rest as separate lines. Refused, not truncated.
  # An empty prompt is nothing to send.
  #
  # The size limit is what bounds the queue's memory: an item waits for up to the TTL, and the
  # request body alone allows 8 MB.
  defp single_line(text) do
    cond do
      String.trim(text) == "" -> {:error, :empty_command}
      String.contains?(text, ["\n", "\r"]) -> {:error, :multiline_prompt}
      byte_size(text) > @max_prompt_bytes -> {:error, :prompt_too_long}
      true -> :ok
    end
  end

  @doc "The largest text `enqueue_prompt/5` takes, in bytes."
  @spec max_prompt_bytes() :: pos_integer()
  def max_prompt_bytes, do: @max_prompt_bytes

  defp authorize_list(key, nil) do
    if ApiKeys.has_scope?(key, "tmux:read"),
      do: :ok,
      else: {:error, {:missing_scope, "tmux:read"}}
  end

  defp authorize_list(key, host_id) do
    with {:ok, id} <- host_id(host_id),
         {:ok, _host} <- authorize(key, id, "tmux:read") do
      :ok
    end
  end

  defp fetch_inbox_item(key, id) do
    case AgentInbox.get_live(key.userId, id) do
      nil -> {:error, :inbox_item_not_found}
      item -> {:ok, item}
    end
  end

  defp inbox_item_id(id) when is_integer(id), do: {:ok, id}

  defp inbox_item_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {int, ""} -> {:ok, int}
      _ -> {:error, :inbox_item_not_found}
    end
  end

  defp inbox_item_id(_id), do: {:error, :inbox_item_not_found}

  defp validate_choice({:option, n}) when is_integer(n) and n > 0, do: {:ok, {:option, n}}

  defp validate_choice({:text, text}) when is_binary(text) and text != "",
    do: {:ok, {:text, text}}

  defp validate_choice(:dismiss), do: {:ok, :dismiss}
  defp validate_choice(_choice), do: {:error, :invalid_choice}

  # Every wait verb echoes the timeout it actually used and whether the ceiling clamped the
  # request. A silent clamp is indistinguishable from a wedged worker, so the effective value
  # travels back on the wire. Both come in as opts the door parsed through `AgentParams`, so
  # REST and MCP echo the same numbers.
  defp put_timeout(payload, opts) do
    payload
    |> Map.put(:effectiveTimeoutMs, Keyword.get(opts, :timeout_ms, 300_000))
    |> Map.put(:timeoutClamped, Keyword.get(opts, :timeout_clamped, false))
  end

  # A marker is required and bounded. An empty (or all-whitespace) marker would match every
  # screen immediately — `String.contains?(text, "")` is always true — so it is refused, not
  # silently treated as "match anything".
  defp validate_match(match) when is_binary(match) do
    cond do
      String.trim(match) == "" -> {:error, :match_required}
      String.length(match) > 200 -> {:error, :match_too_long}
      true -> {:ok, match}
    end
  end

  defp validate_match(_match), do: {:error, :match_required}

  # A `regex` param must 400, never be quietly ignored: a caller that asked for regex and got
  # literal matching would wait for a marker that never appears.
  defp reject_regex(opts) do
    case Keyword.get(opts, :regex) do
      nil -> :ok
      "" -> :ok
      _pattern -> {:error, :regex_unsupported}
    end
  end

  @doc """
  The HTTP status a reason should be reported as.

  One table, so the REST door and the MCP door cannot disagree about whether something was the
  caller's fault.
  """
  @spec status(term()) :: pos_integer()
  def status(:forbidden), do: 403
  def status({:missing_scope, _scope}), do: 403
  def status(:missing_scope), do: 403
  def status(:locked), do: 423
  def status(:rate_limited), do: 429
  def status(:too_many_waits), do: 429
  def status(:too_many_waits_pane), do: 429
  def status(:too_many_waits_node), do: 429
  def status(:regex_unsupported), do: 400
  def status(:match_too_long), do: 400
  def status(:match_required), do: 400
  # Feature #4 web approval. The 202 body is rendered specially by each door (see
  # `approval_payload/1`); the clause is here so `status/1` is total over the reason.
  def status({:approval_required, _meta}), do: 202
  def status(:too_many_pending_approvals), do: 429
  def status(:approval_not_found), do: 404
  def status(:code_mismatch), do: 403
  def status(:approval_expired), do: 410
  # The writer refused or could not run the mutation (overloaded, restarting, or a callback that
  # raised and was isolated rather than allowed to take the shared process down). Nothing changed,
  # so it is retryable — 503, not a 500 that reads as "this request is broken".
  def status(:approval_unavailable), do: 503
  # The writer timed out with the callback possibly mid-flight, so whether it applied is UNKNOWN.
  # 409, not a retry-me 503: a blind retry is exactly the wrong advice when the first attempt may
  # already have granted access.
  def status(:approval_indeterminate), do: 409
  # The inbox surface's first 409: the pane changed under the answer.
  def status(:answer_conflict), do: 409
  def status(:answer_in_progress), do: 409
  def status(:inbox_item_not_found), do: 404
  def status(:invalid_choice), do: 400
  # The prompt-queue surface.
  def status(:queue_full), do: 429
  def status(:user_queue_full), do: 429
  def status(:prompt_too_long), do: 400
  def status(:multiline_prompt), do: 400
  def status(:not_an_agent_pane), do: 400
  def status(:queued_item_not_found), do: 404
  # Retryable: the queue is inside a slow delivery, and nothing was cancelled.
  def status(:queue_busy), do: 503
  def status(:invalid_dry_run), do: 400
  def status({:ssh, _reason}), do: 502
  def status(reason) when reason in [:invalid_pane, :empty_command, :multiline_command], do: 400

  def status(reason) when reason in [:invalid_session, :invalid_directory, :nothing_to_send],
    do: 400

  def status({:unsupported_key, _key}), do: 400
  def status({:unknown_states, _states}), do: 400
  def status(_reason), do: 500

  @doc "A human-readable message for a reason. Same table, same reason."
  @spec message(term()) :: String.t()
  def message(:forbidden), do: "This key is not scoped to that host"
  def message(:locked), do: "Encrypted data is locked"
  def message(:rate_limited), do: "Too many commands for this host"
  def message(:too_many_waits), do: "Too many concurrent waits"
  def message(:too_many_waits_pane), do: "Too many concurrent waits on this pane"
  def message(:too_many_waits_node), do: "Too many concurrent waits on this server"

  def message(:regex_unsupported),
    do: "Regex matching is not supported; wait for a literal marker"

  def message(:match_too_long), do: "Match marker is too long (max 200 characters)"
  def message(:match_required), do: "A literal match marker is required"
  def message({:approval_required, _meta}), do: "Human approval is required for this action"
  def message(:too_many_pending_approvals), do: "Too many pending approvals"
  def message(:approval_not_found), do: "No such approval"
  def message(:code_mismatch), do: "The approval code does not match"
  def message(:approval_expired), do: "The approval has expired"

  def message(:approval_unavailable),
    do: "Approvals are briefly unavailable — nothing changed, try again"

  def message(:approval_indeterminate),
    do: "Could not confirm whether the approval applied — reload before trying again"

  def message(:answer_conflict),
    do: "The prompt changed or was answered in the terminal"

  def message(:answer_in_progress), do: "Another answer to this input request is in progress"
  def message(:inbox_item_not_found), do: "No such input request"
  def message(:invalid_choice), do: "An option number, text, or dismiss is required"
  def message(:queue_full), do: "The prompt queue for this pane is full"
  def message(:user_queue_full), do: "Too many prompts are queued for this account"

  def message(:prompt_too_long),
    do: "A queued prompt is too long (max #{div(@max_prompt_bytes, 1024)} KB)"

  def message(:multiline_prompt), do: "A queued prompt must be a single line"
  def message(:not_an_agent_pane), do: "That pane is not an agent or shell pane"
  def message(:queued_item_not_found), do: "No such queued prompt"

  def message(:queue_busy),
    do: "The prompt queue is busy with a delivery; nothing was cancelled, retry shortly"

  def message(:invalid_dry_run), do: "dryRun must be true or false"
  def message(:invalid_pane), do: "Invalid pane ID"
  def message(:empty_command), do: "Command is required"
  def message(:multiline_command), do: "Command must be a single line"
  def message(:invalid_session), do: "Invalid session name"
  def message(:invalid_directory), do: "Invalid path"
  def message(:nothing_to_send), do: "Nothing to send"
  def message({:unsupported_key, _key}), do: "Unsupported key or control byte"
  def message({:unknown_states, _states}), do: "Unknown wait state"
  def message({:ssh, _reason}), do: "Could not reach the host"
  def message(:missing_scope), do: "This key lacks the required scope"
  def message({:missing_scope, scope}), do: "This key lacks the #{scope} scope"
  def message(_reason), do: "tmux command failed"

  @doc """
  The flat body both doors emit for `{:approval_required, meta}` — the REST 202 and the MCP
  `isError` payload alike, so a parity test can assert one field set. It is the ONE builder for
  that shape, so the two doors cannot drift.
  """
  @spec approval_payload(map()) :: map()
  def approval_payload(meta) do
    %{
      ok: false,
      error: "approval_required",
      approvalId: meta.approvalId,
      code: meta.code,
      hostId: meta.hostId,
      expiresAt: meta.expiresAt,
      scope: meta.scope
    }
  end

  # --- dry run ----------------------------------------------------------------

  # `opts[:dry_run]` comes from `TermelixWeb.AgentParams.dry_run/1`: `true`, `false`, or
  # `:invalid` for a value that is neither. An invalid value is refused, never read as "real".
  defp run_or_preview(opts, real, preview) do
    case Keyword.get(opts, :dry_run, false) do
      false -> real.()
      true -> preview.()
      _invalid -> {:error, :invalid_dry_run}
    end
  end

  # Verbs whose real call charges the per-host budget (`budget/2`). Every write verb is CHECKED
  # against it (`gated/3`), but only these four spend a token.
  @charging_verbs [:ensure_session, :dispatch, :send_keys, :dispatch_wait]

  # The dry run of a write verb: everything the real call would resolve, and no side effect.
  #
  # Authorization failures (scope, host scope, ownership, locked) stay ERRORS with the real
  # call's exact status: a dry run must not tell a key more about a host than a real call does.
  # Everything after authorization is collected into `reasons` instead of failing on the first,
  # so one dry run reports every obstacle. The order of `reasons` is therefore NOT the order in
  # which a real call would fail.
  #
  # What it never does: type keys, open or attach a session, open an SSH connection, start or
  # poll a watcher, enqueue or answer anything, spend a budget token
  # (`RateLimiter.check_orchestrate/2` only), claim a wait slot, or mint a web approval
  # (`Approval.decision/2`, never `Approval.gate/2`). It is audited as `agent_<verb>_dry_run`.
  defp dry_run(key, host_id, verb, resource_name, opts, preview) do
    with {:ok, host} <- authorize_ungated(key, host_id, "tmux:write"),
         :ok <- extra_scope(key, verb) do
      %{target: target, reasons: verb_reasons} = preview.(host)
      budget = budget_preview(key, host, verb in @charging_verbs)
      approval = Approval.decision(key, host)

      reasons =
        verb_reasons ++
          if(budget.allowed, do: [], else: [:rate_limited]) ++
          if(approval == :required, do: [:approval_required], else: [])

      would_run = reasons == []

      audit(
        key,
        host,
        "agent_#{verb}_dry_run",
        resource_name,
        %{dryRun: true, wouldRun: would_run, reasons: Enum.map(reasons, &reason_code/1)},
        opts
      )

      {:ok,
       %{
         dryRun: true,
         wouldRun: would_run,
         verb: Atom.to_string(verb),
         hostId: host.id,
         target: target,
         budget: budget,
         approval: Atom.to_string(approval),
         reasons: Enum.map(reasons, &%{code: reason_code(&1), message: reason_message(&1)})
       }}
    end
  end

  # `dispatch_wait/6` needs `tmux:wait` on top of `tmux:write`, and refuses without it.
  defp extra_scope(key, :dispatch_wait) do
    if ApiKeys.has_scope?(key, "tmux:wait"),
      do: :ok,
      else: {:error, {:missing_scope, "tmux:wait"}}
  end

  defp extra_scope(_key, _verb), do: :ok

  defp budget_preview(key, host, charges?) do
    case RateLimiter.check_orchestrate(key.userId, host.id) do
      :ok ->
        %{allowed: true, wouldCharge: charges?}

      {:error, retry_after} ->
        %{allowed: false, wouldCharge: charges?, retryAfterSeconds: retry_after}
    end
  end

  defp reason_code({:unsupported_key, _key}), do: "unsupported_key"
  defp reason_code(reason) when is_atom(reason), do: Atom.to_string(reason)

  defp reason_message(:approval_required), do: message({:approval_required, %{}})
  defp reason_message(reason), do: message(reason)

  defp preview_ensure_session(key, host, session, opts) do
    dir = Keyword.get(opts, :start_directory)

    %{
      target: %{
        session: session,
        path: dir,
        exists: cached_session_exists(key, host, session),
        installHooks: Keyword.get(opts, :install_agent_hooks) in [true, "true"]
      },
      reasons: error_list(Orchestrator.validate_session_args(session, dir))
    }
  end

  defp preview_enqueue_prompt(key, host, pane, text, opts) do
    pane_errors = error_list(present(pane))
    queued = if pane_errors == [], do: queued_for(key, host, pane), else: 0
    held = PromptQueue.held(key.userId)

    decision =
      case pane_errors == [] && PromptQueue.cached_pane(key.userId, host.id, pane) do
        {:found, pane_map} -> PromptQueue.enqueue_decision(pane_map, queued, opts, held)
        :absent -> PromptQueue.enqueue_decision(nil, queued, opts, held)
        # No snapshot: the real call would poll the host first, which a dry run does not do.
        _miss_or_bad_pane -> nil
      end

    delivery =
      case decision do
        {:ok, :deliver_now} -> "now"
        {:ok, :queue} -> "queued"
        _refused_or_unknown -> nil
      end

    decision_errors =
      case decision do
        {:error, reason} -> [reason]
        _other -> []
      end

    %{
      target: pane_target(key, host, pane) |> Map.merge(%{queued: queued, delivery: delivery}),
      reasons: pane_errors ++ error_list(single_line(text)) ++ decision_errors
    }
  end

  defp queued_for(key, host, pane),
    do: Enum.count(PromptQueue.list(key.userId, host.id), &(&1.paneId == pane))

  # What the watcher's CACHE says about a pane. `known: nil` means there is no snapshot for the
  # host, so the dry run cannot tell (it never polls). `known: false` is informational only: a
  # pane made a moment ago may not be in the snapshot yet, so it does not count against
  # `wouldRun`.
  defp pane_target(key, host, pane) do
    if is_binary(pane) and Orchestrator.valid_pane_id?(pane) do
      case PromptQueue.cached_pane(key.userId, host.id, pane) do
        {:found, p} ->
          %{
            paneId: pane,
            known: true,
            activity: Map.get(p, :activity),
            command: Map.get(p, :topCommand) || Map.get(p, :command)
          }

        :absent ->
          %{paneId: pane, known: false}

        :miss ->
          %{paneId: pane, known: nil}
      end
    else
      %{paneId: pane, known: nil}
    end
  end

  defp cached_session_exists(key, host, session) do
    case Watcher.snapshot(key.userId, host.id) do
      {:ok, snapshot} ->
        Enum.any?(Map.get(snapshot, :sessions, []), &(Map.get(&1, :name) == session))

      :miss ->
        nil
    end
  end

  defp pane_reasons(pane) do
    case present(pane) do
      :ok -> error_list(valid_pane(pane))
      error -> error_list(error)
    end
  end

  defp command_reasons(command), do: error_list(Orchestrator.validate_command(to_string(command)))

  defp keys_reasons(keys) do
    with {:ok, keys} <- normalize_keys(List.wrap(keys)),
         :ok <- Orchestrator.validate_keys(keys) do
      []
    else
      {:error, reason} -> [reason]
    end
  end

  defp error_list(:ok), do: []
  defp error_list({:error, reason}), do: [reason]

  # --- authorization ----------------------------------------------------------

  # Scope, then host scope, then ownership — and the last two collapse into the SAME error.
  # Distinguishing "not in scope" from "no such host" would let a key enumerate which host ids
  # exist by comparing the answers.
  defp authorize(key, host_id, scope) do
    with {:ok, host} <- authorize_ungated(key, host_id, scope), do: gated(key, host, scope)
  end

  # `authorize/3` without the approval gate and the budget check: scope, host scope, ownership.
  # Only a dry run calls it directly, because `Approval.gate/2` MINTS a pending approval.
  defp authorize_ungated(key, host_id, scope) do
    with {:ok, id} <- host_id(host_id),
         true <- ApiKeys.has_scope?(key, scope) || {:error, {:missing_scope, scope}},
         true <- ApiKeys.allows_host?(key, id) || {:error, :forbidden} do
      case Hosts.fetch_for_connect(id, key.userId) do
        {:ok, host} -> {:ok, host}
        {:error, :locked} -> {:error, :locked}
        {:error, :not_found} -> {:error, :forbidden}
      end
    else
      {:error, _reason} = error -> error
      _ -> {:error, :forbidden}
    end
  end

  # Feature #4's plug point. A write/wait verb on a protected host with no live grace turns into
  # `{:error, {:approval_required, meta}}` here; read verbs and `hosts/1` never reach this — else
  # the agent's own polling would mint approvals. `wait_approval/3` is NOT gated (it is the escape
  # hatch), because it does not go through `authorize/3` at all.
  #
  # A write verb's per-host budget is checked HERE, before `Approval.gate/2`, not only later
  # inside `ensure_session/2` / `dispatch/5` / `send_keys/5` / `dispatch_wait/6` where it also
  # runs. Approval is a mint-or-reuse through `WebApproval.Writer` — the ONE process every
  # concurrent approval on the node serializes through — so on a protected host with no grace a
  # hot-looping caller would otherwise reach that shared writer on every call before ever being
  # told it is over budget. This is a CHECK only (`RateLimiter.check_orchestrate/2`, no
  # `record_orchestrate/2`): the later call still does the actual charging, so a request that
  # clears both is metered exactly once, not twice.
  defp gated(key, host, "tmux:write") do
    with :ok <- budget_check(key, host) do
      case Approval.gate(key, host) do
        :ok -> {:ok, host}
        {:error, _reason} = error -> error
      end
    end
  end

  defp gated(key, host, "tmux:wait" = _scope) do
    case Approval.gate(key, host) do
      :ok -> {:ok, host}
      {:error, _reason} = error -> error
    end
  end

  defp gated(_key, host, _scope), do: {:ok, host}

  defp host_id(id) when is_integer(id), do: {:ok, id}

  defp host_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {int, ""} -> {:ok, int}
      _ -> {:error, :forbidden}
    end
  end

  defp host_id(_id), do: {:error, :forbidden}

  defp budget(key, host) do
    case RateLimiter.check_orchestrate(key.userId, host.id) do
      :ok ->
        RateLimiter.record_orchestrate(key.userId, host.id)
        :ok

      {:error, _retry_after} ->
        {:error, :rate_limited}
    end
  end

  # `gated/3`'s pre-`Approval.gate/2` refusal — a read of the same bucket `budget/2` checks, with
  # no `record_orchestrate/2`. See `gated/3` for why the check is duplicated here rather than
  # moved wholesale: `record_orchestrate/2` must fire exactly where it always did (right before
  # the verb actually proceeds — after `dispatch_wait/6`'s wait-cap claim, in particular) or a
  # command that never runs still spends its token.
  defp budget_check(key, host) do
    case RateLimiter.check_orchestrate(key.userId, host.id) do
      :ok -> :ok
      {:error, _retry_after} -> {:error, :rate_limited}
    end
  end

  # A wait HOLDS a connection for up to fifteen minutes and is deliberately exempt from the
  # per-host command budget (it costs no SSH of its own, and charging for it would penalise
  # exactly the pattern it exists to encourage). That left it with no bound at all: an agent in
  # a loop — or a buggy one that never reads the reply — can pin one Bandit connection process
  # per call, indefinitely, and nothing in the request path says no. The SSE stream has had a
  # cap since P6 for the same reason; this is the same resource wearing a different name.
  # Three ceilings, not one. The per-user cap alone lets a single user's keys pin every
  # connection on the node (many users, eight each), and lets one runaway loop pin all eight of a
  # user's slots against ONE pane. So a wait is bounded per pane, per user, and per node, and a
  # claim must clear all three or it takes none.
  @max_waits_per_pane 4
  @max_concurrent_waits 8
  @max_waits_node 128
  @wait_table :termelix_agent_waits

  @doc """
  Run `fun` while holding a wait slot for `user_id` on `pane`, or refuse with the reason of the
  ceiling that is full (`:too_many_waits_node`, `:too_many_waits`, `:too_many_waits_pane`).

  For the browser door (`TmuxController.wait/2`), which holds a connection the same way and
  counts against the same ceilings as the agent verbs.
  """
  @spec with_wait_slot(String.t(), String.t(), (-> result)) :: result | {:error, atom()}
        when result: term()
  def with_wait_slot(user_id, pane, fun) when is_function(fun, 0) do
    holder = %{userId: user_id}

    with :ok <- claim_wait(holder, pane) do
      try do
        fun.()
      after
        release_wait(holder, pane)
      end
    end
  end

  # Node first, then user, then pane — widest to narrowest — releasing everything already held
  # the moment any ceiling is breached, so a refused claim leaves the counters exactly as it
  # found them. The narrower breach wins its own reason, all of them 429.
  defp claim_wait(key, pane) do
    ensure_wait_table()
    do_claim(wait_ceilings(key, pane), [])
  end

  defp wait_ceilings(key, pane) do
    [
      {:node, @max_waits_node, :too_many_waits_node},
      {{:user, key.userId}, @max_concurrent_waits, :too_many_waits},
      {{:pane, key.userId, pane}, @max_waits_per_pane, :too_many_waits_pane}
    ]
  end

  # The same ceilings, READ without claiming a slot (the agent dry run). Widest first, like the
  # claim, so the reason is the one a real call would get.
  defp wait_slot_reasons(key, pane) do
    ensure_wait_table()

    Enum.find_value(wait_ceilings(key, pane), [], fn {ets_key, ceiling, reason} ->
      if wait_count(ets_key) >= ceiling, do: [reason]
    end)
  end

  defp wait_count(ets_key) do
    case :ets.lookup(@wait_table, ets_key) do
      [{_key, count}] -> count
      [] -> 0
    end
  end

  defp do_claim([], _held), do: :ok

  defp do_claim([{ets_key, ceiling, reason} | rest], held) do
    if :ets.update_counter(@wait_table, ets_key, {2, 1}, {ets_key, 0}) > ceiling do
      release_counter(ets_key)
      Enum.each(held, &release_counter/1)
      {:error, reason}
    else
      do_claim(rest, [ets_key | held])
    end
  end

  defp release_wait(key, pane) do
    ensure_wait_table()
    Enum.each([:node, {:user, key.userId}, {:pane, key.userId, pane}], &release_counter/1)
    :ok
  rescue
    _ -> :ok
  end

  # Floored at zero on the way down, so a stray release can never drive a counter negative and
  # hand out a phantom slot.
  #
  # `{:pane, ...}` and `{:user, ...}` keys are one per distinct (user, pane) / user ever seen —
  # left behind at zero, the table only grows, unbounded by nothing but how many panes and users
  # have ever waited. `:node` stays: it is the one fixed key the whole table shares, never grows,
  # and is needed again on the very next claim regardless.
  #
  # `delete_object/2` matches the FULL `{ets_key, 0}` tuple, not just the key, so it is safe
  # against the claim that can race it: if `update_counter/4` here returns 0 but a concurrent
  # `do_claim/2` increments the same row back to 1 before this delete runs, the row it now holds
  # is `{ets_key, 1}` — no longer a match — and `delete_object/2` removes nothing. A claim that
  # loses that race instead finds the row already gone and recreates it via its own default, which
  # is exactly `do_claim/2`'s `{ets_key, 0}` fallback already relies on.
  defp release_counter(:node) do
    bump_down(:node)
    :ok
  end

  defp release_counter(ets_key) do
    if bump_down(ets_key) == 0, do: :ets.delete_object(@wait_table, {ets_key, 0})
    :ok
  end

  defp bump_down(ets_key),
    do: :ets.update_counter(@wait_table, ets_key, {2, -1, 0, 0}, {ets_key, 0})

  @doc false
  @spec ensure_wait_table() :: :ok
  def ensure_wait_table do
    case :ets.whereis(@wait_table) do
      :undefined ->
        :ets.new(
          @wait_table,
          [:named_table, :public, :set, {:write_concurrency, true}] ++
            Termelix.EtsOwner.heir_opt()
        )

        :ok

      _tid ->
        :ok
    end
  rescue
    ArgumentError -> :ok
  end

  defp present(pane) when is_binary(pane) and pane != "", do: :ok
  defp present(_pane), do: {:error, :invalid_pane}

  # `wait/4` and `wait_output/5` check this BEFORE `claim_wait/2` — `Orchestrator.wait/4` and
  # `wait_output/5` validate the pane too, but only after the ETS slot is already claimed, so a
  # malformed pane id used to buy a permanent `:termelix_agent_waits` row for nothing: the wait
  # never runs, `release_wait/2` never fires (the `try/after` that calls it starts only once the
  # claim already succeeded), and the row sits there forever. Same error, same shape as before —
  # just refused before it can cost anything.
  defp valid_pane(pane) do
    if Orchestrator.valid_pane_id?(pane), do: :ok, else: {:error, :invalid_pane}
  end

  defp normalize_keys(keys) do
    case Enum.reject(keys, &valid_key?/1) do
      [] when keys == [] -> {:error, :nothing_to_send}
      [] -> {:ok, keys}
      _invalid -> {:error, {:unsupported_key, :unknown}}
    end
  end

  defp valid_key?(key) when key in [:enter, :ctrl_c, :escape], do: true
  defp valid_key?({:literal, text}) when is_binary(text), do: true
  defp valid_key?(_key), do: false

  # --- shaping ----------------------------------------------------------------

  # Flat: one row per pane, with its session and window as fields rather than as nesting. An
  # agent asking "what needs me" wants a list it can filter, not a tree to walk.
  defp flatten(snapshot) do
    for session <- Map.get(snapshot, :sessions, []),
        window <- Map.get(session, :windows, []),
        pane <- Map.get(window, :panes, []) do
      %{
        paneId: Map.get(pane, :id),
        session: Map.get(session, :name),
        window: Map.get(window, :name),
        command: Map.get(pane, :topCommand) || Map.get(pane, :command),
        path: Map.get(pane, :path),
        activity: Map.get(pane, :activity),
        evidence: Map.get(pane, :activityEvidence, [])
      }
    end
  end

  # --- hook installation (Feature 1B) -----------------------------------------

  # Mint a per-pane token and put the agent CLI's hook config on the host, so the pane reports its
  # own lifecycle instead of being inferred from CPU and screen hashes.
  #
  # Three gates, all of which must open: the caller ASKED (writing somebody's dotfiles is never a
  # side effect of "open me a session"), the instance has hooks turned on, and a base URL the
  # remote host can actually reach is configured.
  #
  # Failure is never fatal. The caller asked for a session; they got one. A hook install that did
  # not work is reported as a field on the successful response — `hooksInstalled: false` plus the
  # reason — because failing the session over an optimisation would trade the thing that was asked
  # for against the thing that was not.
  defp install_hooks(key, host, result, opts) do
    if Keyword.get(opts, :install_agent_hooks) in [true, "true"] do
      do_install_hooks(key, host, result, opts)
    else
      %{}
    end
  end

  defp do_install_hooks(key, host, result, opts) do
    cond do
      not AgentHooks.enabled?() ->
        hooks_error("agent hooks are disabled on this instance")

      is_nil(Settings.agent_hook_base_url()) ->
        hooks_error("agent_hook_base_url is not configured")

      is_nil(result.pane) ->
        hooks_error("no pane to bind a hook token to")

      true ->
        mint_and_install(key, host, result, opts)
    end
  end

  defp mint_and_install(key, host, result, opts) do
    kind = Keyword.get(opts, :agent_kind) || "claude"

    with {:ok, _row, plaintext} <-
           Tokens.mint(key.userId, host.id, result.pane,
             session_name: result.session,
             agent_kind: kind
           ),
         {:ok, installed} <-
           Installer.install(host, key.userId,
             token: plaintext,
             pane: result.pane,
             session: result.session,
             agent_kind: kind,
             username: "key:" <> key.keyPrefix
           ) do
      %{hooksInstalled: true, hooksVersion: installed.version}
    else
      {:error, reason} -> hooks_error(reason)
    end
  rescue
    error -> hooks_error(Exception.message(error))
  end

  defp hooks_error(reason) do
    message = if is_binary(reason), do: reason, else: inspect(reason)
    Logger.warning("agent hook install skipped/failed: #{message}")
    %{hooksInstalled: false, hooksError: message}
  end

  # The audit actor is the KEY, not just the user: with several agent keys per person, "the
  # user did it" is not an answer anybody can act on.
  #
  # The caller's IP travels in `opts`. It was lost when this moved out of the controller — the
  # controller had a conn and this does not — and for a credential used by MACHINES, *which*
  # machine used it is close to the only forensic question worth asking. A context that cannot
  # see a conn must be handed what it needs, not quietly do without it.
  defp audit(key, host, action, resource_name, details, opts) do
    Audit.log(%{id: key.userId, username: "key:" <> key.keyPrefix}, action, "host", %{
      resource_id: to_string(host.id),
      resource_name: resource_name,
      details: Jason.encode!(Map.put(details, :apiKey, key.keyPrefix)),
      ip_address: Keyword.get(opts, :client_ip),
      user_agent: Keyword.get(opts, :user_agent, "api-key")
    })
  end
end
