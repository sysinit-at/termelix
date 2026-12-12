defmodule Termelix.AgentInbox do
  @moduledoc """
  The awaiting-input inbox: a durable, answerable queue of blocked panes.

  `Termelix.Tmux.Activity` already decides a pane is `:awaiting_input` and
  `Termelix.Tmux.Watcher` already publishes the transition. On its own that is a fleeting event
  — it reaches a human only if one happens to be watching the exact moment it fires, and it
  reaches an agent not at all. This context turns the event into an **item**: a row an agent or
  a human can list, answer *deterministically*, acknowledge, and dismiss — and that survives
  the browser being closed, so a notification can carry it to someone who is away.

  ## What lives here

    * create / supersede — one live item per `(user, host, pane)`; a NEW prompt at a pane that
      already has a live item supersedes the old one (Codeman's "a new prompt supersedes").
    * answer — the deterministic part. Before a single keystroke is sent the pane is
      **re-captured** and compared to the stored dialog; if it no longer matches (the option is
      gone, the prompt changed, a human answered it at the keyboard) the answer is refused with
      `:answer_conflict` and the item is marked `resolved_in_terminal`. A digit is never sent at
      a dialog that is no longer there.
    * acknowledge / dismiss — "I looked at it" (stops alerting, still answerable) and "this
      needs no answer" (done), kept distinct from answering on purpose.
    * expire — a 12h TTL sweep so an item nobody ever answered does not live forever.
    * the menu-option parser — pure, so it is arguable in a test against real captured dialogs.

  ## The durability boundary (stated honestly)

  An item is only ever created if SOME interest kept the `(user, host)` watcher alive up to the
  instant the pane entered `:awaiting_input`: either a browser holding `/events`, or an agent
  that established interest through the inbox API. A host with no interest for the prior 120s
  has no watcher, so the transition is missed until interest resumes and
  `Termelix.AgentInbox.Consumer`'s backfill runs. Full "catch it at 3am with nobody watching"
  durability needs sustained watcher interest and is a documented follow-up — it is deliberately
  NOT built here.

  ## Ownership

  Every mutation is scoped by `user_id`; a `user_id` that does not own the item id gets
  `:inbox_item_not_found`, the same answer as a genuinely missing id, so the inbox cannot be
  used to probe which item ids exist.
  """
  import Ecto.Query

  require Logger

  alias Termelix.Alerts
  alias Termelix.Alerts.Notifier
  alias Termelix.Hosts
  alias Termelix.RateLimiter
  alias Termelix.Repo
  alias Termelix.Schema.AgentInputRequest, as: Item
  alias Termelix.Tmux.Orchestrator

  @ttl_seconds 12 * 60 * 60

  # The consumers' registry (keys are user ids) also holds the answer claims, `{:answering, id}`.
  @claims Termelix.AgentInbox.Registry

  @typedoc "How an answer is delivered to the pane."
  @type choice :: {:option, pos_integer()} | {:text, String.t()} | :dismiss

  # --- topic ------------------------------------------------------------------

  @doc "PubSub topic carrying one user's `{:agent_input_needed, _}` / `{:agent_input_resolved, _}`."
  @spec topic(String.t()) :: String.t()
  def topic(user_id), do: "agent_inbox:#{user_id}"

  # --- reads ------------------------------------------------------------------

  @doc """
  A user's live items (pending + acknowledged), oldest first. Runs the TTL sweep first, so a
  stale item is never listed as answerable.
  """
  @spec list_pending(String.t()) :: [Item.t()]
  def list_pending(user_id) do
    expire_stale(user_id)

    Repo.all(
      from i in Item,
        where: i.userId == ^user_id and i.status in ^Item.live_statuses(),
        order_by: [asc: i.id]
    )
  end

  @doc "One live item owned by the user, or nil."
  @spec get_live(String.t(), integer()) :: Item.t() | nil
  def get_live(user_id, item_id) do
    Repo.one(
      from i in Item,
        where: i.userId == ^user_id and i.id == ^item_id and i.status in ^Item.live_statuses()
    )
  end

  @doc "Distinct host ids the user has a live item on — what the consumer keeps watchers alive for."
  @spec live_host_ids(String.t()) :: [integer()]
  def live_host_ids(user_id) do
    Repo.all(
      from i in Item,
        where: i.userId == ^user_id and i.status in ^Item.live_statuses(),
        distinct: true,
        select: i.hostId
    )
  end

  # --- create / supersede -----------------------------------------------------

  @doc """
  Record that `pane_id` on `host_id` is awaiting input, creating an item or superseding a live
  one that carried a DIFFERENT prompt.

  `attrs` may carry `:session_name`, `:window`, `:prompt_text`, and `:options` (a list of
  `%{n, label}` from `parse_options/1`). A `nil` `:prompt_text` is treated as "no new
  information" and never supersedes an existing item — a transient re-observation whose capture
  failed must not throw away a good item.

  Returns `{:ok, item, :created | :superseded | :unchanged}`.
  """
  @spec observe_awaiting(String.t(), integer(), String.t(), map()) ::
          {:ok, Item.t(), :created | :superseded | :unchanged}
  def observe_awaiting(user_id, host_id, pane_id, attrs \\ %{}) do
    case find_live(user_id, host_id, pane_id) do
      nil ->
        case insert_item(user_id, host_id, pane_id, attrs) do
          {:ok, item} ->
            on_created(item)
            {:ok, item, :created}

          {:error, :conflict} ->
            # Lost a create race: another caller (a second hook event for the same pane,
            # landing on a different pooled connection) inserted the live item between our
            # find_live and our insert — the partial unique index caught it. Re-run: find_live
            # now sees that row and we take the `existing` branch below against it, instead of
            # producing a duplicate live item.
            observe_awaiting(user_id, host_id, pane_id, attrs)
        end

      existing ->
        if same_prompt?(existing, attrs) do
          {:ok, existing, :unchanged}
        else
          resolved_old = resolve(existing, "superseded")
          broadcast(user_id, {:agent_input_resolved, to_resolved_event(resolved_old)})

          case insert_item(user_id, host_id, pane_id, attrs) do
            {:ok, item} ->
              on_created(item)
              {:ok, item, :superseded}

            {:error, :conflict} ->
              # Lost the supersede race the same way; re-run against whichever row won.
              observe_awaiting(user_id, host_id, pane_id, attrs)
          end
        end
    end
  end

  @doc """
  Improve a live item's prompt text / options from a fuller re-capture, WITHOUT re-notifying.

  The first capture can land while the dialog is still painting; the consumer schedules one
  re-capture and calls this. It re-broadcasts `agent_input_needed` (same id) so a subscribed
  client updates in place, but sends no new notification — the alert already went out on create.
  """
  @spec enrich(String.t(), integer(), String.t() | nil, [map()]) :: :ok
  def enrich(_user_id, _item_id, nil, _options), do: :ok

  def enrich(user_id, item_id, prompt_text, options) do
    case get_live(user_id, item_id) do
      nil ->
        :ok

      item ->
        if enrichment_changes?(item, prompt_text, options) do
          updated =
            update_item(item, %{
              promptText: prompt_text,
              options: encode_options(options)
            })

          broadcast(user_id, {:agent_input_needed, to_event(updated)})
        end

        :ok
    end
  end

  # --- answer / acknowledge / dismiss -----------------------------------------

  @doc """
  Answer a live item deterministically.

  `choice` is `{:option, n}` | `{:text, string}` | `:dismiss`. Before anything is sent the pane
  is re-captured and compared to the stored dialog:

    * a transport error on the capture is INCONCLUSIVE — the item stays answerable and the
      failure is returned, never resolved (fail-safe: we do not resolve on a capture we could
      not take).
    * a dialog that no longer matches (`{:option, n}`'s option n is gone; or — for `{:text, _}`
      and `:dismiss` — the pane is no longer awaiting input, or IS awaiting input but for a
      DIFFERENT prompt than the one the item recorded) resolves the item as
      `resolved_in_terminal` and returns `:answer_conflict` — the first and only 409 on this
      surface. NO keystroke is sent.
    * a match delivers the keys through the audited, rate-limited send path: `{:option, n}`
      sends the digit with **no Enter** (a menu answer never carries `\\r`), `{:text, s}` sends
      the text then Enter, `:dismiss` sends Escape. The item is marked `answered`.

  One answer per item at a time. Two calls for one item (a human in the SPA and the agent over
  MCP, a double click, a client retry) would both take the re-capture before either had typed,
  both see the dialog, and both type; the second copy lands in whatever prompt comes next. The
  second call gets `:answer_in_progress` (409) and sends nothing. The claim is a `Registry` entry
  of the calling process, so it ends with the call and with a crash, and the item's status never
  holds a half-done state.

  `opts` carries `:actor` (`%{id, username}` for the audit row) and `:client_ip` / `:user_agent`.
  """
  @spec answer(String.t(), integer(), choice(), keyword()) :: {:ok, Item.t()} | {:error, term()}
  def answer(user_id, item_id, choice, opts \\ []) do
    claim = {:answering, item_id}

    case Registry.register(@claims, claim, nil) do
      {:ok, _owner} ->
        try do
          answer_claimed(user_id, item_id, choice, opts)
        after
          Registry.unregister(@claims, claim)
        end

      {:error, {:already_registered, _pid}} ->
        {:error, :answer_in_progress}
    end
  end

  # The item is read inside the claim: a call that waited behind another one's answer must see
  # the item that answer left.
  defp answer_claimed(user_id, item_id, choice, opts) do
    with {:ok, item} <- fetch_live(user_id, item_id),
         {:ok, host} <- Hosts.fetch_for_connect(item.hostId, user_id),
         {:ok, capture} <- recapture(host, item.paneId) do
      if dialog_matches?(capture, choice, item) do
        deliver(user_id, item, host, choice, opts)
      else
        # The prompt is gone or changed — a human answered it at the keyboard, or a newer dialog
        # replaced it. Resolve it as terminal-answered and refuse; never send a digit at a
        # dialog that is no longer there.
        resolved = resolve(item, "resolved_in_terminal")
        broadcast(user_id, {:agent_input_resolved, to_resolved_event(resolved)})
        {:error, :answer_conflict}
      end
    end
  end

  @doc """
  Acknowledge a live item: "I looked at it." Sets `acknowledged` + `acknowledged_at`, stops it
  ALERTING (there is no re-notify), and keeps it answerable. Acknowledge is not resolve.
  """
  @spec acknowledge(String.t(), integer()) :: {:ok, Item.t()} | {:error, :inbox_item_not_found}
  def acknowledge(user_id, item_id) do
    with {:ok, item} <- fetch_live(user_id, item_id) do
      changes =
        %{status: "acknowledged"}
        |> maybe_stamp_acknowledged(item)

      {:ok, update_item(item, changes)}
    end
  end

  @doc "Dismiss a live item: the human decides it needs no answer. Terminal, and broadcasts resolved."
  @spec dismiss(String.t(), integer()) :: {:ok, Item.t()} | {:error, :inbox_item_not_found}
  def dismiss(user_id, item_id) do
    with {:ok, item} <- fetch_live(user_id, item_id) do
      resolved = resolve(item, "dismissed")
      broadcast(user_id, {:agent_input_resolved, to_resolved_event(resolved)})
      {:ok, resolved}
    end
  end

  @doc """
  Move a user's live items older than the 12h TTL to `expired`, broadcasting resolved for each.
  Returns how many were expired. Driven on read and by the consumer's maintenance tick.
  """
  @spec expire_stale(String.t()) :: non_neg_integer()
  def expire_stale(user_id) do
    cutoff = iso(DateTime.add(DateTime.utc_now(), -@ttl_seconds, :second))

    stale =
      Repo.all(
        from i in Item,
          where:
            i.userId == ^user_id and i.status in ^Item.live_statuses() and i.createdAt < ^cutoff
      )

    Enum.each(stale, fn item ->
      resolved = resolve(item, "expired")
      broadcast(user_id, {:agent_input_resolved, to_resolved_event(resolved)})
    end)

    length(stale)
  end

  # --- prompt text extraction (pure) ------------------------------------------

  @doc """
  The trailing block of a captured screen — the last few non-blank lines, which is where a
  prompt lives — rather than the full scrollback. This is what `promptText` is built from at
  create/enrich time (`Consumer.backfill_host/3`, `Consumer.capture_prompt/4`), and what
  `answer/4` re-derives from a fresh recapture to check a `{:text, _}`/`:dismiss` answer against
  the SAME prompt the item was raised for, not merely "some prompt is on screen".
  """
  @spec clean_prompt(String.t() | nil) :: String.t() | nil
  def clean_prompt(nil), do: nil

  def clean_prompt(text) do
    lines =
      text
      |> String.split(~r/\r?\n/)
      |> Enum.reverse()
      |> Enum.drop_while(&(String.trim(&1) == ""))
      |> Enum.reverse()

    case Enum.take(lines, -15) do
      [] -> nil
      kept -> kept |> Enum.join("\n") |> nil_if_blank()
    end
  end

  defp nil_if_blank(text), do: if(String.trim(text) == "", do: nil, else: text)

  # --- menu-option parsing (pure) ---------------------------------------------

  # `^ optional marker, optional space, a single digit, `.` or `)`, space, a non-blank label`.
  # `/u` because the selection marker is `❯`.
  @option_re ~r/^\s*[>❯]?\s*(\d)[.)]\s+(\S.*?)\s*$/u
  @max_label 120
  @max_options 6
  @min_options 2
  @max_gap 3

  @doc """
  Parse the last complete block of consecutive numbered menu options from captured screen text.

  Finds runs of lines like `1. Yes` / `❯ 2) No`, whose digits run `1..N` consecutively, with
  2..6 options, each label ≤120 chars, tolerating up to 3 non-matching lines inside the block
  (a dialog often puts blank or wrapped lines between choices). Returns the LAST such block as
  `[%{n: integer, label: string}]`, or `[]` when nothing qualifies — an unparseable prompt (a
  `[y/N]`, a free-text question) yields `[]`, and the item still exists with its prompt text.
  """
  @spec parse_options(term()) :: [%{n: pos_integer(), label: String.t()}]
  def parse_options(text) when is_binary(text) do
    text
    |> String.split(~r/\r?\n/)
    |> Enum.with_index()
    |> Enum.flat_map(&match_option/1)
    |> build_blocks()
    |> Enum.filter(&valid_block?/1)
    |> List.last()
    |> case do
      nil -> []
      block -> Enum.map(block, &%{n: &1.n, label: &1.label})
    end
  end

  def parse_options(_text), do: []

  defp match_option({line, idx}) do
    case Regex.run(@option_re, line) do
      [_, digit, label] when byte_size(label) <= @max_label ->
        [%{idx: idx, n: String.to_integer(digit), label: label}]

      _ ->
        []
    end
  end

  # Fold the matched option lines into blocks. A block starts at a line whose digit is 1 and
  # extends while each next match is exactly one higher and within `@max_gap` lines of the last.
  # A stray `1` starts a fresh block; the newest block sits at the head of the accumulator.
  defp build_blocks(matches) do
    matches
    |> Enum.reduce([], fn m, blocks ->
      case blocks do
        [current | rest] ->
          last = List.last(current)

          cond do
            m.n == last.n + 1 and m.idx - last.idx - 1 <= @max_gap and
                length(current) < @max_options ->
              [current ++ [m] | rest]

            m.n == 1 ->
              [[m], current | rest]

            true ->
              blocks
          end

        [] ->
          if m.n == 1, do: [[m]], else: []
      end
    end)
    |> Enum.reverse()
  end

  defp valid_block?(block), do: length(block) >= @min_options and length(block) <= @max_options

  # --- private: matching ------------------------------------------------------

  defp recapture(host, pane) do
    case Orchestrator.capture(host, pane, lines: 200) do
      {:ok, result} -> {:ok, result}
      # Inconclusive: a blipped transport is not evidence the dialog is gone. Surface it as a
      # host-reach error (502) and leave the item answerable — do NOT resolve on a failed capture.
      {:error, reason} -> {:error, {:ssh, reason}}
    end
  end

  # `{:option, n}` is validated against the screen itself: is option n still there? This is
  # independent of the activity verdict, because a numbered menu whose last line is a choice
  # ("2. No") does not classify as `:awaiting_input` at all — the option-presence check is the
  # honest test, and it also catches "a human already picked one" (the menu is gone, so
  # `parse_options` finds nothing).
  defp dialog_matches?(%{text: text}, {:option, n}, item) do
    option_present?(text, n, decode_options(item.options))
  end

  # Text and dismiss target a classifier-detected prompt (`Password:`, `Username for …`, a
  # trailing question). Activity alone only proves SOME prompt is on screen — not that it is the
  # one this item was raised for, so a stale item at a pane a human has since driven to a
  # different prompt would otherwise have its answer typed into whatever is there now. The
  # stored `promptText` is compared against the same trailing-block extraction it was built
  # from (`clean_prompt/1`), normalized the same way `same_prompt?/2` compares it at create time.
  defp dialog_matches?(%{activity: activity, text: text}, _choice, item) do
    activity == :awaiting_input and normalize(item.promptText) == normalize(clean_prompt(text))
  end

  defp option_present?(text, n, stored_options) do
    fresh = parse_options(text)

    case Enum.find(stored_options, &(&1.n == n)) do
      # Stored had no parse for n (options were empty/unparseable): accept if the screen now
      # shows option n.
      nil -> Enum.any?(fresh, &(&1.n == n))
      stored -> Enum.any?(fresh, &(&1.n == n and &1.label == stored.label))
    end
  end

  # --- private: delivery ------------------------------------------------------

  defp deliver(user_id, item, host, choice, opts) do
    with :ok <- budget(user_id, item.hostId),
         :ok <- Orchestrator.send_keys(host, item.paneId, keys_for_choice(choice)) do
      answered = mark_answered(item, choice)
      audit_answer(user_id, item, choice, opts)
      broadcast(user_id, {:agent_input_resolved, to_resolved_event(answered)})
      {:ok, answered}
    end
  end

  # A menu answer carries NO Enter — the digit selects and the tool acts; sending `\r` would
  # answer and submit in one step, which is wrong for a prompt a human may still want to edit.
  defp keys_for_choice({:option, n}), do: [{:literal, Integer.to_string(n)}]
  defp keys_for_choice({:text, text}), do: [{:literal, text}, :enter]
  defp keys_for_choice(:dismiss), do: [:escape]

  defp budget(user_id, host_id) do
    case RateLimiter.check_orchestrate(user_id, host_id) do
      :ok ->
        RateLimiter.record_orchestrate(user_id, host_id)
        :ok

      {:error, _retry_after} ->
        {:error, :rate_limited}
    end
  end

  # The CHOICE, never the text: `{:text, s}` may be a password answer, so the audit records that
  # a text answer was sent, not what it was.
  defp audit_answer(user_id, item, choice, opts) do
    actor = Keyword.get(opts, :actor) || %{id: user_id, username: user_id}

    Termelix.Audit.log(actor, "agent_inbox_answer", "host", %{
      resource_id: to_string(item.hostId),
      resource_name: item.paneId,
      details: Jason.encode!(%{itemId: item.id, choice: choice_summary(choice)}),
      ip_address: Keyword.get(opts, :client_ip),
      user_agent: Keyword.get(opts, :user_agent, "inbox")
    })
  end

  defp choice_summary({:option, n}), do: "option:#{n}"
  defp choice_summary({:text, _text}), do: "text"
  defp choice_summary(:dismiss), do: "dismiss"

  # --- private: rows ----------------------------------------------------------

  defp find_live(user_id, host_id, pane_id) do
    Repo.one(
      from i in Item,
        where:
          i.userId == ^user_id and i.hostId == ^host_id and i.paneId == ^pane_id and
            i.status in ^Item.live_statuses(),
        order_by: [desc: i.id],
        limit: 1
    )
  end

  defp fetch_live(user_id, item_id) do
    case get_live(user_id, item_id) do
      nil -> {:error, :inbox_item_not_found}
      item -> {:ok, item}
    end
  end

  # Returns `{:ok, item}`, or `{:error, :conflict}` when the partial unique index on
  # `(user_id, host_id, pane_id) WHERE status IN ('pending', 'acknowledged')` rejects a
  # concurrent duplicate — `observe_awaiting/4` re-reads and takes the `existing` branch
  # against whichever row won instead of raising.
  defp insert_item(user_id, host_id, pane_id, attrs) do
    now = iso_now()

    %Item{}
    |> Ecto.Changeset.change(%{
      userId: user_id,
      hostId: host_id,
      paneId: pane_id,
      sessionName: attrs[:session_name],
      window: attrs[:window],
      promptText: attrs[:prompt_text],
      options: encode_options(attrs[:options]),
      status: "pending",
      createdAt: now,
      updatedAt: now
    })
    # SQLite reports a multi-column UNIQUE violation by column list, not by index name (see
    # `Ecto.Adapters.SQLite3.Connection.constraint_name_hack/1`), so this must use Ecto's
    # DEFAULT constraint name (source columns joined with "_index") rather than the migration's
    # own index name — same reasoning as `Schema.TicketRequest.changeset/2`'s
    # `unique_constraint([:requesterId, :hostId])`.
    |> Ecto.Changeset.unique_constraint([:userId, :hostId, :paneId])
    |> Repo.insert()
    |> case do
      {:ok, item} ->
        {:ok, item}

      {:error, changeset} ->
        if live_pane_conflict?(changeset) do
          {:error, :conflict}
        else
          # Unreachable in practice (every field is supplied internally) — mirror the
          # previous `{:ok, item} = ... |> Repo.insert()` crash semantics for anything but
          # the live-pane race.
          raise Ecto.InvalidChangesetError, changeset: changeset, action: :insert
        end
    end
  end

  defp live_pane_conflict?(changeset) do
    Enum.any?(changeset.errors, fn
      {:userId, {"has already been taken", _}} -> true
      _ -> false
    end)
  end

  defp update_item(item, changes) do
    {:ok, updated} =
      item
      |> Ecto.Changeset.change(Map.put(changes, :updatedAt, iso_now()))
      |> Repo.update()

    updated
  end

  defp mark_answered(item, choice) do
    update_item(item, %{
      status: "answered",
      answeredAt: iso_now(),
      answeredChoice: choice_summary(choice),
      resolution: "answered"
    })
  end

  # Terminal states other than `answered`: superseded / resolved_in_terminal / dismissed / expired.
  defp resolve(item, status) do
    update_item(item, %{status: status, resolution: status})
  end

  defp maybe_stamp_acknowledged(changes, %Item{acknowledgedAt: nil}),
    do: Map.put(changes, :acknowledgedAt, iso_now())

  defp maybe_stamp_acknowledged(changes, _item), do: changes

  defp same_prompt?(_existing, %{prompt_text: nil}), do: true
  defp same_prompt?(_existing, attrs) when not is_map_key(attrs, :prompt_text), do: true

  defp same_prompt?(existing, %{prompt_text: new}),
    do: normalize(existing.promptText) == normalize(new)

  defp enrichment_changes?(item, prompt_text, options) do
    normalize(item.promptText) != normalize(prompt_text) or
      decode_options(item.options) != normalize_options(options)
  end

  defp normalize(nil), do: ""
  defp normalize(text) when is_binary(text), do: String.trim(text)

  # --- private: notification + broadcast --------------------------------------

  defp on_created(item) do
    broadcast(item.userId, {:agent_input_needed, to_event(item)})
    notify(item)
  end

  # Fan out OFF the caller's path: each channel is up to two 10s HTTP attempts, and the consumer
  # (or a request) must not block on someone's webhook. Only on create — an acknowledged or
  # re-observed item never re-notifies.
  defp notify(item) do
    host_name = Alerts.host_display_name(item.hostId) || "Host ##{item.hostId}"
    payload = notification_payload(item, host_name)

    item.userId
    |> Alerts.list_notification_channels()
    |> Enum.each(fn channel ->
      Task.Supervisor.start_child(Termelix.TaskSupervisor, fn ->
        Notifier.send_notification(channel, payload)
      end)
    end)
  rescue
    error ->
      Logger.warning("agent inbox notify failed: #{Exception.message(error)}")
      :ok
  end

  defp notification_payload(item, host_name) do
    %{
      hostName: host_name,
      hostId: item.hostId,
      paneId: item.paneId,
      ruleName: "Awaiting input",
      triggerType: "awaiting_input",
      message: prompt_summary(item.promptText),
      severity: "info"
    }
  end

  @default_summary "A command is waiting for input"

  defp prompt_summary(nil), do: @default_summary

  # Prefer the line carrying the actual question (a `?`, wherever it sits relative to the
  # options), falling back to the first non-blank line — the prompt text stored is a trailing
  # block, so both are close to the ask.
  defp prompt_summary(text) do
    lines =
      text
      |> String.split(~r/\r?\n/)
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))

    (Enum.find(lines, &String.contains?(&1, "?")) || List.first(lines) || @default_summary)
    |> truncate(140)
  end

  defp truncate(text, max) do
    if String.length(text) > max, do: String.slice(text, 0, max - 1) <> "…", else: text
  end

  defp broadcast(user_id, message) do
    Phoenix.PubSub.broadcast(Termelix.PubSub, topic(user_id), message)
  end

  # --- rendering --------------------------------------------------------------

  @doc "The `agent_input_needed` SSE payload for an item (camelCase, matching tmux_transition)."
  @spec to_event(Item.t()) :: map()
  def to_event(%Item{} = item) do
    %{
      id: item.id,
      hostId: item.hostId,
      paneId: item.paneId,
      sessionName: item.sessionName,
      window: item.window,
      prompt: item.promptText,
      options: decode_options(item.options),
      createdAt: item.createdAt
    }
  end

  @doc "The `agent_input_resolved` SSE payload for an item."
  @spec to_resolved_event(Item.t()) :: map()
  def to_resolved_event(%Item{} = item) do
    %{id: item.id, hostId: item.hostId, paneId: item.paneId, status: item.status}
  end

  @doc "The REST/agent JSON for an item — a flat camelCase map agents can parse without a union."
  @spec to_json(Item.t()) :: map()
  def to_json(%Item{} = item) do
    %{
      id: item.id,
      hostId: item.hostId,
      paneId: item.paneId,
      sessionName: item.sessionName,
      window: item.window,
      prompt: item.promptText,
      options: decode_options(item.options),
      status: item.status,
      acknowledgedAt: item.acknowledgedAt,
      answeredAt: item.answeredAt,
      answeredChoice: item.answeredChoice,
      createdAt: item.createdAt,
      updatedAt: item.updatedAt
    }
  end

  # --- options JSON -----------------------------------------------------------

  defp encode_options(nil), do: "[]"
  defp encode_options([]), do: "[]"

  defp encode_options(options) when is_list(options),
    do:
      options |> normalize_options() |> Enum.map(&%{n: &1.n, label: &1.label}) |> Jason.encode!()

  @doc false
  @spec decode_options(String.t() | nil) :: [%{n: pos_integer(), label: String.t()}]
  def decode_options(nil), do: []

  def decode_options(json) when is_binary(json) do
    case Jason.decode(json) do
      {:ok, list} when is_list(list) -> Enum.flat_map(list, &decoded_option/1)
      _ -> []
    end
  end

  defp decoded_option(%{"n" => n, "label" => label}) when is_integer(n) and is_binary(label),
    do: [%{n: n, label: label}]

  defp decoded_option(_other), do: []

  defp normalize_options(nil), do: []

  defp normalize_options(options) when is_list(options),
    do: Enum.flat_map(options, &normalize_option/1)

  defp normalize_option(%{n: n, label: label}) when is_integer(n) and is_binary(label),
    do: [%{n: n, label: label}]

  defp normalize_option(%{"n" => n, "label" => label}) when is_integer(n) and is_binary(label),
    do: [%{n: n, label: label}]

  defp normalize_option(_other), do: []

  defp iso_now, do: iso(DateTime.utc_now())
  defp iso(dt), do: dt |> DateTime.truncate(:second) |> DateTime.to_iso8601()
end
