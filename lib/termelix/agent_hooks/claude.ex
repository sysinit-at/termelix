defmodule Termelix.AgentHooks.Claude do
  @moduledoc """
  The `Termelix.AgentHooks.Normalizer` implementation for Claude Code's hook events.

  Claude Code fires named hooks across a turn's lifecycle. The mapping to our agent-agnostic
  phases, with the reasoning that matters:

    * `UserPromptSubmit` -> `:working`, `new_turn?: true` — a turn just began. The `new_turn?`
      flag is what lets a fresh prompt overwrite a `:ready` the done-holdoff is protecting.
    * `PreToolUse` / `PostToolUse` -> `:working` (carrying the tool name) — mid-task activity.
    * `Notification` -> `:awaiting_approval`, carrying the prompt and any parsed options — the
      agent is blocked on a human decision. This is the event that creates an inbox item, and
      doing it from the hook is strictly better than a screen scrape: it is the tool telling us
      what it is asking, not us guessing from redrawn terminal text.
    * `Stop` -> `:ready` — the turn ENDED and the agent is waiting for the next instruction. This
      is the signal the whole feature exists for; the heuristic cannot produce it. `interrupted`
      rides along when the payload says the user stopped it rather than the agent finishing.
    * `SubagentStop` -> `:working` — a SUBagent finished; the parent turn is still going, so the
      pane is NOT ready. Mapping this to `:ready` would report a pane done while it is mid-task.
    * `SessionStart` -> `:working` — the CLI came up and is live.
    * `SessionEnd` -> `:session_end` — the CLI is exiting; ingestion tears the pane state down.

  Anything else is `:ignore`. The token's `agent_kind` selects this module, so no `== "claude"`
  test appears anywhere else.
  """
  @behaviour Termelix.AgentHooks.Normalizer

  alias Termelix.Utf8

  @max_prompt_bytes 8_192
  @max_options 6
  @max_label 200

  @doc """
  Every event name this normalizer maps to a phase.

  Exists so `Termelix.AgentHooks.Installer` subscribes to exactly this set rather than to a second
  copy of the list that can drift from `phase_for/1` without anything noticing. Order is the
  lifecycle order, not alphabetical — this list is read by people.
  """
  @spec events() :: [String.t()]
  def events do
    ~w(SessionStart UserPromptSubmit PreToolUse PostToolUse Notification SubagentStop Stop SessionEnd)
  end

  @impl true
  def normalize(payload) when is_map(payload) do
    case phase_for(payload["event"]) do
      nil ->
        :ignore

      {:awaiting_approval, _} ->
        # `Notification` is NOT only a permission prompt. Claude Code also fires it for idle
        # reminders, authentication notices and elicitations, and treating all of them as "blocked
        # on a human" pages someone — and creates an inbox item they cannot answer — for an agent
        # that is merely idle. Widening a match to be safe is the unsafe direction here, so this
        # recognises a CLOSED set of permission shapes and ignores anything else. A permission
        # prompt that stops being recognised costs us a hook-derived item and falls back to the
        # screen classifier; an unrecognised idle notice costs a false alarm, which is worse.
        if permission_notification?(payload) do
          {:ok, build(payload, :awaiting_approval, false)}
        else
          :ignore
        end

      {phase, new_turn?} ->
        {:ok, build(payload, phase, new_turn?)}
    end
  end

  def normalize(_payload), do: :ignore

  # A permission prompt either says so in an explicit type field, or carries the parsed options of
  # a choice dialog. Anything else — an idle nudge, an auth notice — is not a decision we can put
  # in front of a human as answerable.
  @permission_types ~w(permission tool_permission toolpermission permissionrequest elicitation)

  # Claude Code does not (today) label the notification kind in a field we can rely on, so the
  # message itself is part of the closed set: a permission prompt asks for permission/approval, the
  # idle nudge says it is waiting for input. Matched as a CLOSED set of permission phrasings —
  # anything unrecognised is ignored, so a new notification kind costs a missed hook item (the
  # screen classifier still sees a real prompt) rather than a false alarm nobody can answer.
  # The exact taxonomy is dogfood-verifiable on a live agent; until then this errs quiet.
  @permission_message ~r/\b(permission|approve|approval|allow|authorize|authorise|confirm)\b/i

  defp permission_notification?(payload) do
    type =
      payload
      |> Map.get("notificationType", payload["notification_type"] || payload["type"])
      |> to_string()
      |> String.downcase()
      |> String.replace(~r/[^a-z_]/, "")

    text = to_string(payload["prompt"] || payload["message"] || payload["title"] || "")

    cond do
      type in @permission_types -> true
      is_list(payload["options"]) and payload["options"] != [] -> true
      Regex.match?(@permission_message, text) -> true
      true -> false
    end
  end

  # {phase, new_turn?}
  defp phase_for("UserPromptSubmit"), do: {:working, true}
  defp phase_for("PreToolUse"), do: {:working, false}
  defp phase_for("PostToolUse"), do: {:working, false}
  defp phase_for("Notification"), do: {:awaiting_approval, false}
  defp phase_for("Stop"), do: {:ready, false}
  defp phase_for("SubagentStop"), do: {:working, false}
  defp phase_for("SessionStart"), do: {:working, false}
  defp phase_for("SessionEnd"), do: {:session_end, false}
  defp phase_for(_other), do: nil

  defp build(payload, phase, new_turn?) do
    %{
      phase: phase,
      tool: string_or_nil(payload["tool"]),
      prompt: prompt_for(phase, payload),
      options: options_for(phase, payload),
      session_id: string_or_nil(payload["sessionId"]),
      new_turn?: new_turn?,
      interrupted: interrupted?(payload),
      seq: integer_or_nil(payload["seq"]),
      ts: integer_or_nil(payload["ts"])
    }
  end

  # Only an approval carries a prompt worth storing; a mid-tool `:working` prompt would just be
  # noise on the item nobody creates for it.
  defp prompt_for(:awaiting_approval, payload) do
    payload["prompt"] |> string_or_nil() |> truncate(@max_prompt_bytes)
  end

  defp prompt_for(_phase, _payload), do: nil

  defp options_for(:awaiting_approval, payload), do: coerce_options(payload["options"])
  defp options_for(_phase, _payload), do: []

  defp coerce_options(list) when is_list(list) do
    list
    |> Enum.flat_map(&option/1)
    |> Enum.take(@max_options)
  end

  defp coerce_options(_other), do: []

  defp option(%{"n" => n, "label" => label}) when is_integer(n) and is_binary(label),
    do: [%{n: n, label: truncate(label, @max_label)}]

  defp option(%{n: n, label: label}) when is_integer(n) and is_binary(label),
    do: [%{n: n, label: truncate(label, @max_label)}]

  defp option(_other), do: []

  # Claude signals a user interrupt in the Stop payload. Be permissive about how it is spelled.
  defp interrupted?(payload) do
    payload["interrupted"] == true or payload["stopReason"] == "interrupted"
  end

  defp string_or_nil(value) when is_binary(value), do: if(value == "", do: nil, else: value)
  defp string_or_nil(_value), do: nil

  defp integer_or_nil(value) when is_integer(value), do: value

  defp integer_or_nil(value) when is_binary(value) do
    case Integer.parse(value) do
      {n, _} -> n
      _ -> nil
    end
  end

  defp integer_or_nil(_value), do: nil

  defp truncate(nil, _max), do: nil

  defp truncate(text, max) when is_binary(text) do
    if byte_size(text) > max do
      # A byte-offset cut can land mid-codepoint, and the result becomes `promptText` —
      # eventually Jason-encoded by the inbox's SSE/REST/MCP paths, which raise on the first
      # invalid byte. `Utf8.sanitize/1` finds the longest valid-UTF8 prefix of the truncated
      # slice and reports the (possibly incomplete) trailing bytes as the held tail; dropping
      # that tail is exactly "truncate", just on a codepoint boundary instead of a byte one.
      text
      |> binary_part(0, max)
      |> Utf8.sanitize()
      |> elem(0)
    else
      text
    end
  end
end
