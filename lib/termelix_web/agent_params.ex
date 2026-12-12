defmodule TermelixWeb.AgentParams do
  @moduledoc """
  Wire params → context arguments, shared by the REST and MCP doors.

  Small on purpose, and shared on purpose: two doors parsing `until` differently is how one of
  them ends up accepting a state the other rejects.
  """

  alias Termelix.Tmux.Orchestrator

  @max_timeout_ms 900_000
  @default_timeout_ms 300_000

  @doc "`until` states, defaulting to what is actually observable."
  @spec until(term()) :: [atom() | String.t()]
  def until(nil), do: Orchestrator.default_until()
  def until(states) when is_list(states), do: Enum.map(states, &state/1)
  def until(state) when is_binary(state), do: until([state])
  def until(_other), do: Orchestrator.default_until()

  # `to_existing_atom`: these come off the wire, and an unbounded atom table is a memory leak
  # the caller controls. An unknown name stays a string and is rejected by name downstream.
  defp state(value) when is_binary(value) do
    String.to_existing_atom(value)
  rescue
    ArgumentError -> value
  end

  defp state(value), do: value

  @doc "A wait holds a connection, so the ceiling is a resource decision, not a preference."
  @spec timeout(term()) :: pos_integer()
  def timeout(ms), do: timeout_info(ms).effective

  @doc """
  The effective timeout, the value the caller requested, and whether the ceiling clamped it.

  A silent clamp reads as a wedged worker — a caller that asked for 20 minutes and sees the wait
  return at 15 has no way to tell "clamped" from "hung". So both doors echo `effective` and
  `clamped` back, and this is the one place that decides both, so REST and MCP cannot disagree.
  """
  @spec timeout_info(term()) :: %{
          requested: pos_integer() | nil,
          effective: pos_integer(),
          clamped: boolean()
        }
  def timeout_info(ms) when is_integer(ms) and ms > 0 do
    %{requested: ms, effective: min(ms, @max_timeout_ms), clamped: ms > @max_timeout_ms}
  end

  def timeout_info(ms) when is_binary(ms) do
    case Integer.parse(ms) do
      {int, _} -> timeout_info(int)
      :error -> %{requested: nil, effective: @default_timeout_ms, clamped: false}
    end
  end

  def timeout_info(_other), do: %{requested: nil, effective: @default_timeout_ms, clamped: false}

  @doc "A literal marker to wait for. Non-string input becomes `nil`, rejected by the context."
  @spec match(term()) :: String.t() | nil
  def match(value) when is_binary(value), do: value
  def match(_value), do: nil

  @doc """
  A supplied `regex` param, surfaced so the context can 400 it.

  Refused, never compiled: a caller-supplied pattern run against a live stream is a ReDoS the
  server would wear. An empty value counts as absent.
  """
  @spec regex(term()) :: String.t() | nil
  def regex(value) when is_binary(value) and value != "", do: value
  def regex(_value), do: nil

  @doc """
  Whether the caller opted out of the prompt-queue's pane-type gate (`allow_any_pane`).

  Off unless explicitly true, so an unknown/other pane is refused by default — the gate is the
  safe position, and a caller has to ask to leave it.
  """
  @spec allow_any_pane(term()) :: boolean()
  def allow_any_pane(value), do: value in [true, "true"]

  @doc """
  Whether the caller asked for the agent CLI's hook config to be installed on the host
  (`installHooks`).

  Off unless explicitly true. Installing writes to the remote user's `~/.claude/settings.json`,
  and a config edit nobody asked for is not something a defaulted-on flag should be able to
  cause — the caller has to say so.
  """
  @spec install_agent_hooks(term()) :: boolean()
  def install_agent_hooks(value), do: value in [true, "true"]

  @doc """
  Whether the caller asked for a dry run of a write verb (`dryRun`).

  `true` / `"true"` ask for one. Absent, `false` or `"false"` run the verb for real. Anything
  else is `:invalid`, which the verb refuses with a 400: a caller who meant "dry run" and
  spelled it `"yes"` must not get a real dispatch.
  """
  @spec dry_run(term()) :: boolean() | :invalid
  def dry_run(value) when value in [true, "true"], do: true
  def dry_run(value) when value in [nil, false, "false"], do: false
  def dry_run(_value), do: :invalid

  @doc """
  Which agent CLI's hooks to install (`agentKind`).

  A capability name, not an `== "claude"` test elsewhere: it selects the normalizer on the way in
  and the config builder on the way out. Only `claude` exists today, and an unknown name falls
  back to it rather than failing the session the caller actually asked for.
  """
  @spec agent_kind(term()) :: String.t()
  def agent_kind("claude"), do: "claude"
  def agent_kind(_other), do: "claude"

  @doc "Text plus named keys → the orchestrator's key list."
  @spec keys(term(), term()) :: [term()]
  def keys(text, named) do
    literal = if is_binary(text) and text != "", do: [{:literal, text}], else: []
    literal ++ Enum.map(List.wrap(named || []), &named_key/1)
  end

  defp named_key("enter"), do: :enter
  defp named_key("ctrl_c"), do: :ctrl_c
  defp named_key("escape"), do: :escape
  # Passed through unchanged so the context refuses it by name — silently dropping an
  # unrecognised key would send the rest and report success.
  defp named_key(other), do: other

  @doc """
  Parse an inbox answer choice from wire params (`%{"option" => n}` | `%{"text" => s}` |
  `%{"dismiss" => true}`).

  `dismiss` wins, then `option`, then `text` — a caller that sends more than one gets the most
  decisive. Anything unrecognised is `:invalid`, which the context refuses with `:invalid_choice`
  rather than guessing (a wrong guess at a live terminal is a keystroke that cannot be unsent).
  """
  @spec inbox_choice(map()) ::
          {:option, pos_integer()} | {:text, String.t()} | :dismiss | :invalid
  def inbox_choice(params) when is_map(params) do
    cond do
      truthy?(params["dismiss"]) ->
        :dismiss

      not is_nil(params["option"]) ->
        case to_int(params["option"]) do
          n when is_integer(n) and n > 0 -> {:option, n}
          _ -> :invalid
        end

      is_binary(params["text"]) and params["text"] != "" ->
        {:text, params["text"]}

      true ->
        :invalid
    end
  end

  def inbox_choice(_params), do: :invalid

  defp truthy?(true), do: true
  defp truthy?("true"), do: true
  defp truthy?(_other), do: false

  @doc """
  The grace scope a human chose when approving (Feature 4): `"all_hosts"` widens the grace to every
  host the key names; anything else (including absent) is `"this_host"` — the safe, narrow default.
  """
  @spec approval_scope(term()) :: String.t()
  def approval_scope("all_hosts"), do: "all_hosts"
  def approval_scope(_other), do: "this_host"

  @doc false
  @spec to_int(term()) :: integer() | nil
  def to_int(value) when is_integer(value), do: value

  def to_int(value) when is_binary(value) do
    case Integer.parse(value) do
      {int, _} -> int
      :error -> nil
    end
  end

  def to_int(_value), do: nil
end
