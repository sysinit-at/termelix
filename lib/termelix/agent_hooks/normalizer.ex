defmodule Termelix.AgentHooks.Normalizer do
  @moduledoc """
  Turn one agent CLI's raw hook payload into the small, agent-agnostic shape the ingestion path
  reasons about — or `:ignore` for an event that carries no lifecycle change worth recording.

  A seam, not a switch. Every agent CLI names its lifecycle events differently; the rest of the
  pipeline must not know or care. `normalize/2` dispatches on `agent_kind` (which comes from the
  authenticated TOKEN, never the payload) to a module implementing this behaviour. Adding a
  second agent kind is a new module and one clause here — the reducer, the store, the classifier
  and the controller never mention an agent by name.
  """

  @typedoc """
  The agent-agnostic event.

    * `:phase` — `:working` | `:awaiting_approval` | `:ready` | `:crashed` | `:session_end`.
      `:session_end` is a signal, not a stored phase: ingestion deletes the pane's state and
      revokes its token on it.
    * `:new_turn?` — this event STARTS a fresh agent turn (a user prompt). It is the one event
      allowed to overwrite a held `:ready` (see the done-holdoff reducer).
    * `:interrupted` — the turn ended because the user interrupted it, not because the agent
      finished.
    * `:seq` / `:ts` — the CLI's own ordering hints, used to drop stragglers. Either may be nil.
  """
  @type normalized :: %{
          phase: :working | :awaiting_approval | :ready | :crashed | :session_end,
          tool: String.t() | nil,
          prompt: String.t() | nil,
          options: [%{n: pos_integer(), label: String.t()}],
          session_id: String.t() | nil,
          new_turn?: boolean(),
          interrupted: boolean(),
          seq: integer() | nil,
          ts: integer() | nil
        }

  @doc "Normalise one payload for this agent kind. `:ignore` drops the event without error."
  @callback normalize(payload :: map()) :: {:ok, normalized()} | :ignore

  @doc """
  Dispatch to the normaliser for `agent_kind`. An unknown kind yields `:ignore` — a token minted
  for an agent this server does not understand cannot inject state.
  """
  @spec normalize(String.t(), map()) :: {:ok, normalized()} | :ignore
  def normalize(agent_kind, payload) do
    case module(agent_kind) do
      nil -> :ignore
      mod -> mod.normalize(payload)
    end
  end

  # The capability table. One place agent kinds are named; nowhere else in the pipeline is.
  defp module("claude"), do: Termelix.AgentHooks.Claude
  defp module(_other), do: nil
end
