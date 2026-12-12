defmodule Termelix.Schema.AgentInputRequest do
  @moduledoc """
  The `agent_input_requests` table — one durable row per blocked pane awaiting an answer.

  Struct keys are camelCase (the wire shape the SPA and the agent API share) over snake_case
  `source:` columns, the convention every schema here follows. Autoincrement integer PK;
  timestamps are TEXT ISO-8601 strings (no `timestamps()` macro), `options` is a JSON string.

  A row is "live" while `status` is `pending` or `acknowledged` — those are the only states in
  which it can still be answered. Every other status is terminal: `answered`, `superseded`,
  `resolved_in_terminal`, `dismissed`, `expired`.
  """
  use Ecto.Schema

  @type t :: %__MODULE__{}

  @live_statuses ~w(pending acknowledged)

  @primary_key {:id, :id, autogenerate: true}
  schema "agent_input_requests" do
    field :userId, :string, source: :user_id
    field :hostId, :integer, source: :host_id
    field :paneId, :string, source: :pane_id
    field :sessionName, :string, source: :session_name
    field :window, :string
    field :promptText, :string, source: :prompt_text
    field :options, :string
    field :status, :string
    field :acknowledgedAt, :string, source: :acknowledged_at
    field :answeredAt, :string, source: :answered_at
    field :answeredChoice, :string, source: :answered_choice
    field :resolution, :string
    field :createdAt, :string, source: :created_at
    field :updatedAt, :string, source: :updated_at
  end

  @doc "The statuses in which an item is still answerable."
  @spec live_statuses() :: [String.t()]
  def live_statuses, do: @live_statuses

  @doc "Whether an item (or its status string) is still answerable."
  @spec live?(t() | String.t()) :: boolean()
  def live?(%__MODULE__{status: status}), do: status in @live_statuses
  def live?(status) when is_binary(status), do: status in @live_statuses
end
