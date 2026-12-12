defmodule Termelix.Repo.Migrations.AddAgentInputRequestsLivePaneUniqueIndex do
  @moduledoc """
  `Termelix.AgentInbox.observe_awaiting/4` was check-then-insert with nothing in the schema
  stopping two concurrent callers (two hook events for one pane, landing on different pooled DB
  connections) from both seeing no live item and both inserting one — two live items, two
  notifications, for a single prompt.

  The **partial UNIQUE INDEX on `(user_id, host_id, pane_id) WHERE status IN ('pending',
  'acknowledged')`** enforces "at most one live item per pane" atomically: a concurrent duplicate
  insert loses to the index, and `AgentInbox.insert_item/4` maps that to a re-read that lands on
  the `existing` branch of `observe_awaiting/4` instead of raising. The status list matches
  `Termelix.Schema.AgentInputRequest.live_statuses/0` exactly — a change there must update this
  index too. It is partial so that answered/superseded/dismissed/expired history never blocks a
  fresh prompt on the same pane.

  Named `agent_input_requests_user_id_host_id_pane_id_index` — Ecto's DEFAULT
  `unique_constraint([:userId, :hostId, :paneId])` name (source columns joined with `_index`) —
  because `Ecto.Adapters.SQLite3.Connection.to_constraints/2` maps a multi-column SQLite
  violation by column list, not by the index's own name, so the constraint match in
  `insert_item/4` only fires when this migration's index happens to share that name.

  Additive and guarded (`IF NOT EXISTS`), safe to re-run unattended at container boot. Reversible.
  """
  use Ecto.Migration

  def up do
    execute("""
    CREATE UNIQUE INDEX IF NOT EXISTS agent_input_requests_user_id_host_id_pane_id_index
      ON agent_input_requests(user_id, host_id, pane_id)
      WHERE status IN ('pending', 'acknowledged')
    """)
  end

  def down do
    execute("DROP INDEX IF EXISTS agent_input_requests_user_id_host_id_pane_id_index")
  end
end
