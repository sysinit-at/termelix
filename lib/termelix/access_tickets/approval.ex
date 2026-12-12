defmodule Termelix.AccessTickets.Approval do
  @moduledoc """
  The per-action approval gate for Feature #4 (out-of-band web approval).

  A redeemed ticket reaches the `/agent` + `/mcp` verbs through a real, ephemeral `api_keys` row,
  and `Termelix.Agent` authorizes every verb the same way whether the key came from a human or a
  ticket. This gate is a FURTHER check layered on top of that authorization — "this particular
  write/wait action needs a human to approve it right now" — without touching the verbs themselves.

  It lives here, next to the ticket subsystem, because tickets are the first credential kind whose
  holder is explicitly NOT the authority they act as — exactly the case per-action approval is meant
  to cover. The store and the mint/grace logic live in `Termelix.WebApproval`; this stays thin, a
  single call `Termelix.Agent.authorize/3` makes in the `{:ok, host}` branch for a write/wait verb.

  Four steps, cheapest first:

    1. feature off (`web_approval_enabled?` false) → `:ok`, so the hot path is unchanged;
    2. host not protected (its `requireWebApproval` is `false`, or `nil` with the global default
       off) → `:ok`;
    3. a live grace already covers this key + host → `:ok`;
    4. otherwise mint (or reuse) a pending approval → `{:error, {:approval_required, meta}}`.
  """

  alias Termelix.Schema.ApiKey
  alias Termelix.Settings
  alias Termelix.WebApproval

  @doc """
  Gate a write/wait action by `key` on `host`. `:ok` to proceed, or
  `{:error, {:approval_required, meta}}` (and `{:error, :too_many_pending_approvals}` past the
  per-user cap) when a human must approve first.
  """
  @spec gate(ApiKey.t(), map()) :: :ok | {:error, {:approval_required, map()}} | {:error, atom()}
  def gate(%ApiKey{} = key, host) do
    case decision(key, host) do
      :required -> WebApproval.ensure_pending(key, host)
      _not_required_or_granted -> :ok
    end
  end

  @doc """
  Steps 1 to 3 of `gate/2` without step 4: what the gate WOULD decide, with no side effect.

  `:not_required` (feature off or host not protected), `:granted` (a live grace covers this key
  and host), or `:required`. It never mints or reuses a pending approval, so it is what an agent
  dry run calls (`Termelix.Agent`). `gate/2` is built on it, so the two cannot disagree.

  It cannot predict `:too_many_pending_approvals`: that depends on the pending store at the
  moment `ensure_pending/2` runs.
  """
  @spec decision(ApiKey.t(), map()) :: :not_required | :granted | :required
  def decision(%ApiKey{} = key, host) do
    cond do
      not Settings.web_approval_enabled?() -> :not_required
      not protected?(host) -> :not_required
      WebApproval.has_grace?(key, host) -> :granted
      true -> :required
    end
  end

  # Tri-state: an explicit flag wins; `nil` (undecided) defers to the global default.
  defp protected?(host) do
    case Map.get(host, :requireWebApproval) do
      true -> true
      false -> false
      _nil -> Settings.web_approval_default_on?()
    end
  end
end
