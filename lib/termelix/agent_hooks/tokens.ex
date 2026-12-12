defmodule Termelix.AgentHooks.Tokens do
  @moduledoc """
  Mint, authenticate and revoke the per-pane credentials the agent CLI's hooks present.

  ## Why a separate credential from `Termelix.ApiKeys`

  An API key is a human-issued credential a person hands an agent: broad, long-lived, scoped to
  verbs and hosts. A hook token is the opposite — the SERVER mints it for exactly one
  `(user, host, pane)` and one agent CLI, it carries no scopes, and it authorises one thing: a
  lifecycle event for the pane it is bound to. The two never share a table or a code path, so a
  chatty hook feed cannot touch the API-key write path and revoking a pane cannot disturb a key.

  ## The token

  `tmxh_` + 32 random bytes, base64url — a DISTINCT prefix from `api_keys`' `tmx_`, so the two
  credential kinds can never be confused by a lookup. Stored only as SHA-256; the plaintext is
  returned once, at mint, and cannot be recovered. SHA-256 rather than a password hash because
  this is a 256-bit random secret, not a memorable one — a slow KDF on every event would buy
  nothing and cost latency on the hottest auth path in the system.

  ## The binding wins

  `authenticate/1` returns the `(user, host, pane, agent_kind)` the token was minted for. The
  ingestion path trusts THAT over any `paneId` in the event body: the body is written by a
  process on the remote host and is not to be trusted to name which pane it is.
  """

  import Ecto.Query, only: [from: 2]

  alias Termelix.AgentHooks.Tokens.Usage
  alias Termelix.Repo
  alias Termelix.Schema.AgentHookToken

  @prefix "tmxh_"
  # "tmxh_" (5) + 8 base64url chars — enough to recognise a token in a log/audit line without
  # being enough to reconstruct it.
  @prefix_length 13
  @token_bytes 32
  @default_ttl_hours 24

  @typedoc "What `authenticate/1` hands the plug and the ingestion path."
  @type auth :: %{
          user_id: String.t(),
          host_id: integer(),
          pane_id: String.t(),
          agent_kind: String.t(),
          token_id: String.t(),
          token_prefix: String.t(),
          session_name: String.t() | nil
        }

  @doc """
  Mint a token bound to `(user_id, host_id, pane_id)`. Returns `{:ok, token_struct, plaintext}`
  — the ONLY time the plaintext exists outside the caller's hands.

  `opts` may carry `:session_name` and `:agent_kind` (default `"claude"`). The expiry is a
  capped horizon (`agent_hook_token_ttl_hours`, default 24) — a hook token outlives one agent
  session, never the installation.
  """
  @spec mint(String.t(), integer(), String.t(), keyword()) ::
          {:ok, AgentHookToken.t(), String.t()} | {:error, term()}
  def mint(user_id, host_id, pane_id, opts \\ []) do
    token = @prefix <> Base.url_encode64(:crypto.strong_rand_bytes(@token_bytes), padding: false)
    now = DateTime.utc_now()
    expires_at = now |> DateTime.add(ttl_hours() * 3600, :second) |> DateTime.to_iso8601()

    row = %AgentHookToken{
      id: Termelix.Id.generate(),
      userId: user_id,
      hostId: host_id,
      paneId: pane_id,
      sessionName: opts[:session_name],
      agentKind: opts[:agent_kind] || "claude",
      tokenHash: hash(token),
      tokenPrefix: String.slice(token, 0, @prefix_length),
      isActive: true,
      createdAt: DateTime.to_iso8601(now),
      expiresAt: expires_at
    }

    case Repo.insert(row) do
      {:ok, minted} -> {:ok, minted, token}
      {:error, changeset} -> {:error, changeset}
    end
  end

  @doc """
  Resolve a plaintext token to its binding, or a typed refusal.

  `{:error, :expired}` is distinct from `{:error, :invalid}` on purpose: a hook whose token
  expired should be told to re-mint, not sent chasing a typo. `last_seen_at` is touched through
  a deferred buffer — never a DB write per event.
  """
  @spec authenticate(String.t()) :: {:ok, auth()} | {:error, :invalid | :expired}
  def authenticate(token) when is_binary(token) do
    case Repo.one(from t in AgentHookToken, where: t.tokenHash == ^hash(token)) do
      nil ->
        {:error, :invalid}

      %AgentHookToken{isActive: false} ->
        {:error, :invalid}

      %AgentHookToken{} = t ->
        if expired?(t) do
          {:error, :expired}
        else
          Usage.touch(t.id)

          {:ok,
           %{
             user_id: t.userId,
             host_id: t.hostId,
             pane_id: t.paneId,
             agent_kind: t.agentKind,
             token_id: t.id,
             token_prefix: t.tokenPrefix,
             session_name: t.sessionName
           }}
        end
    end
  end

  def authenticate(_token), do: {:error, :invalid}

  @doc """
  Deactivate every active token for one pane, returning how many were still active.

  Called when a session ends: the pane's agent is gone, so its credential should be too. A fresh
  session mints a fresh token.
  """
  @spec revoke_for_pane(String.t(), integer(), String.t()) :: non_neg_integer()
  def revoke_for_pane(user_id, host_id, pane_id) do
    {count, _} =
      Repo.update_all(
        from(t in AgentHookToken,
          where:
            t.userId == ^user_id and t.hostId == ^host_id and t.paneId == ^pane_id and
              t.isActive == true
        ),
        set: [isActive: false]
      )

    count
  end

  @doc """
  Deactivate every active token belonging to `user_id`, returning how many were still active.

  Revocation's hook surface. Like an API key, a hook token is long-lived and carries no session,
  so a revoked account's tokens must be refused — otherwise a hook feed keeps writing ground
  truth for a user who no longer exists. Deactivated, not deleted: the row stays a reference.
  """
  @spec deactivate_all_for_user(String.t()) :: non_neg_integer()
  def deactivate_all_for_user(user_id) do
    {count, _} =
      Repo.update_all(
        from(t in AgentHookToken, where: t.userId == ^user_id and t.isActive == true),
        set: [isActive: false]
      )

    count
  end

  @doc false
  @spec hash(String.t()) :: String.t()
  def hash(token), do: :crypto.hash(:sha256, token) |> Base.encode16(case: :lower)

  # --- internals --------------------------------------------------------------

  # A NULL expiry is treated as EXPIRED, not immortal. `mint/4` always sets one, but the column is
  # nullable and the mandatory-capped-expiry contract must not rest on a single write path — a
  # future code path or a manual DB edit that leaves it NULL yields an unrevocable-by-expiry token,
  # so fail closed here (mirroring the unparseable-expiry branch below).
  defp expired?(%AgentHookToken{expiresAt: nil}), do: true

  defp expired?(%AgentHookToken{expiresAt: at}) do
    case DateTime.from_iso8601(to_string(at)) do
      {:ok, dt, _} -> DateTime.compare(DateTime.utc_now(), dt) == :gt
      # An unparseable expiry is treated as expired — a corrupt field must not mint immortality.
      _ -> true
    end
  end

  defp ttl_hours do
    case Application.get_env(:termelix, :agent_hook_token_ttl_hours) do
      n when is_integer(n) and n > 0 -> n
      _ -> setting_ttl_hours() || @default_ttl_hours
    end
  end

  defp setting_ttl_hours do
    case Termelix.Settings.get_value("agent_hook_token_ttl_hours") do
      value when is_binary(value) ->
        case Integer.parse(value) do
          {n, _} when n > 0 -> n
          _ -> nil
        end

      _ ->
        nil
    end
  rescue
    _error -> nil
  end
end
