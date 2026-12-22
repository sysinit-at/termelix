defmodule Termelix.Sessions do
  @moduledoc """
  Read/revoke access to the `sessions` table for the session-management surface
  (`user-session-routes.ts`). Session *creation* and single-session revocation live in
  `Termelix.Accounts` (`create_session/4`, `revoke_session/1`); this module adds the listing
  (own / all), lookup, bulk revoke-with-exception, and the `unlock-data` token refresh.

  Revoking a session means deleting its row — there is no `is_revoked` column, so a listed
  session is by definition live.
  """
  import Ecto.Query, only: [from: 2]

  alias Termelix.Repo
  alias Termelix.Schema.Session
  alias Termelix.Auth.Token

  @doc "All sessions belonging to a user (insertion order)."
  @spec list_for_user(String.t()) :: [Session.t()]
  def list_for_user(user_id), do: Repo.all(from(s in Session, where: s.userId == ^user_id))

  @doc "Every session (admin view)."
  @spec list_all() :: [Session.t()]
  def list_all, do: Repo.all(Session)

  @doc "Fetch one session by id, or nil."
  @spec get(String.t()) :: Session.t() | nil
  def get(session_id), do: Repo.get(Session, session_id)

  @doc """
  Revoke every session for a user, optionally sparing `except_session_id`, and stop the
  connections the revoked sessions opened. Returns the number of rows deleted
  (`revokeAllUserSessions`).
  """
  @spec revoke_all_for_user(String.t(), String.t() | nil) :: non_neg_integer()
  def revoke_all_for_user(user_id, except_session_id \\ nil)

  def revoke_all_for_user(user_id, nil) do
    {count, _} = Repo.delete_all(from(s in Session, where: s.userId == ^user_id))
    # No auth session left means no basis for a live SSH connection either.
    Termelix.Revocation.revoke_user(user_id, :sessions_revoked)
    count
  end

  def revoke_all_for_user(user_id, except_session_id) do
    {count, session_ids} =
      Repo.delete_all(
        from(s in Session,
          where: s.userId == ^user_id and s.id != ^except_session_id,
          select: s.id
        )
      )

    # Each signed-out device loses the shells and tunnels it opened. The spared session keeps its
    # own, so the terminal the user is typing into stays.
    Enum.each(session_ids, &Termelix.Revocation.revoke_session(user_id, &1))
    count
  end

  # Activity is written at most once per interval per session, so a busy client does not turn
  # every request into a database write. The idle check allows for this lag.
  @touch_interval_seconds 60

  @doc "How stale `lastActiveAt` may get before `touch/2` writes it again, in seconds."
  @spec touch_interval_seconds() :: pos_integer()
  def touch_interval_seconds, do: @touch_interval_seconds

  @doc """
  Record activity on a session: set `lastActiveAt` to `now`, but only when the stored value is
  older than `touch_interval_seconds/0`. The condition is part of the UPDATE, so concurrent
  requests do not all write. Called for every authenticated request and, throttled again in
  the socket process, for terminal input. Always on, also while idle sign-out is off, so that
  turning the rule on later does not end sessions that were in use.
  """
  @spec touch(String.t() | nil, DateTime.t()) :: :ok
  def touch(session_id, now \\ DateTime.utc_now())

  def touch(nil, _now), do: :ok

  def touch(session_id, now) do
    cutoff = now |> DateTime.add(-@touch_interval_seconds, :second) |> DateTime.to_iso8601()

    from(s in Session,
      where: s.id == ^session_id and (is_nil(s.lastActiveAt) or s.lastActiveAt <= ^cutoff)
    )
    |> not_idle(now)
    |> Repo.update_all(set: [lastActiveAt: DateTime.to_iso8601(now)])

    :ok
  end

  # Terminal input touches without the HTTP idle check in front of it. A session already past
  # the idle limit must stay ended, so a late keystroke cannot revive it before the next
  # request revokes it.
  defp not_idle(query, now) do
    case Termelix.Settings.session_idle_minutes() do
      0 ->
        query

      minutes ->
        idle_cutoff =
          now
          |> DateTime.add(-(minutes * 60 + @touch_interval_seconds), :second)
          |> DateTime.to_iso8601()

        from(s in query, where: s.lastActiveAt > ^idle_cutoff)
    end
  end

  @doc "True when `session` was touched within the last `touch_interval_seconds/0`."
  @spec recently_touched?(Session.t(), DateTime.t()) :: boolean()
  def recently_touched?(%Session{lastActiveAt: last}, now \\ DateTime.utc_now()) do
    case Termelix.Time.parse_iso8601(last) do
      {:ok, at} -> DateTime.diff(now, at, :second) < @touch_interval_seconds
      :error -> false
    end
  end

  @doc """
  Refresh a session's JWT, keeping the same session id and remaining lifetime
  (`refreshSessionToken`). Returns `{:ok, token, ttl_seconds}` or `:error` when the session is
  missing, not owned by `user_id`, or already expired.
  """
  @spec refresh_token(String.t(), String.t()) :: {:ok, String.t(), pos_integer()} | :error
  def refresh_token(user_id, session_id) do
    with %Session{userId: ^user_id, expiresAt: expires_at} = session <-
           Repo.get(Session, session_id),
         ttl when ttl > 0 <- remaining_seconds(expires_at) do
      token = Token.sign(%{"userId" => user_id, "sessionId" => session_id}, ttl)

      session
      |> Ecto.Changeset.change(lastActiveAt: iso_now())
      |> Repo.update!()

      {:ok, token, ttl}
    else
      _ -> :error
    end
  end

  defp remaining_seconds(nil), do: 0

  defp remaining_seconds(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _} -> max(DateTime.diff(dt, DateTime.utc_now(), :second), 0)
      _ -> 0
    end
  end

  defp iso_now, do: DateTime.utc_now() |> DateTime.to_iso8601()
end
