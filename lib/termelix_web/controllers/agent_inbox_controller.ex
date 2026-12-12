defmodule TermelixWeb.AgentInboxController do
  @moduledoc """
  The human door onto `Termelix.AgentInbox` — the SPA's view of the awaiting-input queue.

  Authenticated by the JWT (the `:authenticated` pipeline), scoped to the caller by their own
  user id. Deliberately thin: parse, call the context, render a flat camelCase map. The
  deterministic answer logic — the re-capture 409 guard above all — lives in the context, so it
  is identical whether the answer comes from here, the agent API, or MCP.

  Reasons are mapped through `Termelix.Agent.status/1` and `message/1`, the one table shared with
  the agent door, so a `:answer_conflict` is a 409 on both and an unknown item a 404 on both.
  """
  use TermelixWeb, :controller

  alias Termelix.Agent
  alias Termelix.AgentInbox
  alias TermelixWeb.AgentParams

  def index(conn, _params) do
    requests =
      conn
      |> user_id()
      |> AgentInbox.list_pending()
      |> Enum.map(&AgentInbox.to_json/1)

    json(conn, %{requests: requests})
  end

  def answer(conn, %{"id" => id} = params) do
    with_item_id(conn, id, fn item_id ->
      render_result(
        conn,
        AgentInbox.answer(user_id(conn), item_id, AgentParams.inbox_choice(params), actor(conn))
      )
    end)
  end

  def acknowledge(conn, %{"id" => id}) do
    with_item_id(conn, id, fn item_id ->
      render_result(conn, AgentInbox.acknowledge(user_id(conn), item_id))
    end)
  end

  def dismiss(conn, %{"id" => id}) do
    with_item_id(conn, id, fn item_id ->
      render_result(conn, AgentInbox.dismiss(user_id(conn), item_id))
    end)
  end

  # --- helpers ---------------------------------------------------------------

  defp render_result(conn, {:ok, item}),
    do: json(conn, %{ok: true, request: AgentInbox.to_json(item)})

  defp render_result(conn, {:error, reason}) do
    conn
    |> put_status(Agent.status(reason))
    |> json(%{error: Agent.message(reason)})
  end

  # A non-numeric id is a 404, the same answer as a missing item — the inbox must not become a
  # probe for which ids exist.
  defp with_item_id(conn, id, fun) do
    case Integer.parse(to_string(id)) do
      {int, ""} -> fun.(int)
      _ -> render_result(conn, {:error, :inbox_item_not_found})
    end
  end

  defp user_id(conn), do: conn.assigns.current_user_id

  # The audit actor and the caller's IP/agent, so an inbox answer is attributable to the person
  # and the machine, exactly as a keystroke through the terminal is.
  defp actor(conn) do
    user = conn.assigns[:current_user]
    username = if user, do: user.username || user.id, else: conn.assigns.current_user_id

    [
      actor: %{id: conn.assigns.current_user_id, username: username},
      client_ip: conn.remote_ip |> :inet.ntoa() |> to_string(),
      user_agent: header(conn, "user-agent")
    ]
  end

  defp header(conn, name) do
    case get_req_header(conn, name) do
      [value | _] when is_binary(value) and value != "" -> value
      _ -> "browser"
    end
  end
end
