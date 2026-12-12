defmodule TermelixWeb.Plugs.HookTokenAuth do
  @moduledoc """
  Authenticate an agent-hook event by its per-pane token.

  Deliberately its own plug and pipeline, kept apart from `TermelixWeb.Plugs.ApiKeyAuth`. A hook
  token is not an API key and not a session: it authorises lifecycle events for exactly one pane
  and nothing else. So this plug NEVER assigns `:api_key` or `:current_user` / `:current_user_id`
  — a hook request must not be able to reach any surface a key or a session can. It assigns only
  `:hook_auth`, the `(user, host, pane, agent_kind, …)` binding the controller and ingestion
  path read.
  """
  import Plug.Conn

  alias Termelix.AgentHooks.Tokens

  def init(opts), do: opts

  def call(conn, _opts) do
    case token(conn) do
      nil ->
        refuse(conn, 401, "Invalid hook token")

      token ->
        case Tokens.authenticate(token) do
          {:ok, auth} ->
            assign(conn, :hook_auth, auth)

          {:error, :expired} ->
            refuse(conn, 401, "Hook token expired")

          {:error, :invalid} ->
            refuse(conn, 401, "Invalid hook token")
        end
    end
  end

  # `Authorization: Bearer tmxh_...`, or `X-Api-Key`. Both, matching the API-key plug — the hook
  # installer and a hand test reach for different ones and neither is wrong.
  defp token(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token | _] -> String.trim(token)
      _ -> header(conn, "x-api-key")
    end
  end

  defp header(conn, name) do
    case get_req_header(conn, name) do
      [value | _] when is_binary(value) and value != "" -> String.trim(value)
      _ -> nil
    end
  end

  defp refuse(conn, status, message) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(%{error: message}))
    |> halt()
  end
end
