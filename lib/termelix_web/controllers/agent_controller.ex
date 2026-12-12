defmodule TermelixWeb.AgentController do
  @moduledoc """
  The REST door onto `Termelix.Agent`.

  Deliberately thin: parse params, call the context, render. Everything that decides anything —
  scope, host scope, ownership, rate limit, audit — lives in `Termelix.Agent`, because there is
  a second door (`TermelixWeb.McpController`) and a check that lives in one door is a check the
  other one does not have.

  Every response is a small flat map with camelCase keys, and every error is
  `{"error": "..."}` with a real status. Agents parse this, and one that has to disambiguate a
  nested union will get it wrong on the path nobody tested.
  """
  use TermelixWeb, :controller

  alias Termelix.Agent
  alias TermelixWeb.AgentParams

  def hosts(conn, _params), do: render_result(conn, Agent.hosts(key(conn)))

  def overview(conn, params),
    do: render_result(conn, Agent.panes(key(conn), params["hostId"]))

  def ensure_session(conn, params) do
    render_result(
      conn,
      Agent.ensure_session(
        key(conn),
        params["hostId"],
        to_string(params["session"] || ""),
        [
          start_directory: params["path"],
          install_agent_hooks: AgentParams.install_agent_hooks(params["installHooks"]),
          agent_kind: AgentParams.agent_kind(params["agentKind"])
        ] ++ write_opts(conn, params)
      )
    )
  end

  def capture(conn, params) do
    render_result(
      conn,
      Agent.capture(key(conn), params["hostId"], params["paneId"], lines: to_int(params["lines"]))
    )
  end

  def dispatch(conn, params) do
    render_result(
      conn,
      Agent.dispatch(
        key(conn),
        params["hostId"],
        params["paneId"],
        params["command"] || "",
        write_opts(conn, params)
      )
    )
  end

  def send_keys(conn, params) do
    render_result(
      conn,
      Agent.send_keys(
        key(conn),
        params["hostId"],
        params["paneId"],
        keys(params),
        write_opts(conn, params)
      )
    )
  end

  def wait(conn, params) do
    render_result(
      conn,
      Agent.wait(
        key(conn),
        params["hostId"],
        params["paneId"],
        [until: AgentParams.until(params["until"])] ++ timeout_opts(params)
      )
    )
  end

  def wait_output(conn, params) do
    render_result(
      conn,
      Agent.wait_output(
        key(conn),
        params["hostId"],
        params["paneId"],
        AgentParams.match(params["match"]),
        [regex: AgentParams.regex(params["regex"]), lines: to_int(params["lines"])] ++
          timeout_opts(params)
      )
    )
  end

  def dispatch_wait(conn, params) do
    render_result(
      conn,
      Agent.dispatch_wait(
        key(conn),
        params["hostId"],
        params["paneId"],
        params["command"] || "",
        AgentParams.until(params["until"]),
        timeout_opts(params) ++ write_opts(conn, params)
      )
    )
  end

  def inbox_list(conn, params) do
    opts = if params["hostId"], do: [host_id: to_int(params["hostId"])], else: []
    render_result(conn, Agent.inbox_list(key(conn), opts))
  end

  def inbox_answer(conn, params) do
    render_result(
      conn,
      Agent.inbox_answer(
        key(conn),
        params["id"],
        AgentParams.inbox_choice(params),
        write_opts(conn, params)
      )
    )
  end

  def enqueue_prompt(conn, params) do
    render_result(
      conn,
      Agent.enqueue_prompt(
        key(conn),
        params["hostId"],
        params["paneId"],
        params["text"] || "",
        [allow_any_pane: AgentParams.allow_any_pane(params["allowAnyPane"])] ++
          write_opts(conn, params)
      )
    )
  end

  def list_queued(conn, params),
    do: render_result(conn, Agent.list_queued(key(conn), params["hostId"]))

  def cancel_queued(conn, params) do
    render_result(
      conn,
      Agent.cancel_queued(
        key(conn),
        params["hostId"],
        params["itemId"],
        write_opts(conn, params)
      )
    )
  end

  def history(conn, params) do
    render_result(
      conn,
      Agent.history(key(conn), limit: to_int(params["limit"]), before: to_int(params["before"]))
    )
  end

  def wait_approval(conn, params),
    do: render_result(conn, Agent.wait_approval(key(conn), params["id"], timeout_opts(params)))

  defp render_result(conn, {:ok, payload}), do: json(conn, Map.put(payload, :ok, true))

  # Feature #4: a gated write/wait verb answers 202 with the approval code, BEFORE the generic
  # error clause below (which would otherwise swallow it). Same body builder as the MCP door.
  defp render_result(conn, {:error, {:approval_required, meta}}) do
    conn
    |> put_status(202)
    |> json(Agent.approval_payload(meta))
  end

  # A queue that is inside a slow delivery: retryable, so say when.
  defp render_result(conn, {:error, :queue_busy}) do
    conn
    |> put_resp_header("retry-after", "5")
    |> put_status(Agent.status(:queue_busy))
    |> json(%{error: Agent.message(:queue_busy)})
  end

  defp render_result(conn, {:error, reason}) do
    conn
    |> put_status(Agent.status(reason))
    |> json(%{error: Agent.message(reason)})
  end

  defp key(conn), do: conn.assigns.api_key

  # The context has no conn, so what it needs travels explicitly. For a credential used by
  # machines, WHICH machine used it is close to the only forensic question worth asking.
  defp caller(conn) do
    [
      client_ip: conn.remote_ip |> :inet.ntoa() |> to_string(),
      user_agent: header(conn, "user-agent")
    ]
  end

  # Every write verb takes `dryRun` (see `Termelix.Agent`'s dry run): the same call, resolved and
  # reported without a side effect.
  defp write_opts(conn, params),
    do: [dry_run: AgentParams.dry_run(params["dryRun"])] ++ caller(conn)

  defp header(conn, name) do
    case get_req_header(conn, name) do
      [value | _] when is_binary(value) and value != "" -> value
      _ -> "api-key"
    end
  end

  defp keys(params), do: AgentParams.keys(params["text"], params["keys"])

  defp to_int(value), do: AgentParams.to_int(value)

  # The effective timeout AND whether it was clamped, so the context can echo both back — a
  # silent clamp reads as a wedged worker. Parsed through `AgentParams` so the MCP door agrees.
  defp timeout_opts(params) do
    info = AgentParams.timeout_info(params["timeoutMs"])
    [timeout_ms: info.effective, timeout_clamped: info.clamped]
  end
end
