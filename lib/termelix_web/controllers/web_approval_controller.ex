defmodule TermelixWeb.WebApprovalController do
  @moduledoc """
  The HUMAN door onto `Termelix.WebApproval` — the SPA's view of pending out-of-band approvals and
  the place a person grants or denies one (Feature 4).

  Authenticated by the JWT (`:authenticated`), scoped to the caller by their own user id, exactly
  like `TermelixWeb.AgentInboxController`. The agent NEVER approves — approval is a human deciding,
  in the app, against a code they reproduce — so there is no key-door counterpart to `approve`/
  `deny`, only the agent's `wait_approval` under `/agent`.

  Reasons render through `Termelix.Agent.status/1` + `message/1`, the one table every door shares,
  so a wrong code is a 403 here and a 403 everywhere, an expired approval a 410, and a foreign or
  missing id a 404 (same answer as missing — no enumeration oracle).

  ## The code binding, and why the SPA must reproduce it

  `index` returns the code (the stream and this listing are per-user + authenticated, so the owner
  is meant to see it). The phishing-resistant binding lives in the SPA follow-up: it MUST require
  the human to REPRODUCE the code from the out-of-band notification, never offer one-click approve
  beside a code it already shows — that would defeat the whole point. This controller only enforces
  that the reproduced code matches; it cannot enforce how the SPA collects it.

  ## Rate limiting

  Approve attempts are bounded by the dedicated `{:web_approval, user_id}` bucket — its own family,
  so a fumbled code can never lock the owner out of login. Mirrors the login flow: the door checks
  the budget and records the failure; the per-record attempt cap (which retires a hammered
  approval) lives in the context.
  """
  use TermelixWeb, :controller

  alias Termelix.Agent
  alias Termelix.RateLimiter
  alias Termelix.WebApproval
  alias TermelixWeb.AgentParams

  def index(conn, _params) do
    json(conn, %{approvals: WebApproval.list_pending(user_id(conn))})
  end

  def approve(conn, %{"id" => id} = params) do
    uid = user_id(conn)

    case RateLimiter.check_web_approval(uid) do
      :ok ->
        result =
          WebApproval.approve(
            uid,
            id,
            # Only a string is a code. A JSON body may carry anything — `{"code": {}}` reached
            # `to_string/1` and raised inside the SHARED approval writer, which is an authenticated
            # request turning into an outage for everyone's approvals.
            binary_or_empty(params["code"]),
            AgentParams.approval_scope(params["scope"])
          )

        case result do
          {:ok, view} ->
            # A correct code clears the fumbled-attempt budget, mirroring reset_login on a
            # successful password: a human who mistyped a code or two before getting it right
            # should not carry those failures for the rest of the window.
            RateLimiter.reset_web_approval(uid)
            json(conn, %{ok: true, approval: view})

          {:error, :code_mismatch} = error ->
            RateLimiter.record_web_approval_failure(uid)
            render_error(conn, error)

          {:error, _reason} = error ->
            render_error(conn, error)
        end

      {:error, _retry_after} ->
        render_error(conn, {:error, :rate_limited})
    end
  end

  def deny(conn, %{"id" => id}) do
    case WebApproval.deny(user_id(conn), id) do
      {:ok, view} -> json(conn, %{ok: true, approval: view})
      {:error, _reason} = error -> render_error(conn, error)
    end
  end

  # --- helpers ---------------------------------------------------------------

  defp render_error(conn, {:error, reason}) do
    conn
    |> put_status(Agent.status(reason))
    |> json(%{error: Agent.message(reason)})
  end

  defp user_id(conn), do: conn.assigns.current_user_id

  defp binary_or_empty(value) when is_binary(value), do: value
  defp binary_or_empty(_other), do: ""
end
