defmodule TermelixWeb.HookController do
  @moduledoc """
  The door the agent CLI's hooks POST lifecycle events to.

  Authenticated by the per-pane hook token (the `:hook_token` pipeline), which assigns
  `:hook_auth`. Deliberately thin: gate, rate-limit, size-guard, reconcile the pane binding, then
  hand off to `Termelix.AgentHooks.ingest/2`. Everything interesting — the reducer, the store,
  the watcher nudge, the inbox — lives in the context.

  The endpoint is off unless `agent_hooks_enabled` says otherwise, and answers a disabled feature
  with 404: a kill switch reads as "this door does not exist", not "you are not allowed", so a
  probe learns nothing from it.
  """
  use TermelixWeb, :controller

  require Logger

  alias Termelix.AgentHooks
  alias Termelix.RateLimiter

  # A hook payload is small — an event name, a pane id, maybe a prompt and a handful of options.
  # Anything past this is not a lifecycle event; reject it before it reaches the reducer.
  @max_body_bytes 65_536

  def event(conn, params) do
    auth = conn.assigns.hook_auth

    cond do
      not AgentHooks.enabled?() ->
        refuse(conn, 404, "Not found")

      rate_limited?(auth.token_id) ->
        refuse(conn, 429, "Too many hook events")

      oversized?(params) ->
        refuse(conn, 413, "Hook event too large")

      true ->
        RateLimiter.record_hook(auth.token_id)

        # Ingestion is best-effort by design — a normaliser that ignores the event, a straggler
        # the reducer drops, an inbox write that fails all resolve to `:ok` here: none is the
        # hook's fault and none is worth a non-2xx that would make the CLI retry a dead event.
        AgentHooks.ingest(reconcile_pane(auth, params), params)
        json(conn, %{ok: true})
    end
  end

  defp rate_limited?(token_id) do
    case RateLimiter.check_hook(token_id) do
      :ok -> false
      {:error, _retry_after} -> true
    end
  end

  # The size guard runs on the parsed body — the payloads are tiny and the endpoint is
  # authenticated, so re-encoding to measure is cheap enough and needs no custom body reader.
  defp oversized?(params) do
    case Jason.encode(params) do
      {:ok, json} -> byte_size(json) > @max_body_bytes
      _ -> false
    end
  end

  # The TOKEN binding wins over the payload's `paneId`. `$TMUX_PANE` can legitimately differ from
  # the pane a token was minted for (a split, a re-layout), and the body is untrusted regardless,
  # so a disagreement is applied to the bound pane and logged — never a 4xx.
  defp reconcile_pane(auth, params) do
    case params["paneId"] do
      pane when is_binary(pane) and pane != "" and pane != auth.pane_id ->
        Logger.info(
          "hook paneId #{inspect(pane)} disagrees with token binding #{inspect(auth.pane_id)}; " <>
            "applying to the bound pane"
        )

        auth

      _ ->
        auth
    end
  end

  defp refuse(conn, status, message) do
    conn
    |> put_status(status)
    |> json(%{error: message})
  end
end
