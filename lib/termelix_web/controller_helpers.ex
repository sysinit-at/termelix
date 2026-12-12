defmodule TermelixWeb.ControllerHelpers do
  @moduledoc """
  Small shared helpers for JSON controllers: the canonical `{error: message}` envelope the
  frontend reads (`main-axios.ts` reads `error` first), and lenient path-id parsing.

  `error/3` is exactly the `defp error/3` the controllers previously each defined locally;
  `parse_id/1` mirrors JS `parseInt`: a leading integer prefix parses, anything else is
  `:error` — callers decide whether an unparsable id maps to a 400 or to the same 404 a
  nonexistent numeric id returns (so probing cannot distinguish "bad id" from "no such row").
  """
  import Plug.Conn, only: [put_status: 2]
  import Phoenix.Controller, only: [json: 2]

  @doc "Respond with `status` and the canonical `{\"error\": message}` JSON envelope."
  @spec error(Plug.Conn.t(), non_neg_integer(), String.t()) :: Plug.Conn.t()
  def error(conn, status, message), do: conn |> put_status(status) |> json(%{error: message})

  @doc """
  The same envelope with a constant `code` beside the message, for answers a client must tell
  apart without matching on the text (`"INVALID_PASSWORD"`, `"INVALID_TOTP_CODE"`, ...). The
  message stays as it was, so existing clients are unaffected.
  """
  def error(conn, status, message, code),
    do: conn |> put_status(status) |> json(%{error: message, code: code})

  @doc """
  Render a `Termelix.LoginProtection.check/3` refusal as its JSON response. A blocked IP and a
  timed account lockout are 429s with a `remainingTime`; a manual-unlock lockout is a 403 with no
  countdown. This is the DB-backed layer's contract and is distinct from the `RateLimiter` 429.
  """
  @spec login_protection_refusal(
          Plug.Conn.t(),
          {:blocked, pos_integer()} | {:locked, pos_integer() | :manual}
        ) ::
          Plug.Conn.t()
  def login_protection_refusal(conn, {:blocked, seconds}) do
    conn
    |> put_status(429)
    |> json(%{
      error: "Too many failed login attempts from your address. Try again later.",
      code: "IP_BLOCKED",
      remainingTime: seconds
    })
  end

  def login_protection_refusal(conn, {:locked, :manual}) do
    conn
    |> put_status(403)
    |> json(%{error: "Account locked. Contact an administrator.", code: "ACCOUNT_LOCKED"})
  end

  def login_protection_refusal(conn, {:locked, seconds}) when is_integer(seconds) do
    conn
    |> put_status(429)
    |> json(%{
      error: "Account temporarily locked due to repeated failed logins.",
      code: "ACCOUNT_LOCKED",
      remainingTime: seconds
    })
  end

  @doc """
  Parse an id within SQLite's signed 64-bit range. Binaries retain the JS
  `parseInt` prefix convention, e.g. `"12abc"` → `{:ok, 12}`. Bound the input
  before constructing a potentially huge integer from a request body.
  """
  @spec parse_id(term()) :: {:ok, integer()} | :error
  def parse_id(id)
      when is_integer(id) and id in -9_223_372_036_854_775_808..9_223_372_036_854_775_807,
      do: {:ok, id}

  def parse_id(id) when is_binary(id) and byte_size(id) <= 64 do
    case Integer.parse(id) do
      {int, _rest} -> parse_id(int)
      :error -> :error
    end
  end

  def parse_id(_), do: :error

  @doc """
  The `sessions` row id `TermelixWeb.Plugs.Authenticate` resolved this request's JWT against,
  or `nil` when the request carries no `sessionId` claim (a bearer-token request shaped
  differently, or an unauthenticated path this plug never touched).

  The one lookup behind "spare my own session" in a revoke-all, "is this row the request I'm
  answering" in the sessions listing, ws-ticket minting, and scoping a tunnel connection to the
  session that opened it — previously copied verbatim into four controllers.
  """
  @spec auth_session_id(Plug.Conn.t()) :: String.t() | nil
  def auth_session_id(conn) do
    case conn.assigns[:jwt_claims] do
      %{"sessionId" => sid} -> sid
      _ -> nil
    end
  end

  @doc """
  The client's IP address as a string, for audit/session rows and rate-limit buckets.

  Reads `conn.remote_ip`, which `TermelixWeb.Plugs.TrustedProxy` has already resolved from
  `x-forwarded-for` *if and only if* the direct peer is a configured trusted proxy. Never read
  the header here: doing so is what previously let anyone able to reach the app port directly
  write a forged address into the audit trail.
  """
  @spec client_ip(Plug.Conn.t()) :: String.t()
  def client_ip(conn), do: conn.remote_ip |> :inet.ntoa() |> to_string()
end
