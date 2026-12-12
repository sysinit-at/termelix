defmodule TermelixWeb.LoginRulesController do
  @moduledoc """
  Admin surface for the login rules (`Termelix.LoginRules`): `GET /users/login-rules` and
  `PATCH /users/login-rules`. Both answer with all five rules. The admin gate is the router's
  `:admin_access` pipeline.
  """
  use Phoenix.Controller, formats: [:json]

  import Plug.Conn
  import TermelixWeb.ControllerHelpers, only: [client_ip: 1, error: 3]

  alias Termelix.{Audit, LoginRules}

  # GET /users/login-rules
  def show(conn, _params), do: json(conn, LoginRules.get())

  # PATCH /users/login-rules
  def update(conn, params) do
    admin = conn.assigns.current_user
    before = LoginRules.get()

    case LoginRules.update(params, admin) do
      {:ok, rules} ->
        Audit.log(admin, "update_login_rules", "settings", %{
          details: Jason.encode!(%{before: before, after: rules}),
          ip_address: client_ip(conn)
        })

        json(conn, rules)

      {:error, {:invalid, message}} ->
        error(conn, 400, message)

      {:error, :admin_without_totp} ->
        error(
          conn,
          409,
          "Enable two-factor authentication on your own account before you require it for everyone."
        )
    end
  end
end
