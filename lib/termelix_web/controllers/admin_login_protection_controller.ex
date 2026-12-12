defmodule TermelixWeb.AdminLoginProtectionController do
  @moduledoc """
  The admin surface over `Termelix.LoginProtection`: read the active IP blocks, account lockouts
  and recent failed attempts, and manually clear a block or a lockout.

  Admin-gated in the router (`:admin_access` pipeline); the acting admin is pulled from
  `conn.assigns.current_user` for the audit actor. Node-style JSON bodies.
  """
  use Phoenix.Controller, formats: [:json]

  alias Termelix.LoginProtection

  # GET /admin/login-protection
  def index(conn, _params) do
    json(conn, LoginProtection.list_active())
  end

  # DELETE /admin/login-protection/ip-blocks/:ip
  def delete_ip_block(conn, %{"ip" => ip}) do
    LoginProtection.unblock_ip(ip, conn.assigns.current_user)
    json(conn, %{success: true, ip: ip})
  end

  # DELETE /admin/login-protection/lockouts/:username
  def delete_lockout(conn, %{"username" => username}) do
    LoginProtection.unlock_user(username, conn.assigns.current_user)
    json(conn, %{success: true, username: username})
  end
end
