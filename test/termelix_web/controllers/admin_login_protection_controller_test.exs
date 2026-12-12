defmodule TermelixWeb.AdminLoginProtectionControllerTest do
  @moduledoc """
  The admin surface over `Termelix.LoginProtection`: list the active blocks/lockouts and the
  recent attempts, and clear a block or a lockout. Like `AdminOpsControllerTest`, the actions are
  invoked behind the real `:admin_access` gate assembled by hand (`RequireAdmin`), so the refusal
  test exercises the actual plug rather than a stand-in.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Audit, LoginProtection, Repo, Settings}
  alias Termelix.Schema.{IpBlock, UserLockout}
  alias TermelixWeb.AdminLoginProtectionController
  alias TermelixWeb.Plugs.RequireAdmin

  setup do
    {:ok, admin, true} = Accounts.register_user("lp-admin", "correct horse battery staple")
    {:ok, user, false} = Accounts.register_user("lp-user", "another good long passphrase")
    %{admin: admin, user: user}
  end

  describe "GET /admin/login-protection" do
    test "lists the active IP blocks, account lockouts and recent attempts", %{
      admin: admin,
      user: user
    } do
      Settings.put_value("lp_ip_max_attempts", "2")
      Settings.put_value("lp_user_max_attempts", "2")
      ip = "203.0.113.50"

      # Two failures for the real user from one IP trip both the account lockout and the IP block.
      LoginProtection.record_failure(ip, user.username)
      LoginProtection.record_failure(ip, user.username)

      body = admin |> gate() |> AdminLoginProtectionController.index(%{}) |> json_response(200)

      assert Enum.any?(body["ip_blocks"], &(&1["ip"] == ip))
      assert Enum.any?(body["user_lockouts"], &(&1["usernameLower"] == user.username))
      assert length(body["recent_attempts"]) >= 2
    end
  end

  describe "DELETE /admin/login-protection/ip-blocks/:ip" do
    test "removes the block and writes an audit row", %{admin: admin} do
      Settings.put_value("lp_ip_max_attempts", "2")
      ip = "203.0.113.60"

      LoginProtection.record_failure(ip, "ghost")
      LoginProtection.record_failure(ip, "ghost")
      assert Repo.get_by(IpBlock, remoteIp: ip) != nil

      body =
        admin
        |> gate()
        |> AdminLoginProtectionController.delete_ip_block(%{"ip" => ip})
        |> json_response(200)

      assert body["success"] == true
      assert Repo.get_by(IpBlock, remoteIp: ip) == nil

      %{logs: [row]} =
        Audit.list_page(%{filters: %{action: "login_ip_unblocked"}, limit: 10, offset: 0})

      assert row.username == "lp-admin"
      assert row.resourceType == "ip_block"
    end
  end

  describe "DELETE /admin/login-protection/lockouts/:username" do
    test "removes the lockout and writes an audit row", %{admin: admin, user: user} do
      Settings.put_value("lp_user_max_attempts", "2")
      ip = "203.0.113.70"

      LoginProtection.record_failure(ip, user.username)
      LoginProtection.record_failure(ip, user.username)
      assert Repo.get_by(UserLockout, usernameLower: user.username) != nil

      body =
        admin
        |> gate()
        |> AdminLoginProtectionController.delete_lockout(%{"username" => user.username})
        |> json_response(200)

      assert body["success"] == true
      assert Repo.get_by(UserLockout, usernameLower: user.username) == nil

      %{logs: [row]} =
        Audit.list_page(%{filters: %{action: "login_user_unlocked"}, limit: 10, offset: 0})

      assert row.username == "lp-admin"
      assert row.resourceType == "user_lockout"
    end
  end

  describe "authorization" do
    test "a non-admin is refused with the :admin_access body", %{user: user} do
      assert %{"error" => "Admin access required"} = user |> gate() |> json_response(403)
    end
  end

  # --- pipeline ---------------------------------------------------------------

  # The `:admin_access` half of `pipe_through [:api, :authenticated, :admin_access]`.
  defp gate(user) do
    build_conn()
    |> assign(:current_user, user)
    |> RequireAdmin.call(RequireAdmin.init(message: "Admin access required"))
  end
end
