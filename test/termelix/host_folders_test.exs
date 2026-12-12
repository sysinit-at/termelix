defmodule Termelix.HostFoldersTest do
  @moduledoc """
  `Termelix.HostFolders` LIKE-pattern escaping: `_` and `%` are SQLite LIKE wildcards, so a
  folder name containing one must not let `delete_folder_hosts/2` or `rename_folder/3` sweep
  up a sibling folder whose name merely matches the wildcard pattern.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, HostFolders, Hosts}

  @password "correct horse battery staple"

  setup do
    {:ok, user, _first?} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  defp host_attrs(folder) do
    %{
      name: "host-in-#{folder}",
      ip: "10.0.0.5",
      port: 22,
      username: "root",
      authType: "password",
      password: "s3cr3t",
      connectionType: "ssh",
      folder: folder
    }
  end

  describe "delete_folder_hosts/2" do
    test "an underscore in the folder name is not a wildcard", %{user: user} do
      {:ok, target} = Hosts.create_host(user.id, host_attrs("db_servers"))
      {:ok, sibling} = Hosts.create_host(user.id, host_attrs("db-servers"))
      {:ok, target_child} = Hosts.create_host(user.id, host_attrs("db_servers / child"))
      {:ok, sibling_child} = Hosts.create_host(user.id, host_attrs("db-servers / child"))

      assert HostFolders.delete_folder_hosts(user.id, "db_servers") == 2

      assert Hosts.get_for_user(target.id, user.id) == nil
      assert Hosts.get_for_user(target_child.id, user.id) == nil
      assert Hosts.get_for_user(sibling.id, user.id) != nil
      assert Hosts.get_for_user(sibling_child.id, user.id) != nil
    end

    test "a folder name containing % or _ deletes only its own descendants", %{user: user} do
      # Unescaped, "%" and "_" in the folder name would themselves act as LIKE wildcards in
      # the "<name> / %" descendant pattern, so a folder whose name merely lines up against
      # that wildcard would be swept up too.
      {:ok, target} = Hosts.create_host(user.id, host_attrs("50%_off"))
      {:ok, target_child} = Hosts.create_host(user.id, host_attrs("50%_off / receipt"))
      {:ok, decoy_child} = Hosts.create_host(user.id, host_attrs("50Xyoff / receipt"))

      assert HostFolders.delete_folder_hosts(user.id, "50%_off") == 2

      assert Hosts.get_for_user(target.id, user.id) == nil
      assert Hosts.get_for_user(target_child.id, user.id) == nil
      assert Hosts.get_for_user(decoy_child.id, user.id) != nil
    end
  end

  describe "rename_folder/3" do
    test "an underscore in the folder name is not a wildcard", %{user: user} do
      {:ok, target} = Hosts.create_host(user.id, host_attrs("db_servers"))
      {:ok, sibling} = Hosts.create_host(user.id, host_attrs("db-servers"))
      {:ok, target_child} = Hosts.create_host(user.id, host_attrs("db_servers / child"))
      {:ok, sibling_child} = Hosts.create_host(user.id, host_attrs("db-servers / child"))

      result = HostFolders.rename_folder(user.id, "db_servers", "databases")
      assert result.updated_hosts == 2

      assert Hosts.get_for_user(target.id, user.id).folder == "databases"
      assert Hosts.get_for_user(target_child.id, user.id).folder == "databases / child"
      assert Hosts.get_for_user(sibling.id, user.id).folder == "db-servers"
      assert Hosts.get_for_user(sibling_child.id, user.id).folder == "db-servers / child"
    end
  end
end
