defmodule TermelixWeb.HostImportControllerTest do
  @moduledoc """
  Covers `POST /host/bulk-import` and `POST /host/ssh-config-import`: the response shape the SPA
  reads, create/skip/overwrite by `ip`+`port`+`username`, jump-host remapping (also through a
  skipped host), credentials in the file, secrets never echoed, limits and authentication.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, Credentials, Hosts, Repo}
  alias Termelix.Schema.Host

  @password "correct horse battery staple"
  @secret "imp0rt-s3cret-value"

  setup do
    {token, user} = register_and_login("importer", @password)
    %{token: token, user: user}
  end

  describe "POST /host/bulk-import" do
    test "creates hosts, answers the SPA's shape and encrypts secrets", %{
      token: token,
      user: user
    } do
      body = %{
        hosts: [
          %{
            name: "web",
            ip: "10.1.0.1",
            port: 22,
            username: "root",
            authType: "password",
            password: @secret
          },
          %{
            name: "db",
            ip: "10.1.0.2",
            sshPort: 2222,
            username: "pg",
            authType: "password",
            password: "x"
          }
        ],
        overwrite: false
      }

      conn = authed(token) |> post_json("/host/bulk-import", body)
      result = json_response(conn, 200)

      assert result == %{
               "message" => "Import completed: 2 created, 0 updated, 0 skipped, 0 failed",
               "success" => 2,
               "updated" => 0,
               "skipped" => 0,
               "failed" => 0,
               "errors" => []
             }

      refute conn.resp_body =~ @secret
      web = host_by_name(user, "web")
      assert web.password == @secret
      refute Repo.get(Host, web.id).password == @secret
      assert host_by_name(user, "db").port == 2222
      assert web.enableTerminal == true
    end

    test "skips a host that exists with the same ip, port and username", ctx do
      %{token: token, user: user} = ctx
      existing = create_host(token, %{name: "keep", ip: "10.1.0.1", username: "root"})

      body = %{hosts: [bulk_host(%{name: "replaced?", ip: "10.1.0.1", username: "root"})]}
      result = authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert %{"success" => 0, "skipped" => 1, "failed" => 0} = result
      assert Hosts.get_for_user(existing, user.id).name == "keep"
      assert length(Hosts.list_for_user(user.id)) == 1
    end

    test "a different port or username is a new host", %{token: token, user: user} do
      create_host(token, %{ip: "10.1.0.1", username: "root"})

      body = %{
        hosts: [
          bulk_host(%{ip: "10.1.0.1", port: 2222, username: "root"}),
          bulk_host(%{ip: "10.1.0.1", username: "admin"})
        ]
      }

      assert %{"success" => 2} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert length(Hosts.list_for_user(user.id)) == 3
    end

    test "overwrite updates the match and keeps secrets replace-only", ctx do
      %{token: token, user: user} = ctx
      id = create_host(token, %{name: "old", ip: "10.1.0.1", username: "root", password: @secret})

      body = %{
        hosts: [%{name: "new", ip: "10.1.0.1", port: 22, username: "root", authType: "password"}],
        overwrite: true
      }

      assert %{"updated" => 1, "success" => 0} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      host = Hosts.get_for_user(id, user.id)
      assert host.name == "new"
      assert host.password == @secret

      body = put_in(body, [:hosts, Access.at(0), :password], "rotated")
      authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)
      assert Hosts.get_for_user(id, user.id).password == "rotated"
    end

    test "a later duplicate in the same file matches the host made from the first", ctx do
      %{token: token, user: user} = ctx
      body = %{hosts: [bulk_host(%{name: "a"}), bulk_host(%{name: "b"})]}

      assert %{"success" => 1, "skipped" => 1} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert [%{name: "a"}] = Hosts.list_for_user(user.id)
    end

    test "remaps file-local jump host ids to the real ids, whatever the order", ctx do
      %{token: token, user: user} = ctx

      body = %{
        hosts: [
          bulk_host(%{id: 11, name: "web", ip: "10.1.0.11", jumpHosts: [%{hostId: 10}]}),
          bulk_host(%{id: 10, name: "bastion", ip: "10.1.0.10"})
        ]
      }

      assert %{"success" => 2, "failed" => 0} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      bastion = host_by_name(user, "bastion")

      web =
        authed(token)
        |> get("/host/db/host/#{host_by_name(user, "web").id}")
        |> json_response(200)

      assert web["jumpHosts"] == [%{"hostId" => bastion.id}]
    end

    test "a skipped host still resolves as a jump host", %{token: token, user: user} do
      bastion = create_host(token, %{name: "bastion", ip: "10.1.0.10", username: "root"})

      body = %{
        hosts: [
          bulk_host(%{exportId: 1, name: "bastion-copy", ip: "10.1.0.10", username: "root"}),
          bulk_host(%{exportId: 2, name: "web", ip: "10.1.0.11", jumpHosts: [%{hostId: "1"}]})
        ]
      }

      assert %{"success" => 1, "skipped" => 1, "failed" => 0} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert Jason.decode!(host_by_name(user, "web").jumpHosts) == [%{"hostId" => bastion}]
    end

    # Two sites that both use 10.0.0.5 behind their own bastion are two hosts. Matching on
    # address, port and user alone skipped the second one and kept the first one's bastion.
    test "hosts with one address behind different jump hosts stay separate", ctx do
      %{token: token, user: user} = ctx

      body = %{
        hosts: [
          bulk_host(%{id: 1, name: "bastion-a", ip: "192.0.2.1"}),
          bulk_host(%{id: 2, name: "bastion-b", ip: "192.0.2.2"}),
          bulk_host(%{id: 3, name: "app-a", ip: "10.0.0.5", jumpHosts: [%{hostId: 1}]}),
          bulk_host(%{id: 4, name: "app-b", ip: "10.0.0.5", jumpHosts: [%{hostId: 2}]})
        ]
      }

      assert %{"success" => 4, "skipped" => 0, "failed" => 0} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      bastion_a = host_by_name(user, "bastion-a").id
      bastion_b = host_by_name(user, "bastion-b").id
      assert Jason.decode!(host_by_name(user, "app-a").jumpHosts) == [%{"hostId" => bastion_a}]
      assert Jason.decode!(host_by_name(user, "app-b").jumpHosts) == [%{"hostId" => bastion_b}]

      # The same file again matches every host, jump path included.
      assert %{"success" => 0, "skipped" => 4, "failed" => 0} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      # And an overwrite must not move app-b behind bastion-a.
      assert %{"updated" => 4, "failed" => 0} =
               authed(token)
               |> post_json("/host/bulk-import", Map.put(body, :overwrite, true))
               |> json_response(200)

      assert Jason.decode!(host_by_name(user, "app-b").jumpHosts) == [%{"hostId" => bastion_b}]
    end

    test "a jump host missing from the file fails only that host", %{token: token, user: user} do
      # `real` is a real host id of this user: a file id must never bind to it.
      real = create_host(token, %{name: "unrelated", ip: "10.9.9.9"})

      body = %{
        hosts: [
          bulk_host(%{id: real + 100, name: "web", jumpHosts: [%{hostId: real}]}),
          bulk_host(%{id: real + 101, name: "db", ip: "10.1.0.2"})
        ]
      }

      result = authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert %{"success" => 1, "failed" => 1, "errors" => [error]} = result
      assert error =~ "Host 1: jump host #{real} is not in this file"
      assert host_by_name(user, "web") == nil
    end

    test "a jump-host cycle fails the hosts in it", %{token: token} do
      body = %{
        hosts: [
          bulk_host(%{id: 1, ip: "10.1.0.1", jumpHosts: [%{hostId: 2}]}),
          bulk_host(%{id: 2, ip: "10.1.0.2", jumpHosts: [%{hostId: 1}]}),
          bulk_host(%{id: 3, ip: "10.1.0.3"})
        ]
      }

      result = authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)
      assert %{"success" => 1, "failed" => 2} = result
      assert Enum.any?(result["errors"], &(&1 =~ "cycle"))
    end

    test "a host that jumps through a failed host fails too", %{token: token} do
      body = %{
        hosts: [
          bulk_host(%{id: 1, ip: ""}),
          bulk_host(%{id: 2, ip: "10.1.0.2", jumpHosts: [%{hostId: 1}]})
        ]
      }

      result = authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert %{"failed" => 2, "errors" => [first, second]} = result
      assert first == "Host 1: needs an ip and a port from 1 to 65535"
      assert second =~ "Host 2: jump host 1 was not imported"
    end

    test "creates credentials from the file and links hosts by alias", ctx do
      %{token: token, user: user} = ctx

      body = %{
        credentials: [
          %{
            alias: "prod-key",
            name: "Prod deploy",
            authType: "password",
            username: "deploy",
            password: @secret
          },
          %{alias: "shared", name: "Shared placeholder", authType: "key"}
        ],
        hosts: [
          bulk_host(%{
            name: "web",
            authType: "credential",
            credentialAlias: "PROD-KEY",
            credentialId: 999
          })
        ]
      }

      conn = authed(token) |> post_json("/host/bulk-import", body)
      assert %{"success" => 1, "failed" => 0, "errors" => []} = json_response(conn, 200)
      refute conn.resp_body =~ @secret

      creds = Credentials.list_for_user(user.id)
      prod = Enum.find(creds, &(&1.name == "Prod deploy"))
      assert prod.password == @secret

      assert %{key: nil, description: "Imported placeholder." <> _} =
               Enum.find(creds, &(&1.name == "Shared placeholder"))

      assert host_by_name(user, "web").credentialId == prod.id
    end

    test "reuses a credential the user has with the same name", %{token: token, user: user} do
      {:ok, cred} =
        Credentials.create_credential(user.id, %{name: "Prod Deploy", authType: "password"})

      body = %{
        credentials: [%{alias: "p", name: "prod deploy", authType: "password", password: "other"}],
        hosts: [bulk_host(%{authType: "credential", credentialAlias: "p"})]
      }

      assert %{"success" => 1} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert length(Credentials.list_for_user(user.id)) == 1
      assert [%{credentialId: id}] = Hosts.list_for_user(user.id)
      assert id == cred.id
    end

    test "a credentialId the user does not own fails the host", %{token: token} do
      body = %{hosts: [bulk_host(%{authType: "credential", credentialId: 424_242})]}
      result = authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)

      assert %{"failed" => 1, "errors" => [error]} = result
      assert error =~ "Host 1: its credential was not found"
    end

    test "a host without credential auth keeps no foreign credential link", ctx do
      %{token: token, user: user} = ctx
      body = %{hosts: [bulk_host(%{credentialId: 31_337})]}
      authed(token) |> post_json("/host/bulk-import", body) |> json_response(200)
      assert [%{credentialId: nil}] = Hosts.list_for_user(user.id)
    end

    test "a rejected key is explained without echoing the key", %{token: token} do
      bad_key = "not-a-private-key-#{@secret}"

      conn =
        authed(token)
        |> post_json("/host/bulk-import", %{hosts: [bulk_host(%{authType: "key", key: bad_key})]})

      assert %{"failed" => 1, "errors" => [error]} = json_response(conn, 200)
      assert error =~ "Host 1: key:"
      refute conn.resp_body =~ @secret
    end

    test "rejects a missing or empty hosts array", %{token: token} do
      for body <- [%{}, %{hosts: []}, %{hosts: "nope"}] do
        assert %{"error" => "hosts must be a non-empty array of host objects"} =
                 authed(token) |> post_json("/host/bulk-import", body) |> json_response(400)
      end
    end

    test "rejects more than 100 hosts", %{token: token} do
      hosts = for i <- 1..101, do: bulk_host(%{ip: "10.2.0.#{i}"})

      assert %{"error" => "Maximum 100 hosts allowed per import." <> _} =
               authed(token)
               |> post_json("/host/bulk-import", %{hosts: hosts})
               |> json_response(400)
    end

    test "rejects duplicate host ids in the file", %{token: token} do
      body = %{hosts: [bulk_host(%{id: 5}), bulk_host(%{id: 5, ip: "10.1.0.9"})]}

      assert %{"error" => "Host id 5 appears more than once" <> _} =
               authed(token) |> post_json("/host/bulk-import", body) |> json_response(400)
    end

    test "requires authentication" do
      build_conn()
      |> post_json("/host/bulk-import", %{hosts: [bulk_host(%{})]})
      |> json_response(401)
    end
  end

  describe "POST /host/ssh-config-import" do
    @config """
    Host bastion
        HostName 203.0.113.10
        User ops
        Port 2222

    Host web web-alt
        HostName 10.3.0.5
        User deploy
        IdentityFile ~/.ssh/deploy_ed25519
        ProxyJump bastion

    Match host *.internal
        User nobody

    Host *
        ServerAliveInterval 30
    """

    test "creates one host per alias, remaps ProxyJump and never reads IdentityFile", ctx do
      %{token: token, user: user} = ctx

      result =
        authed(token)
        |> post_json("/host/ssh-config-import", %{content: @config, overwrite: false})
        |> json_response(200)

      # web-alt is the same server as web (same ip, port and user), so it is skipped.
      assert %{"success" => 2, "updated" => 0, "skipped" => 1, "failed" => 0} = result
      assert Enum.any?(result["errors"], &(&1 =~ "Match blocks are not supported"))

      bastion = host_by_name(user, "bastion")
      assert %{ip: "203.0.113.10", port: 2222, username: "ops", authType: "none"} = bastion

      web = host_by_name(user, "web")
      assert %{ip: "10.3.0.5", username: "deploy", authType: "key", key: nil} = web
      assert Jason.decode!(web.jumpHosts) == [%{"hostId" => bastion.id}]
      assert web.notes =~ "IdentityFile ~/.ssh/deploy_ed25519"
      assert host_by_name(user, "web-alt") == nil
    end

    test "skips existing hosts, and the skipped bastion still resolves", ctx do
      %{token: token, user: user} = ctx
      id = create_host(token, %{name: "mine", ip: "203.0.113.10", port: 2222, username: "ops"})

      result =
        authed(token)
        |> post_json("/host/ssh-config-import", %{content: @config})
        |> json_response(200)

      assert %{"success" => 1, "skipped" => 2} = result
      assert Hosts.get_for_user(id, user.id).name == "mine"
      assert Jason.decode!(host_by_name(user, "web").jumpHosts) == [%{"hostId" => id}]
    end

    test "overwrite updates the matching host", %{token: token, user: user} do
      id = create_host(token, %{name: "mine", ip: "203.0.113.10", port: 2222, username: "ops"})

      # web-alt matches the web this import just made, so it is skipped, not written over web.
      assert %{"updated" => 1, "success" => 1, "skipped" => 1} =
               authed(token)
               |> post_json("/host/ssh-config-import", %{content: @config, overwrite: true})
               |> json_response(200)

      assert Hosts.get_for_user(id, user.id).name == "bastion"
      assert host_by_name(user, "web")
    end

    test "ProxyJump resolves against an existing host by name", %{token: token, user: user} do
      gw = create_host(token, %{name: "gw", ip: "198.51.100.1"})
      config = "Host app\n  HostName 10.4.0.1\n  ProxyJump root@gw\n"

      assert %{"success" => 1, "errors" => []} =
               authed(token)
               |> post_json("/host/ssh-config-import", %{content: config})
               |> json_response(200)

      assert Jason.decode!(host_by_name(user, "app").jumpHosts) == [%{"hostId" => gw}]
    end

    test "an unresolved ProxyJump imports the host without jumps and says so", ctx do
      %{token: token, user: user} = ctx
      config = "Host app\n  HostName 10.4.0.1\n  ProxyJump nowhere.example\n"

      result =
        authed(token)
        |> post_json("/host/ssh-config-import", %{content: config})
        |> json_response(200)

      assert %{"success" => 1, "failed" => 0, "errors" => [note]} = result
      assert note =~ ~s(ProxyJump hop "nowhere.example" matches no host)
      assert host_by_name(user, "app").jumpHosts == nil
    end

    test "rejects a config over 1 MB with 413", %{token: token} do
      content = "Host a\n  HostName 10.0.0.1\n" <> String.duplicate("# padding\n", 110_000)

      assert %{"error" => "The SSH config is larger than 1 MB." <> _} =
               authed(token)
               |> post_json("/host/ssh-config-import", %{content: content})
               |> json_response(413)
    end

    test "rejects content with no importable host", %{token: token} do
      for content <- ["Host *\n  User root\n", "Host github.com\n  User git\n"] do
        assert %{"error" => "No importable Host entries found." <> _} =
                 authed(token)
                 |> post_json("/host/ssh-config-import", %{content: content})
                 |> json_response(400)
      end
    end

    test "rejects missing or blank content", %{token: token} do
      for body <- [%{}, %{content: "  \n"}, %{content: 42}] do
        assert %{"error" => "content must be the text of an SSH config file"} =
                 authed(token) |> post_json("/host/ssh-config-import", body) |> json_response(400)
      end
    end

    test "rejects more than 100 hosts", %{token: token} do
      content = Enum.map_join(1..101, "\n", &"Host h#{&1}\n  HostName 10.5.0.#{&1}")

      assert %{"error" => "The SSH config has 101 hosts." <> _} =
               authed(token)
               |> post_json("/host/ssh-config-import", %{content: content})
               |> json_response(400)
    end

    test "requires authentication" do
      build_conn()
      |> post_json("/host/ssh-config-import", %{content: @config})
      |> json_response(401)
    end
  end

  defp register_and_login(username, password) do
    conn = build_conn()
    conn |> post("/users/create", %{username: username, password: password}) |> json_response(200)
    login = post(conn, "/users/login", %{username: username, password: password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp bulk_host(overrides) do
    Map.merge(
      %{
        name: "h",
        ip: "10.1.0.1",
        port: 22,
        username: "root",
        authType: "password",
        password: "pw"
      },
      overrides
    )
  end

  defp create_host(token, overrides) do
    body =
      Map.merge(
        %{
          name: "h",
          ip: "10.1.0.1",
          port: 22,
          username: "root",
          authType: "password",
          password: "pw"
        },
        overrides
      )

    authed(token) |> post_json("/host/db/host", body) |> json_response(200) |> Map.fetch!("id")
  end

  defp host_by_name(user, name), do: Enum.find(Hosts.list_for_user(user.id), &(&1.name == name))

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end
end
