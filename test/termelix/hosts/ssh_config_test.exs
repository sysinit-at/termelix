defmodule Termelix.Hosts.SshConfigTest do
  @moduledoc """
  Unit tests for the pure OpenSSH client config parser behind `POST /host/ssh-config-import`.
  """
  use ExUnit.Case, async: true

  alias Termelix.Hosts.SshConfig

  defp hosts(content), do: SshConfig.parse(content).hosts
  defp notes(content), do: SshConfig.parse(content).notes
  defp by_alias(content), do: Map.new(hosts(content), &{&1.alias, &1})

  test "parses a basic Host block" do
    config = """
    Host myserver
        HostName 192.168.1.10
        User alice
        Port 2222
    """

    assert [
             %{
               alias: "myserver",
               hostname: "192.168.1.10",
               user: "alice",
               port: 2222,
               identity_file: nil,
               proxy_jump: []
             }
           ] = hosts(config)
  end

  test "parses several blocks in file order" do
    config = """
    Host web
        HostName web.example.com
        User deploy

    Host db
        HostName db.example.com
        Port 5432
    """

    assert [%{alias: "web", port: nil}, %{alias: "db", port: 5432, user: nil}] = hosts(config)
  end

  test "ignores comments, blank lines and CRLF line endings" do
    config =
      "# top comment\r\nHost server\r\n    # inner comment\r\n    HostName 10.0.0.1\r\n\r\n"

    assert [%{alias: "server", hostname: "10.0.0.1"}] = hosts(config)
  end

  test "accepts tabs and = between keyword and value, and keywords in any case" do
    config = "Host\tweb\n\tHOSTNAME=10.0.0.5\n\tuser = deploy\n\tPort\t2200\n"
    assert [%{alias: "web", hostname: "10.0.0.5", user: "deploy", port: 2200}] = hosts(config)
  end

  test "strips surrounding double quotes from a value" do
    config = ~s(Host web\n  HostName "10.0.0.5"\n  IdentityFile "~/.ssh/my key"\n)
    assert [%{hostname: "10.0.0.5", identity_file: "~/.ssh/my key"}] = hosts(config)
  end

  test "a Host line with several aliases makes one host per alias" do
    config = """
    Host web web-alt
        HostName 10.0.0.5
        User deploy
    """

    assert %{"web" => %{hostname: "10.0.0.5"}, "web-alt" => %{user: "deploy"}} =
             by_alias(config)
  end

  test "wildcard and negated patterns make no host and are reported" do
    config = """
    Host web *.prod db? !bastion
        HostName 10.0.0.5
    """

    assert [%{alias: "web"}] = hosts(config)
    assert Enum.any?(notes(config), &String.contains?(&1, "*.prod"))
    assert Enum.any?(notes(config), &String.contains?(&1, "db?"))
    assert Enum.any?(notes(config), &String.contains?(&1, "!bastion"))
  end

  describe "Host * defaults (OpenSSH: the first value obtained wins)" do
    test "a Host * block below fills only what a host did not set" do
      config = """
      Host web
          HostName 10.0.0.5
          User deploy

      Host *
          User root
          Port 2222
      """

      assert [%{user: "deploy", port: 2222}] = hosts(config)
    end

    test "a Host * block above overrides what a host sets later" do
      config = """
      Host *
          User root

      Host web
          HostName 10.0.0.5
          User deploy
      """

      assert [%{user: "root"}] = hosts(config)
    end

    test "options before the first Host line apply to every host" do
      config = "User ops\nHost web\n  HostName 10.0.0.5\n"
      assert [%{user: "ops"}] = hosts(config)
    end

    test "Host * alone makes no host" do
      assert hosts("Host *\n  User root\n") == []
    end
  end

  test "an alias in two blocks is one host with first-wins options" do
    config = """
    Host web
        HostName 10.0.0.5
    Host web
        HostName 10.9.9.9
        User deploy
    """

    assert [%{alias: "web", hostname: "10.0.0.5", user: "deploy"}] = hosts(config)
  end

  test "a Match block ends the Host block and its options are not applied" do
    config = """
    Host web
        HostName 10.0.0.5
    Match host web exec "true"
        User wrong
        Port 2999
    Host db
        HostName 10.0.0.6
    """

    assert %{"web" => %{user: nil, port: nil}, "db" => %{hostname: "10.0.0.6"}} =
             by_alias(config)

    assert Enum.any?(notes(config), &String.contains?(&1, "Match"))
  end

  test "an Include line is reported and not followed" do
    config = "Include ~/.ssh/config.d/*\nHost web\n  HostName 10.0.0.5\n"
    assert [%{alias: "web"}] = hosts(config)
    assert Enum.any?(notes(config), &String.contains?(&1, "Include ~/.ssh/config.d/*"))
  end

  test "a host without a HostName is skipped and reported" do
    config = "Host github.com\n  User git\n  IdentityFile ~/.ssh/gh\n"
    assert hosts(config) == []
    assert Enum.any?(notes(config), &String.contains?(&1, ~s("github.com")))
  end

  test "%h in HostName expands to the alias" do
    config = "Host web\n  HostName %h.internal.example\n"
    assert [%{hostname: "web.internal.example"}] = hosts(config)
  end

  test "an invalid Port is reported and left unset" do
    config = "Host web\n  HostName 10.0.0.5\n  Port 99999\n"
    assert [%{port: nil}] = hosts(config)
    assert Enum.any?(notes(config), &String.contains?(&1, "Port"))
  end

  test "keeps only the first IdentityFile path, never its content" do
    config = "Host web\n  HostName 10.0.0.5\n  IdentityFile ~/.ssh/a\n  IdentityFile ~/.ssh/b\n"
    assert [%{identity_file: "~/.ssh/a"}] = hosts(config)
  end

  describe "ProxyJump" do
    test "parses a comma list of [user@]host[:port] hops, first hop first" do
      config = """
      Host web
          HostName 10.0.0.5
          ProxyJump ops@bastion:2222,inner, [fd00::1]:22
      """

      assert [
               %{
                 proxy_jump: [
                   %{host: "bastion", user: "ops", port: 2222},
                   %{host: "inner", user: nil, port: nil},
                   %{host: "fd00::1", user: nil, port: 22}
                 ]
               }
             ] = hosts(config)
    end

    test "ProxyJump none means no jump hosts" do
      config = "Host web\n  HostName 10.0.0.5\n  ProxyJump none\n"
      assert [%{proxy_jump: []}] = hosts(config)
    end

    test "a ProxyCommand is reported as not imported" do
      config = "Host web\n  HostName 10.0.0.5\n  ProxyCommand nc -X 5 -x proxy:1080 %h %p\n"
      assert [%{alias: "web"}] = hosts(config)
      assert Enum.any?(notes(config), &String.contains?(&1, "ProxyCommand"))
    end
  end

  test "empty or blank input has no hosts" do
    assert hosts("") == []
    assert hosts("   \n\n  ") == []
  end
end
