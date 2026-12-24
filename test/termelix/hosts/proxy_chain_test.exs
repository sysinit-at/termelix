defmodule Termelix.Hosts.ProxyChainTest do
  use ExUnit.Case, async: true

  alias Termelix.Hosts.ProxyChain

  defp node_map(host, overrides \\ %{}),
    do:
      Map.merge(
        %{"host" => host, "port" => 1080, "type" => "socks5", "username" => "u"},
        overrides
      )

  defp merge(incoming, {public, secrets}), do: ProxyChain.merge(incoming, public, secrets)

  defp secrets_of({_public, nil}), do: nil
  defp secrets_of({_public, json}), do: Jason.decode!(json)

  defp public_of({public, _secrets}), do: Jason.decode!(public)

  test "a node password goes to the secrets, never to the public part" do
    result = ProxyChain.merge([node_map("p1", %{"password" => "s1"}), node_map("p2")], nil, nil)

    assert secrets_of(result) == ["s1", nil]
    assert [%{"hasPassword" => true} = n1, %{"hasPassword" => false}] = public_of(result)
    refute Map.has_key?(n1, "password")
  end

  test "no chain stores nothing" do
    assert ProxyChain.merge(nil, "[]", "[\"x\"]") == {nil, nil}
  end

  test "a node sent without a password keeps the stored one, a new value replaces it" do
    stored = ProxyChain.merge([node_map("p1", %{"password" => "s1"})], nil, nil)

    assert secrets_of(merge([node_map("p1")], stored)) == ["s1"]
    assert secrets_of(merge([node_map("p1", %{"password" => ""})], stored)) == ["s1"]
    assert secrets_of(merge([node_map("p1", %{"password" => "s2"})], stored)) == ["s2"]
  end

  test "removing a node drops its secret and does not shift others onto the wrong node" do
    stored =
      ProxyChain.merge(
        [
          node_map("p1", %{"password" => "s1"}),
          node_map("p2"),
          node_map("p3", %{"password" => "s3"})
        ],
        nil,
        nil
      )

    result = merge([node_map("p2"), node_map("p3")], stored)
    assert secrets_of(result) == [nil, "s3"]
    assert Enum.map(public_of(result), & &1["hasPassword"]) == [false, true]

    assert merge([node_map("p2")], stored) |> secrets_of() == nil
  end

  test "reordered nodes keep their own secrets" do
    stored =
      ProxyChain.merge(
        [node_map("p1", %{"password" => "s1"}), node_map("p2", %{"password" => "s2"})],
        nil,
        nil
      )

    assert merge([node_map("p2"), node_map("p1")], stored) |> secrets_of() == ["s2", "s1"]
  end

  test "a changed identity does not inherit the old secret" do
    stored = ProxyChain.merge([node_map("p1", %{"password" => "s1"})], nil, nil)

    assert merge([node_map("p1", %{"username" => "other"})], stored) |> secrets_of() == nil
    assert merge([node_map("p1", %{"port" => 1081})], stored) |> secrets_of() == nil
    # The host compares case-insensitively and a numeric string port is the same port.
    assert merge([node_map("P1", %{"port" => "1080"})], stored) |> secrets_of() == ["s1"]
  end

  test "two equal nodes keep their own secrets in order" do
    stored =
      ProxyChain.merge(
        [node_map("p1", %{"password" => "a"}), node_map("p1", %{"password" => "b"})],
        nil,
        nil
      )

    assert merge([node_map("p1"), node_map("p1")], stored) |> secrets_of() == ["a", "b"]
  end

  test "a legacy clear password in the stored public column counts as stored" do
    legacy = Jason.encode!([node_map("p1", %{"password" => "old"})])

    assert ProxyChain.merge([node_map("p1")], legacy, nil) |> secrets_of() == ["old"]
    assert ProxyChain.clear_passwords?(legacy)
    refute ProxyChain.clear_passwords?(Jason.encode!([node_map("p1")]))
  end

  test "public_nodes never returns a password and flags presence" do
    stored =
      Jason.encode!([
        node_map("p1", %{"password" => "legacy"}),
        node_map("p2", %{"hasPassword" => true}),
        node_map("p3", %{"password" => ""})
      ])

    nodes = ProxyChain.public_nodes(stored)
    assert Enum.map(nodes, & &1["hasPassword"]) == [true, true, false]
    refute Enum.any?(nodes, &Map.has_key?(&1, "password"))
    assert ProxyChain.public_nodes(nil) == []
    assert ProxyChain.public_nodes("not json") == []
  end

  test "a secret under another key of a node is neither stored nor returned" do
    node =
      node_map("p1", %{
        "sudoPassword" => "LEAK",
        "auth" => %{"password" => "LEAK", "method" => "basic"},
        "note" => ~s({"keyPassword":"LEAK"})
      })

    {public, nil} = ProxyChain.merge([node], nil, nil)
    clean = %{"auth" => %{"method" => "basic"}, "note" => "{}", "hasPassword" => false}

    assert Jason.decode!(public) == [node_map("p1", clean)]
    assert ProxyChain.public_nodes(Jason.encode!([node])) == [node_map("p1", clean)]
  end

  test "from_param accepts a list or JSON text and drops non-object entries" do
    assert ProxyChain.from_param([%{host: "p1"}, "junk"]) == [%{"host" => "p1"}]
    assert ProxyChain.from_param(~s([{"host":"p1"}])) == [%{"host" => "p1"}]
    assert ProxyChain.from_param([]) == nil
    assert ProxyChain.from_param(nil) == nil
    assert ProxyChain.from_param(%{"host" => "p1"}) == nil
  end

  test "with_secrets zips the decrypted passwords into the nodes" do
    {public, secrets} =
      ProxyChain.merge(
        [node_map("p1", %{"password" => "s1"}), node_map("p2", %{"username" => ""})],
        nil,
        nil
      )

    assert [
             %{host: "p1", port: 1080, username: "u", password: "s1"},
             %{host: "p2", username: nil, password: nil}
           ] = ProxyChain.with_secrets(public, secrets)
  end
end
