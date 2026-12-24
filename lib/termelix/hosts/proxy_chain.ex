defmodule Termelix.Hosts.ProxyChain do
  @moduledoc """
  Splits a host's SOCKS5 proxy chain into its public part and its secrets.

  The chain lives in two columns of `ssh_data`:

    * `socks5_proxy_chain` (plain TEXT): a JSON array of nodes without passwords. Each node carries
      a `hasPassword` presence flag, so the host list (which never touches the DEK) can show it.
    * `socks5_proxy_chain_secrets` (field-encrypted like every other host secret): a JSON array of
      node passwords, aligned by position with the public array, `null` where a node has none.

  Updates are replace-only per node, like every other secret:

    * a node sent with a non-blank `password` stores that password;
    * a node sent without one keeps the stored password of a stored node with the same identity
      (host case-insensitive, port, username). Stored nodes are claimed in order, so two equal
      nodes keep their own secrets, and removing or reordering nodes does not move a password
      to another proxy;
    * a stored node that no incoming node claims is dropped together with its secret.

  To clear one node's password a client removes the node or changes its identity. That is the
  same limitation as the host password, where a blank value also keeps the stored one.

  Rows written before this split still carry `password` inside the plain column. `merge/3` reads
  those as stored secrets, and `public_nodes/1` never returns them, so such a row is safe to read
  and to save before the boot migration (`Termelix.Hosts.ChainSecretMigration`) has moved it.
  """

  alias Termelix.HostBlob

  @type node_map :: %{optional(String.t()) => term()}

  @doc """
  Normalizes a request value into a list of node maps with string keys, or nil for no chain.

  Accepts the decoded list a client sends or a JSON string of it. Anything that is not a non-empty
  list of objects is no chain. Non-object entries are dropped.
  """
  @spec from_param(term()) :: [node_map()] | nil
  def from_param(value) when is_binary(value) do
    case Jason.decode(value) do
      {:ok, decoded} when is_list(decoded) -> from_param(decoded)
      _ -> nil
    end
  end

  def from_param(value) when is_list(value) do
    case Enum.filter(value, &is_map/1) do
      [] -> nil
      nodes -> Enum.map(nodes, &stringify_keys/1)
    end
  end

  def from_param(_value), do: nil

  @doc """
  Merges incoming nodes with the stored chain and returns `{public_json, secrets_json}`.

  `stored_public` is the plain column as stored (JSON text or nil) and `stored_secrets` the
  decrypted secrets column (JSON text or nil). Either result is nil when there is nothing to store.
  """
  @spec merge([node_map()] | nil, String.t() | nil, String.t() | nil) ::
          {String.t() | nil, String.t() | nil}
  def merge(nil, _stored_public, _stored_secrets), do: {nil, nil}

  def merge(incoming, stored_public, stored_secrets) when is_list(incoming) do
    stored = stored_entries(stored_public, stored_secrets)

    {pairs, _left} =
      Enum.map_reduce(incoming, stored, fn node, available ->
        case present_password(node) do
          nil -> claim(node, available)
          password -> {{node, password}, available}
        end
      end)

    public = Enum.map(pairs, fn {node, secret} -> public_node(node, secret != nil) end)
    secrets = Enum.map(pairs, fn {_node, secret} -> secret end)

    secrets_json = if Enum.any?(secrets), do: Jason.encode!(secrets), else: nil
    {Jason.encode!(public), secrets_json}
  end

  @doc """
  The nodes of a stored public column for the API: no `password` key anywhere, and `hasPassword`
  true when the node has a stored secret (or, on an unmigrated row, a clear one).
  """
  @spec public_nodes(term()) :: [node_map()]
  def public_nodes(stored_public) do
    stored_public
    |> decode_nodes()
    |> Enum.map(fn node ->
      public_node(node, node["hasPassword"] == true or present_password(node) != nil)
    end)
  end

  @doc """
  The chain with each node's decrypted password, for a connect path.

  Takes a host whose secrets are decrypted (`Termelix.Hosts.fetch_for_connect/2`). Each node is a
  `Termelix.SSH.Socks5`-style map with `:host`, `:port`, `:type`, `:username` and `:password`.
  """
  @spec with_secrets(String.t() | nil, String.t() | nil) :: [map()]
  def with_secrets(stored_public, stored_secrets) do
    stored_public
    |> stored_entries(stored_secrets)
    |> Enum.map(fn {node, _identity, secret} ->
      %{
        host: node["host"],
        port: to_port(node["port"]) || 1080,
        type: node["type"],
        username: blank_to_nil(node["username"]),
        password: secret
      }
    end)
  end

  @doc "Whether a stored public column still holds a clear password in some node."
  @spec clear_passwords?(term()) :: boolean()
  def clear_passwords?(stored_public) do
    stored_public |> decode_nodes() |> Enum.any?(&Map.has_key?(&1, "password"))
  end

  # --- helpers -----------------------------------------------------------------

  # `{node, identity, secret}` for each stored node. The secrets column wins over a legacy clear
  # password in the node itself.
  defp stored_entries(stored_public, stored_secrets) do
    secrets = decode_secrets(stored_secrets)

    stored_public
    |> decode_nodes()
    |> Enum.with_index()
    |> Enum.map(fn {node, index} ->
      secret = present(Enum.at(secrets, index)) || present_password(node)
      {node, identity(node), secret}
    end)
  end

  defp claim(node, available) do
    id = identity(node)

    case Enum.split_while(available, fn {_node, stored_id, _secret} -> stored_id != id end) do
      {before, [{_stored, _id, secret} | rest]} -> {{node, secret}, before ++ rest}
      {_all, []} -> {{node, nil}, available}
    end
  end

  # A node is a free-form map, so a client can nest a secret in it under another key.
  defp public_node(node, has_password?) do
    node
    |> Map.delete("hasPassword")
    |> HostBlob.drop_secrets()
    |> Map.put("hasPassword", has_password?)
  end

  defp identity(node) do
    host = node["host"] |> to_text() |> String.trim() |> String.downcase()
    username = node["username"] |> to_text() |> String.trim()
    {host, to_port(node["port"]), username}
  end

  defp decode_nodes(value) when is_binary(value) and value != "" do
    case Jason.decode(value) do
      {:ok, nodes} when is_list(nodes) -> Enum.filter(nodes, &is_map/1)
      _ -> []
    end
  end

  defp decode_nodes(value) when is_list(value), do: value |> Enum.filter(&is_map/1)
  defp decode_nodes(_value), do: []

  defp decode_secrets(value) when is_binary(value) and value != "" do
    case Jason.decode(value) do
      {:ok, secrets} when is_list(secrets) -> secrets
      _ -> []
    end
  end

  defp decode_secrets(_value), do: []

  defp present_password(node), do: present(node["password"])

  defp present(value) when is_binary(value),
    do: if(String.trim(value) == "", do: nil, else: value)

  defp present(_value), do: nil

  defp to_port(port) when is_integer(port), do: port

  defp to_port(port) when is_binary(port) do
    case Integer.parse(String.trim(port)) do
      {n, ""} -> n
      _ -> nil
    end
  end

  defp to_port(_port), do: nil

  defp to_text(nil), do: ""
  defp to_text(value) when is_binary(value), do: value
  defp to_text(value) when is_number(value), do: to_string(value)
  defp to_text(_value), do: ""

  defp blank_to_nil(value) when is_binary(value),
    do: if(String.trim(value) == "", do: nil, else: value)

  defp blank_to_nil(_value), do: nil

  defp stringify_keys(map), do: Map.new(map, fn {k, v} -> {to_string(k), v} end)
end
