defmodule Termelix.HostBlob do
  @moduledoc """
  Keeps secrets out of the JSON settings of a host (`terminalConfig`, `statsConfig`,
  `socks5ProxyChain`).

  These columns are not encrypted, and what they hold goes to the browser and into exports. The
  old editor kept the sudo password there, and a client that nests a secret by mistake would do
  the same. Every way in and out uses `drop_secrets/1`: the write of one host
  (`TermelixWeb.HostParams`), the bulk update (`Termelix.Hosts`), the read
  (`TermelixWeb.HostNormalizer`), the proxy chain (`Termelix.Hosts.ProxyChain`) and the export
  (`Termelix.UserDataExport`).
  """

  @secret_keys ~w(sudoPassword password keyPassword)

  # A secret key in JSON text. In JSON text inside JSON text its closing quote has backslashes.
  @secret_in_text ~r/"(?:sudoPassword|password|keyPassword)\\*"\s*:/

  @doc """
  Removes the secret keys from a decoded blob, at any depth. Everything else stays as it is.

  A text is an ordinary setting such as the theme and stays exactly as it came. The exception is
  a text that is itself JSON with a secret key in it. It loses that key, or becomes nil if it
  cannot be decoded and encoded without the secret.
  """
  @spec drop_secrets(term()) :: term()
  def drop_secrets(blob) when is_map(blob) do
    blob
    |> Enum.reject(fn {key, _value} -> secret_key?(key) end)
    |> Map.new(fn {key, value} -> {key, drop_secrets(value)} end)
  end

  def drop_secrets(blob) when is_list(blob), do: Enum.map(blob, &drop_secrets/1)

  def drop_secrets(text) when is_binary(text) do
    clean = drop_from_json(text, Jason.decode(text))
    if clean && not Regex.match?(@secret_in_text, clean), do: clean
  end

  def drop_secrets(value), do: value

  defp drop_from_json(text, {:ok, decoded})
       when is_map(decoded) or is_list(decoded) or is_binary(decoded) do
    case drop_secrets(decoded) do
      ^decoded -> text
      nil -> nil
      clean -> Jason.encode!(clean)
    end
  end

  defp drop_from_json(text, _not_a_container), do: text

  # Atoms too: a caller that builds the structure itself has them.
  defp secret_key?(key) when is_atom(key), do: secret_key?(Atom.to_string(key))
  defp secret_key?(key) when is_binary(key), do: key in @secret_keys
  defp secret_key?(_key), do: false
end
