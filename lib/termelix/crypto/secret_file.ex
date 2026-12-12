defmodule Termelix.Crypto.SecretFile do
  @moduledoc """
  Loads root secrets during release configuration and application startup.

  Environment values take precedence and are never copied into the file.
  A missing key can be generated. An unreadable file or invalid existing key
  must stop startup before any replacement is written.
  """

  @header "# Termelix Auto-generated Configuration\n\n"

  @spec resolve!(Path.t(), [String.t()], (String.t() -> String.t() | nil)) :: map()
  def resolve!(path, names, lookup \\ &System.get_env/1) do
    contents = read!(path)
    if contents != nil, do: secure!(path)
    stored = parse(contents || "")

    {values, additions} =
      Enum.map_reduce(names, [], fn name, additions ->
        case lookup.(name) || stored[name] do
          nil ->
            value = generate(name)
            {{name, value}, [[name, "=", value, "\n"] | additions]}

          value ->
            validate!(name, value)
            {{name, value}, additions}
        end
      end)

    if additions != [] do
      original = contents || @header
      separator = if original == "" or String.ends_with?(original, "\n"), do: "", else: "\n"
      replace!(path, [original, separator, Enum.reverse(additions)])
    end

    Map.new(values)
  end

  @doc false
  def read_env_file(path), do: parse(read!(path) || "")

  defp read!(path) do
    case File.read(path) do
      {:ok, contents} ->
        contents

      {:error, :enoent} ->
        nil

      {:error, reason} ->
        raise File.Error,
          reason: reason,
          action: "read the root secrets file (refusing to generate new ones over it)",
          path: path
    end
  end

  defp parse(contents) do
    for line <- String.split(contents, "\n", trim: true),
        not String.starts_with?(String.trim(line), "#"),
        [key, value] <- [String.split(line, "=", parts: 2)],
        into: %{},
        do: {String.trim(key), String.trim(value)}
  end

  defp generate("SECRET_KEY_BASE"),
    do: :crypto.strong_rand_bytes(48) |> Base.encode64(padding: false)

  defp generate(_), do: :crypto.strong_rand_bytes(32) |> Base.encode16(case: :lower)

  defp validate!("ENCRYPTION_KEY", value) when byte_size(value) == 64 do
    if Base.decode16(value, case: :mixed) == :error, do: invalid!("ENCRYPTION_KEY")
  end

  defp validate!(name, value)
       when name in ["JWT_SECRET", "SECRET_KEY_BASE"] and byte_size(value) >= 64, do: :ok

  defp validate!(name, _value), do: invalid!(name)

  defp invalid!(name),
    do: raise("Invalid #{name}. Restore the original secret before starting Termelix.")

  defp secure!(path) do
    if Bitwise.band(File.stat!(path).mode, 0o7777) != 0o600 do
      ensure_writable_path!(path)
      File.chmod!(path, 0o600)
    end
  end

  # A provisioned secret may be a symlink. Reading a private, complete file
  # is safe, but renaming over the link would disconnect it from its source.
  defp ensure_writable_path!(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular}} -> :ok
      {:error, :enoent} -> :ok
      _ -> raise "Refusing to modify a non-regular root secrets file at #{path}"
    end
  end

  # Never truncate the live file. A failed write (including a full volume) must
  # leave all previously persisted keys available for the next boot.
  defp replace!(path, contents) do
    ensure_writable_path!(path)
    tmp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))
    file = File.open!(tmp, [:write, :binary, :exclusive, :raw])

    try do
      try do
        File.chmod!(tmp, 0o600)
        :ok = :file.write(file, contents)
        :ok = :file.sync(file)
      after
        :ok = File.close(file)
      end

      File.rename!(tmp, path)
    after
      File.rm(tmp)
    end
  end
end
