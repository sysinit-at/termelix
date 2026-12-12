defmodule Termelix.Hosts.SshConfig do
  @moduledoc """
  Parses an OpenSSH client config (`~/.ssh/config`) into importable hosts. Pure: no I/O.

  Rules, following `ssh_config(5)` where it matters for an import:

  - A line is `Keyword value` or `Keyword=value`. Keywords are case-insensitive. Blank lines and
    `#` comments are skipped. A value in double quotes loses the quotes.
  - Each concrete alias on a `Host` line becomes one host. Patterns with `*`, `?` or a leading
    `!` make no host and are reported in `notes`.
  - Options come from every block that applies to the alias, in file order, and the first value
    obtained wins. The blocks that apply are the alias's own blocks, `Host *` blocks and the
    options before the first `Host` line. Other wildcard blocks are NOT matched against aliases.
    So a `Host *` at the top overrides a host's own `User`, and one at the bottom only fills gaps,
    which is what `ssh` itself does.
  - A host needs a `HostName` (after `%h` expansion). An alias without one is reported and
    skipped: such blocks are mostly option sets for git remotes (`Host github.com`).
  - `Match` ends the current `Host` block. Its options are skipped and reported. `Include` is
    reported and not followed.
  - `ProxyJump` becomes a list of hops (`[user@]host[:port]`, first hop first). `none` means no
    hops. `ProxyCommand` is reported as not imported.
  - `IdentityFile` is a path on the client machine. Only the path string is kept, so the caller
    can tell the user. The file is never read.
  """

  @typedoc "One `ProxyJump` hop."
  @type hop :: %{host: String.t(), user: String.t() | nil, port: pos_integer() | nil}

  @typedoc "One importable host."
  @type host :: %{
          alias: String.t(),
          hostname: String.t(),
          user: String.t() | nil,
          port: pos_integer() | nil,
          identity_file: String.t() | nil,
          proxy_jump: [hop()]
        }

  @line ~r/^(\S+?)(?:\s*=\s*|\s+)(.+)$/

  @doc "Parses `content`. `notes` explains every part of the file that was not imported."
  @spec parse(String.t()) :: %{hosts: [host()], notes: [String.t()]}
  def parse(content) when is_binary(content) do
    # The options before the first `Host` line apply to every host, like a leading `Host *`.
    initial = %{blocks: [new_block(:host, true, [])], notes: []}

    state =
      content
      |> String.split(~r/\r?\n/)
      |> Enum.with_index(1)
      |> Enum.reduce(initial, &read_line/2)

    blocks =
      state.blocks |> Enum.reverse() |> Enum.map(&%{&1 | options: Enum.reverse(&1.options)})

    aliases = blocks |> Enum.flat_map(& &1.aliases) |> Enum.uniq()

    {hosts, host_notes} =
      Enum.reduce(aliases, {[], []}, fn alias, {hosts, notes} ->
        case resolve(alias, blocks) do
          {:ok, host, host_notes} -> {[host | hosts], notes ++ host_notes}
          {:skip, note} -> {hosts, notes ++ [note]}
        end
      end)

    %{hosts: Enum.reverse(hosts), notes: Enum.reverse(state.notes) ++ host_notes}
  end

  # --- reading lines ----------------------------------------------------------

  defp read_line({raw, number}, state) do
    line = String.trim(raw)

    cond do
      line == "" or String.starts_with?(line, "#") ->
        state

      match = Regex.run(@line, line) ->
        [_, keyword, value] = match
        read_option(String.downcase(keyword), unquote_value(String.trim(value)), number, state)

      true ->
        note(state, "Line #{number}: \"#{line}\" has no value and was ignored.")
    end
  end

  defp read_option("host", value, number, state) do
    patterns = value |> String.split(~r/\s+/, trim: true) |> Enum.map(&unquote_value/1)
    all? = patterns == ["*"]
    {wildcards, aliases} = Enum.split_with(patterns, &wildcard?/1)

    state =
      if all? do
        state
      else
        Enum.reduce(wildcards, state, fn pattern, acc ->
          note(
            acc,
            "Line #{number}: Host pattern \"#{pattern}\" has wildcards, so it makes no host " <>
              "and its options were not applied."
          )
        end)
      end

    push_block(state, new_block(:host, all?, aliases))
  end

  defp read_option("match", _value, number, state) do
    state
    |> note("Line #{number}: Match blocks are not supported. The options under it were skipped.")
    |> push_block(new_block(:match, false, []))
  end

  defp read_option("include", value, number, state) do
    note(state, "Line #{number}: Include #{value} was not followed. Import that file on its own.")
  end

  defp read_option(keyword, value, _number, %{blocks: [current | rest]} = state) do
    %{state | blocks: [%{current | options: [{keyword, value} | current.options]} | rest]}
  end

  defp new_block(kind, all?, aliases),
    do: %{kind: kind, all?: all?, aliases: aliases, options: []}

  defp push_block(state, block), do: %{state | blocks: [block | state.blocks]}

  defp note(state, text), do: %{state | notes: [text | state.notes]}

  defp wildcard?(pattern),
    do: String.contains?(pattern, ["*", "?"]) or String.starts_with?(pattern, "!")

  defp unquote_value(value) do
    if String.length(value) >= 2 and String.starts_with?(value, "\"") and
         String.ends_with?(value, "\"") do
      String.slice(value, 1..-2//1)
    else
      value
    end
  end

  # --- resolving one alias ----------------------------------------------------

  defp resolve(alias, blocks) do
    options =
      blocks
      |> Enum.filter(&(&1.kind == :host and (&1.all? or alias in &1.aliases)))
      |> Enum.flat_map(& &1.options)
      |> Enum.reduce(%{}, fn {keyword, value}, acc -> Map.put_new(acc, keyword, value) end)

    case options["hostname"] do
      nil ->
        {:skip, "Host \"#{alias}\" has no HostName and was skipped."}

      hostname ->
        {port, port_notes} = port_option(alias, options["port"])

        host = %{
          alias: alias,
          hostname: expand_tokens(hostname, alias),
          user: options["user"],
          port: port,
          identity_file: options["identityfile"],
          proxy_jump: parse_proxy_jump(options["proxyjump"])
        }

        {:ok, host, port_notes ++ proxy_command_notes(alias, options)}
    end
  end

  defp port_option(_alias, nil), do: {nil, []}

  defp port_option(alias, value) do
    case parse_port(value) do
      nil ->
        {nil,
         ["Host \"#{alias}\": Port \"#{value}\" is not a number from 1 to 65535 and was ignored."]}

      port ->
        {port, []}
    end
  end

  defp proxy_command_notes(alias, options) do
    if Map.has_key?(options, "proxycommand") do
      ["Host \"#{alias}\": ProxyCommand is not supported and was not imported."]
    else
      []
    end
  end

  # `%h` is the alias (the "host name as given on the command line"). `%%` is a literal `%`.
  # Other tokens are left as they are.
  defp expand_tokens(value, alias) do
    Regex.replace(~r/%([h%])/, value, fn
      _, "h" -> alias
      _, "%" -> "%"
    end)
  end

  defp parse_port(value) do
    case Integer.parse(String.trim(value)) do
      {port, ""} when port in 1..65_535 -> port
      _ -> nil
    end
  end

  # --- ProxyJump --------------------------------------------------------------

  defp parse_proxy_jump(nil), do: []

  defp parse_proxy_jump(value) do
    if String.downcase(value) == "none" do
      []
    else
      value
      |> String.split(",")
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(&parse_hop/1)
    end
  end

  # `[user@]host[:port]`, also as `ssh://` URI and with a bracketed IPv6 address. The user ends at
  # the LAST `@`, as in OpenSSH.
  defp parse_hop(hop) do
    hop = String.replace_prefix(hop, "ssh://", "")
    [_, user, rest] = Regex.run(~r/^(?:(.*)@)?(.+)$/, hop)
    {host, port} = split_host_port(rest)
    %{host: host, user: if(user == "", do: nil, else: user), port: port}
  end

  defp split_host_port("[" <> _ = rest) do
    case Regex.run(~r/^\[([^\]]+)\](?::(\d+))?$/, rest) do
      [_, host, port] -> {host, parse_port(port)}
      [_, host] -> {host, nil}
      nil -> {rest, nil}
    end
  end

  defp split_host_port(rest) do
    case String.split(rest, ":") do
      [host, port] -> {host, parse_port(port)}
      # A bare host, or an unbracketed IPv6 address, which cannot carry a port.
      _ -> {rest, nil}
    end
  end
end
