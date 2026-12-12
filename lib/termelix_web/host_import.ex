defmodule TermelixWeb.HostImport do
  @moduledoc """
  Host import for `POST /host/bulk-import` (a Termix JSON host file) and
  `POST /host/ssh-config-import` (an OpenSSH client config).

  Both turn their input into import entries and run them through one path:

  - Every host is written through `TermelixWeb.HostParams` and `Termelix.Hosts`, like a host saved
    in the editor: same changeset, same secret encryption, same owner scoping.
  - A host matches an existing one of the same user by `ip` + `port` + `username` (upstream's
    rule, with a missing username read as `""` on both sides). Without `overwrite` a match is
    skipped. With `overwrite` it is updated, and secrets stay replace-only.
  - Hosts reference their jump hosts by an id local to the file (`exportId`, else `id`; for an SSH
    config the alias). Entries are written jump hosts first, and each local id is remapped to the
    real host id after its write. A skipped host still resolves, so hosts that jump through it
    import. A local id that is not in the file is never read as a database id: ids in a file
    from another instance would bind to unrelated hosts.
  - One host failing does not stop the rest. The response counts and explains it in `errors`.
    No message ever carries a field value.
  """

  alias Termelix.{Credentials, Hosts}
  alias Termelix.Hosts.SshConfig
  alias TermelixWeb.HostParams

  @max_hosts 100
  @max_config_bytes 1_048_576

  @placeholder_description "Imported placeholder. Add the secret before connecting."

  @type results :: %{
          message: String.t(),
          success: non_neg_integer(),
          updated: non_neg_integer(),
          skipped: non_neg_integer(),
          failed: non_neg_integer(),
          errors: [String.t()]
        }

  @type failure :: {:error, 400 | 413, String.t()}

  # --- POST /host/bulk-import ---------------------------------------------------

  @doc "Imports `params[\"hosts\"]` (and `params[\"credentials\"]`) for `user_id`."
  @spec bulk(String.t(), map()) :: {:ok, results()} | failure()
  def bulk(user_id, params) do
    hosts = params["hosts"]

    cond do
      not is_list(hosts) or hosts == [] ->
        {:error, 400, "hosts must be a non-empty array of host objects"}

      length(hosts) > @max_hosts ->
        {:error, 400,
         "Maximum #{@max_hosts} hosts allowed per import. Split the file and import the parts."}

      true ->
        with {:ok, entries} <- bulk_entries(hosts) do
          {credential_aliases, credential_errors} =
            import_credentials(user_id, params["credentials"])

          existing = Hosts.list_for_user(user_id, decrypt: false)

          context = %{
            user_id: user_id,
            overwrite: overwrite?(params),
            aliases: credential_aliases
          }

          {:ok, entries |> run(existing, context) |> finish(credential_errors)}
        end
    end
  end

  defp bulk_entries(hosts) do
    entries = hosts |> Enum.with_index(1) |> Enum.map(&bulk_entry/1)

    duplicate =
      entries
      |> Enum.map(& &1.local_id)
      |> Enum.reject(&is_nil/1)
      |> Enum.frequencies()
      |> Enum.find(fn {_id, count} -> count > 1 end)

    case duplicate do
      nil ->
        {:ok, entries}

      {id, _count} ->
        {:error, 400,
         "Host id #{id} appears more than once in the file. Each host needs its own id."}
    end
  end

  defp bulk_entry({host, index}) when is_map(host) do
    label = "Host #{index}"
    entry = %{label: label, local_id: nil, params: bulk_params(host), jumps: [], error: nil}

    with {:ok, local_id} <- local_id(host["exportId"] || host["id"]),
         {:ok, jumps} <- bulk_jumps(host["jumpHosts"]) do
      %{entry | local_id: local_id, jumps: jumps}
    else
      {:error, :id} ->
        %{entry | error: "#{label}: id must be a positive integer"}

      {:error, :jumps} ->
        %{entry | error: ~s(#{label}: jumpHosts must be a list of {"hostId": <id>})}
    end
  end

  defp bulk_entry({_not_a_map, index}) do
    label = "Host #{index}"

    %{
      label: label,
      local_id: nil,
      params: %{},
      jumps: [],
      error: "#{label}: is not a host object"
    }
  end

  # The file's own ids and timestamps never reach the row. `userId` comes from the token.
  # Defaults follow the editor's for a new host, so a hand-written file gets a usable host.
  defp bulk_params(host) do
    host
    |> Map.drop(["id", "exportId", "userId", "jumpHosts", "createdAt", "updatedAt"])
    |> Map.put("port", int_param(host["port"]) || int_param(host["sshPort"]) || 22)
    |> Map.put_new("authType", host["authMethod"] || "password")
    |> Map.put_new("enableTerminal", true)
    |> Map.put_new("enableSsh", true)
  end

  defp local_id(nil), do: {:ok, nil}

  defp local_id(value) do
    case int_param(value) do
      id when is_integer(id) and id > 0 -> {:ok, id}
      _ -> {:error, :id}
    end
  end

  defp bulk_jumps(nil), do: {:ok, []}

  defp bulk_jumps(jumps) when is_list(jumps) do
    Enum.reduce_while(jumps, {:ok, []}, fn
      %{"hostId" => id}, {:ok, acc} ->
        case local_id(id) do
          {:ok, id} when is_integer(id) -> {:cont, {:ok, acc ++ [{:local, id}]}}
          _ -> {:halt, {:error, :jumps}}
        end

      _other, _acc ->
        {:halt, {:error, :jumps}}
    end)
  end

  defp bulk_jumps(_not_a_list), do: {:error, :jumps}

  # --- credentials in a bulk file -------------------------------------------------

  # Returns `%{lowercased alias or name => credential id}` and the errors to report. An existing
  # credential of the user with the same name (any case) is reused, not duplicated. A new one is
  # created through `Credentials.create_credential/2`, so its secrets are encrypted the same way
  # as from the credential editor. Without a secret it is a named placeholder.
  defp import_credentials(user_id, raw) do
    existing =
      user_id
      |> Credentials.list_for_user(decrypt: false)
      |> Enum.reduce(%{}, fn cred, acc -> put_alias(acc, cred.name, cred.id) end)

    case raw do
      nil ->
        {existing, []}

      list when is_list(list) ->
        {aliases, errors} =
          list
          |> Enum.with_index(1)
          |> Enum.reduce({existing, []}, &import_credential(user_id, &1, &2))

        {aliases, Enum.reverse(errors)}

      _other ->
        {existing, ["credentials must be an array. No credentials were imported."]}
    end
  end

  defp import_credential(user_id, {raw, index}, {aliases, errors}) when is_map(raw) do
    alias_name = text(raw["alias"])
    name = text(raw["name"]) || alias_name

    cond do
      is_nil(name) ->
        {aliases, ["Credential #{index}: needs a name or an alias" | errors]}

      id = Map.get(aliases, String.downcase(name)) ->
        {put_alias(aliases, alias_name, id), errors}

      true ->
        case Credentials.create_credential(user_id, credential_attrs(raw, name)) do
          {:ok, cred} ->
            {aliases |> put_alias(name, cred.id) |> put_alias(alias_name, cred.id), errors}

          {:error, _reason} ->
            {aliases, ["Credential #{index} (#{name}): could not be created" | errors]}
        end
    end
  end

  defp import_credential(_user_id, {_raw, index}, {aliases, errors}),
    do: {aliases, ["Credential #{index}: is not a credential object" | errors]}

  defp credential_attrs(raw, name) do
    auth = if raw["authType"] == "key", do: "key", else: "password"
    password = if auth == "password", do: secret(raw["password"])
    key = if auth == "key", do: secret(raw["key"])
    key_password = if auth == "key", do: secret(raw["keyPassword"])

    description =
      text(raw["description"]) || if(password || key, do: nil, else: @placeholder_description)

    %{
      name: name,
      description: description,
      folder: text(raw["folder"]),
      tags: tags_string(raw["tags"]),
      authType: auth,
      username: text(raw["username"]),
      password: password,
      key: key,
      privateKey: key,
      keyPassword: key_password,
      keyType: text(raw["keyType"]),
      usageCount: 0
    }
  end

  defp put_alias(aliases, nil, _id), do: aliases
  defp put_alias(aliases, name, id), do: Map.put(aliases, String.downcase(name), id)

  # --- POST /host/ssh-config-import ----------------------------------------------

  @doc "Imports the hosts of the OpenSSH client config in `params[\"content\"]` for `user_id`."
  @spec ssh_config(String.t(), map()) :: {:ok, results()} | failure()
  def ssh_config(user_id, params) do
    content = params["content"]

    cond do
      not is_binary(content) ->
        {:error, 400, "content must be the text of an SSH config file"}

      byte_size(content) > @max_config_bytes ->
        {:error, 413, "The SSH config is larger than 1 MB. Import a smaller file."}

      String.trim(content) == "" ->
        {:error, 400, "content must be the text of an SSH config file"}

      true ->
        import_config(user_id, SshConfig.parse(content), overwrite?(params))
    end
  end

  defp import_config(_user_id, %{hosts: []}, _overwrite) do
    {:error, 400,
     "No importable Host entries found. A host needs a Host line with a concrete alias and a HostName."}
  end

  defp import_config(_user_id, %{hosts: hosts}, _overwrite) when length(hosts) > @max_hosts do
    {:error, 400,
     "The SSH config has #{length(hosts)} hosts. Maximum #{@max_hosts} hosts allowed per import. " <>
       "Split the file and import the parts."}
  end

  defp import_config(user_id, %{hosts: hosts, notes: notes}, overwrite) do
    existing = Hosts.list_for_user(user_id, decrypt: false)
    aliases = MapSet.new(hosts, & &1.alias)

    {entries, jump_notes} =
      Enum.map_reduce(hosts, [], fn host, acc ->
        {entry, note} = config_entry(host, aliases, existing)
        {entry, if(note, do: acc ++ [note], else: acc)}
      end)

    context = %{user_id: user_id, overwrite: overwrite, aliases: %{}}
    {:ok, entries |> run(existing, context) |> finish(notes ++ jump_notes)}
  end

  defp config_entry(host, aliases, existing) do
    label = ~s(Host "#{host.alias}")
    hops = Enum.map(host.proxy_jump, &resolve_hop(&1, aliases, existing))

    {jumps, note} =
      case Enum.find(hops, &match?({:unresolved, _}, &1)) do
        nil ->
          {hops, nil}

        {:unresolved, hop} ->
          {[],
           "#{label}: ProxyJump hop \"#{hop}\" matches no host in this file or in your hosts, " <>
             "so the host was imported without jump hosts. Set them in the host editor."}
      end

    params = %{
      "name" => host.alias,
      "ip" => host.hostname,
      "port" => host.port || 22,
      "username" => host.user || "",
      # No secret comes from a config file. "key" points the editor at the key the user still
      # has to add; "none" is the editor's own choice for a host with no stored auth.
      "authType" => if(host.identity_file, do: "key", else: "none"),
      "enableTerminal" => true,
      "enableSsh" => true,
      "notes" => identity_note(host.identity_file)
    }

    entry = %{label: label, local_id: host.alias, params: params, jumps: jumps, error: nil}
    {entry, note}
  end

  # A hop names an alias of this file first, then an existing host of the user by name or address.
  defp resolve_hop(hop, aliases, existing) do
    cond do
      MapSet.member?(aliases, hop.host) ->
        {:local, hop.host}

      host = Enum.find(existing, &hop_matches?(&1, hop)) ->
        {:existing, host.id}

      true ->
        {:unresolved, hop.host}
    end
  end

  defp hop_matches?(host, hop) do
    (host.name == hop.host or host.ip == hop.host) and
      (is_nil(hop.port) or Hosts.effective_ssh_port(host) == hop.port) and
      (is_nil(hop.user) or host.username == hop.user)
  end

  defp identity_note(nil), do: nil

  defp identity_note(path) do
    "Imported from an SSH config. Its IdentityFile #{path} is a file on the client machine and " <>
      "was not imported. Add the private key in the host editor."
  end

  # --- the shared import path ---------------------------------------------------

  defp run(entries, existing_hosts, context) do
    # First host wins for a duplicated identity: `list_for_user/2` is ordered by id.
    existing =
      Enum.reduce(existing_hosts, %{}, fn host, acc ->
        key = identity(host.ip, host.port, host.username, stored_jumps(host.jumpHosts))
        Map.put_new(acc, key, host.id)
      end)

    state = %{
      success: 0,
      updated: 0,
      skipped: 0,
      failed: 0,
      errors: [],
      imported: %{},
      existing: existing,
      written: MapSet.new()
    }

    entries
    |> order()
    |> Enum.reduce(state, &import_entry(&1, &2, context))
  end

  # Jump hosts before the hosts that use them (depth-first). A reference to an id that is not in
  # the file, or a cycle, fails the entry that holds it. Its dependents then fail on remap.
  defp order(entries) do
    indexed = Enum.with_index(entries)
    by_id = for {%{local_id: id} = entry, _} <- indexed, id != nil, into: %{}, do: {id, entry}

    positions =
      for {%{local_id: id}, position} <- indexed, id != nil, into: %{}, do: {id, position}

    {ordered, _marks} =
      Enum.reduce(indexed, {[], %{}}, fn {entry, position}, acc ->
        visit({entry, position}, by_id, positions, acc)
      end)

    Enum.reverse(ordered)
  end

  defp visit({entry, position}, by_id, positions, {ordered, marks}) do
    if Map.has_key?(marks, position) do
      {ordered, marks}
    else
      marks = Map.put(marks, position, :visiting)

      {entry, ordered, marks} =
        Enum.reduce(entry.jumps, {entry, ordered, marks}, fn
          {:local, id}, {entry, ordered, marks} ->
            visit_dependency(entry, id, by_id, positions, {ordered, marks})

          {:existing, _id}, acc ->
            acc
        end)

      {[entry | ordered], Map.put(marks, position, :done)}
    end
  end

  defp visit_dependency(entry, id, by_id, positions, {ordered, marks}) do
    case Map.fetch(by_id, id) do
      :error ->
        message =
          "#{entry.label}: jump host #{ref(id)} is not in this file. Add that host to the file, " <>
            "or set the jump host in the editor after the import."

        {fail(entry, message), ordered, marks}

      {:ok, dependency} ->
        position = Map.fetch!(positions, id)

        case Map.get(marks, position) do
          :visiting ->
            {fail(entry, "#{entry.label}: its jump hosts form a cycle"), ordered, marks}

          _other ->
            {ordered, marks} = visit({dependency, position}, by_id, positions, {ordered, marks})
            {entry, ordered, marks}
        end
    end
  end

  defp fail(entry, message), do: %{entry | error: entry.error || message}

  defp import_entry(%{error: error}, state, _context) when is_binary(error),
    do: failed(state, error)

  defp import_entry(entry, state, context) do
    with {:ok, jump_ids} <- remap_jumps(entry, state.imported),
         {:ok, params} <- resolve_credential(entry, entry.params, context),
         params = put_jumps(params, jump_ids),
         :ok <- validate(entry, params) do
      key = identity(params["ip"], params["port"], params["username"], jump_ids)
      write(entry, params, Map.fetch(state.existing, key), key, state, context)
    else
      {:error, message} -> failed(state, message)
    end
  end

  # `overwrite` is about hosts that existed before the import. A second entry for a host this
  # import already wrote (two aliases of one server, a duplicated row) is skipped either way, so
  # the first entry's values stand.
  defp write(entry, params, {:ok, host_id}, _key, state, context) do
    if context.overwrite and not MapSet.member?(state.written, host_id) do
      overwrite(entry, params, host_id, state, context)
    else
      state |> remember(entry, host_id) |> bump(:skipped)
    end
  end

  defp write(entry, params, :error, key, state, context) do
    attrs = HostParams.build_create_attrs(params, context.user_id)

    case Hosts.create_host(context.user_id, attrs) do
      {:ok, host} ->
        # A later entry with the same identity now matches this host instead of duplicating it.
        %{state | existing: Map.put(state.existing, key, host.id)}
        |> written(host.id)
        |> remember(entry, host.id)
        |> bump(:success)

      {:error, reason} ->
        failed(state, write_error(entry, reason))
    end
  end

  defp overwrite(entry, params, host_id, state, context) do
    case Hosts.update_host(context.user_id, host_id, HostParams.build_update_attrs(params)) do
      {:ok, host} -> state |> written(host.id) |> remember(entry, host.id) |> bump(:updated)
      {:error, reason} -> failed(state, write_error(entry, reason))
    end
  end

  defp write_error(entry, %Ecto.Changeset{} = changeset),
    do: "#{entry.label}: #{HostParams.changeset_message(changeset)}"

  defp write_error(entry, :not_found), do: "#{entry.label}: the matching host no longer exists"
  defp write_error(entry, _reason), do: "#{entry.label}: could not be saved"

  defp remap_jumps(entry, imported) do
    Enum.reduce_while(entry.jumps, {:ok, []}, fn
      {:existing, id}, {:ok, acc} ->
        {:cont, {:ok, acc ++ [id]}}

      {:local, id}, {:ok, acc} ->
        case Map.fetch(imported, id) do
          {:ok, host_id} ->
            {:cont, {:ok, acc ++ [host_id]}}

          :error ->
            {:halt,
             {:error,
              "#{entry.label}: jump host #{ref(id)} was not imported, so this host was not imported either"}}
        end
    end)
  end

  defp put_jumps(params, []), do: Map.put(params, "jumpHosts", nil)

  defp put_jumps(params, ids),
    do: Map.put(params, "jumpHosts", Enum.map(ids, &%{"hostId" => &1}))

  # A credential is found by its alias in this import (or the name of one the user has), then
  # by `credentialId` if the user owns it. Ids from another instance are never trusted blindly,
  # and a host that does not use credential auth keeps no credential link at all.
  defp resolve_credential(entry, params, context) do
    if (params["authType"] || params["authMethod"]) == "credential" do
      alias_id =
        case text(params["credentialAlias"]) do
          nil -> nil
          name -> Map.get(context.aliases, String.downcase(name))
        end

      owned_id =
        case int_param(params["credentialId"]) do
          id when is_integer(id) -> if Credentials.get_for_user(id, context.user_id), do: id
          _ -> nil
        end

      case alias_id || owned_id do
        nil ->
          {:error,
           "#{entry.label}: its credential was not found. Add it to the credentials of the file, " <>
             "or import the host with another auth type and pick the credential in the editor."}

        id ->
          {:ok, Map.put(params, "credentialId", id)}
      end
    else
      {:ok, Map.merge(params, %{"credentialId" => nil, "vaultProfileId" => nil})}
    end
  end

  defp validate(entry, params) do
    case HostParams.validate(params) do
      :ok -> :ok
      {:error, :invalid} -> {:error, "#{entry.label}: needs an ip and a port from 1 to 65535"}
    end
  end

  defp remember(state, %{local_id: nil}, _host_id), do: state

  defp remember(state, %{local_id: id}, host_id),
    do: %{state | imported: Map.put(state.imported, id, host_id)}

  defp written(state, host_id), do: %{state | written: MapSet.put(state.written, host_id)}

  defp bump(state, counter), do: Map.update!(state, counter, &(&1 + 1))

  defp failed(state, message),
    do: %{state | failed: state.failed + 1, errors: [message | state.errors]}

  defp finish(state, notes) do
    %{
      message:
        "Import completed: #{state.success} created, #{state.updated} updated, " <>
          "#{state.skipped} skipped, #{state.failed} failed",
      success: state.success,
      updated: state.updated,
      skipped: state.skipped,
      failed: state.failed,
      errors: notes ++ Enum.reverse(state.errors)
    }
  end

  # --- small helpers ------------------------------------------------------------

  # What makes two entries the same host. The jump path is part of it: private networks reuse
  # addresses, so 10.0.0.5 behind one bastion and 10.0.0.5 behind another are two machines.
  # Without it the second one was skipped, or with `overwrite` took over the first one's row.
  #
  # The username column is NOT NULL and the create path stores a missing username as "".
  defp identity(ip, port, username, jump_ids),
    do: {ip, port, if(is_binary(username), do: username, else: ""), jump_ids}

  # The jump path of a stored host, as the list of ids `remap_jumps/2` gives for an entry.
  defp stored_jumps(json) when is_binary(json) do
    case Jason.decode(json) do
      {:ok, jumps} when is_list(jumps) -> for %{"hostId" => id} <- jumps, do: id
      _other -> []
    end
  end

  defp stored_jumps(_none), do: []

  defp overwrite?(params), do: params["overwrite"] in [true, "true", 1, "1"]

  defp ref(id) when is_binary(id), do: ~s("#{id}")
  defp ref(id), do: to_string(id)

  defp int_param(value) when is_integer(value), do: value

  defp int_param(value) when is_binary(value) do
    case Integer.parse(String.trim(value)) do
      {int, ""} -> int
      _ -> nil
    end
  end

  defp int_param(_value), do: nil

  defp text(value) when is_binary(value) do
    case String.trim(value) do
      "" -> nil
      trimmed -> trimmed
    end
  end

  defp text(_value), do: nil

  # Secrets are kept byte for byte. Only a blank value counts as absent.
  defp secret(value) when is_binary(value), do: if(String.trim(value) == "", do: nil, else: value)
  defp secret(_value), do: nil

  defp tags_string(tags) when is_list(tags),
    do: tags |> Enum.map(&text/1) |> Enum.reject(&is_nil/1) |> Enum.join(",")

  defp tags_string(tags), do: text(tags) || ""
end
