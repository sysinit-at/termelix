defmodule TermelixWeb.HostExport do
  @moduledoc """
  Host export for `GET /host/db/hosts/export` (the SPA's "Export all") and
  `GET /host/db/hosts/export?share=1` ("Export for sharing").

  The file is the input of `POST /host/bulk-import` (`TermelixWeb.HostImport`): the same field
  names, `exportId` as the file-local id, `jumpHosts` as `[{hostId: <exportId>}]`, and credential
  links as `credentialAlias` plus a `credentials` array.

  **No secret is ever exported**, in either mode. Secrets are write-only (repo `CLAUDE.md`), and a
  file on disk is exactly where a write-only secret must not end up. Each host row is built from
  an ALLOWLIST of non-secret fields (`@host_fields`), never by dropping known secrets from the
  whole row, so a secret column added later is not exported by default. The credentials array
  is read with a query that selects only non-secret columns. The response says so in
  `secretsIncluded: false` and `notice`.

  Upstream exported the decrypted secrets in "Export all". This port does not: an imported host
  needs its secrets entered again (an imported credential arrives as a named placeholder).

  "For sharing" also leaves out what belongs to the exporting user rather than to the hosts:
  private `notes`, `pin`, `quickActions` (they point at the user's snippets) and the secret
  presence flags.
  """

  import Ecto.Query, only: [from: 2]

  alias Termelix.Hosts
  alias Termelix.Repo
  alias Termelix.Schema.SshCredential
  alias TermelixWeb.HostNormalizer

  @version "1"

  @notice "Secrets are not exported: passwords, private keys, key passphrases and proxy " <>
            "passwords. Enter them again after the import. Imported credentials are placeholders."

  # Every field a host row carries, in the names `POST /host/bulk-import` reads. Nothing secret.
  @host_fields ~w(connectionType name ip port username folder tags pin notes color icon authType
                  keyType useWarpgate overrideCredentialUsername enableTerminal enableTunnel
                  tunnelConnections quickActions enableFileManager scpLegacy enableTmuxMonitor
                  enableTmuxShell showTerminalInSidebar showFileManagerInSidebar showTunnelInSidebar
                  showServerStatsInSidebar defaultPath statsConfig terminalConfig
                  forceKeyboardInteractive useSocks5 socks5Host socks5Port socks5Username
                  socks5ProxyChain macAddress wolBroadcastAddress portKnockSequence enableSsh
                  sshPort)a

  # Whether a secret is stored. Not secrets themselves, and they tell the reader of an "Export
  # all" file which hosts need a secret entered again.
  @presence_fields ~w(hasPassword hasKey hasKeyPassword hasSocks5Password)a

  # Left out of a share export: they belong to the exporting user, not to the hosts.
  @personal_fields ~w(notes pin quickActions)a

  @doc """
  The export of all of `user_id`'s own hosts. `share?` selects the sharing variant.
  """
  @spec export(String.t(), boolean()) :: map()
  def export(user_id, share?) do
    hosts = Hosts.list_for_user(user_id, decrypt: false)
    exported_ids = MapSet.new(hosts, & &1.id)
    credential_rows = credential_rows(user_id)
    credential_names = Map.new(credential_rows, &{&1.id, &1.name})

    rows = Enum.map(hosts, &host_row(&1, exported_ids, credential_names, share?))

    %{
      version: @version,
      exportedAt: DateTime.utc_now() |> DateTime.truncate(:millisecond) |> DateTime.to_iso8601(),
      shareMode: share?,
      secretsIncluded: false,
      notice: @notice,
      credentials: credentials(credential_rows, rows),
      hosts: rows
    }
  end

  defp host_row(host, exported_ids, credential_names, share?) do
    shaped = HostNormalizer.transform(host)

    fields =
      if share?, do: @host_fields -- @personal_fields, else: @host_fields ++ @presence_fields

    shaped
    |> Map.take(fields)
    |> Map.put(:exportId, host.id)
    |> Map.put(:jumpHosts, jump_hosts(host.jumpHosts, exported_ids))
    |> put_credential_alias(host, credential_names)
  end

  # Only jump hosts that are in this file. A reference to a deleted host would make the import
  # fail the whole host ("jump host not in the file"), so it is dropped here.
  defp jump_hosts(json, exported_ids) do
    case decode_list(json) do
      [] ->
        []

      jumps ->
        jumps
        |> Enum.map(&jump_id/1)
        |> Enum.filter(&MapSet.member?(exported_ids, &1))
        |> Enum.map(&%{hostId: &1})
    end
  end

  defp jump_id(%{"hostId" => id}), do: to_int(id)
  defp jump_id(_other), do: nil

  # A credential link becomes the credential's name, which `credentials[].alias` carries. The
  # database id means nothing in another account or instance.
  defp put_credential_alias(row, %{authType: "credential", credentialId: id}, names)
       when is_integer(id) do
    case Map.fetch(names, id) do
      {:ok, name} -> Map.put(row, :credentialAlias, name)
      :error -> row
    end
  end

  defp put_credential_alias(row, _host, _names), do: row

  # Non-secret columns only. The secret columns are never read here.
  defp credential_rows(user_id) do
    Repo.all(
      from c in SshCredential,
        where: c.userId == ^user_id,
        order_by: [asc: c.id],
        select: %{
          id: c.id,
          name: c.name,
          description: c.description,
          folder: c.folder,
          tags: c.tags,
          authType: c.authType,
          username: c.username,
          keyType: c.keyType
        }
    )
  end

  # The credentials the exported hosts link to, once each, in the import's shape.
  defp credentials(credential_rows, rows) do
    used = rows |> Enum.map(& &1[:credentialAlias]) |> Enum.reject(&is_nil/1) |> MapSet.new()

    credential_rows
    |> Enum.filter(&MapSet.member?(used, &1.name))
    |> Enum.uniq_by(& &1.name)
    |> Enum.map(fn cred ->
      %{
        alias: cred.name,
        name: cred.name,
        description: cred.description,
        folder: cred.folder,
        tags: split_tags(cred.tags),
        authType: cred.authType,
        username: cred.username,
        keyType: cred.keyType
      }
    end)
  end

  defp split_tags(tags) when is_binary(tags),
    do: tags |> String.split(",") |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))

  defp split_tags(_tags), do: []

  defp decode_list(json) when is_binary(json) and json != "" do
    case Jason.decode(json) do
      {:ok, list} when is_list(list) -> list
      _ -> []
    end
  end

  defp decode_list(_json), do: []

  defp to_int(id) when is_integer(id), do: id

  defp to_int(id) when is_binary(id) do
    case Integer.parse(id) do
      {n, ""} -> n
      _ -> nil
    end
  end

  defp to_int(_id), do: nil
end
