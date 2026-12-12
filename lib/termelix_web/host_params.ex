defmodule TermelixWeb.HostParams do
  @moduledoc """
  Turns `/host` request params (camelCase, string keys) into `Termelix.Schema.Host` attrs.

  A port of the `sshDataObj` construction in the Node `host.ts`. Shared by
  `TermelixWeb.HostController` (single-host create/update) and `TermelixWeb.HostImport` (bulk and
  SSH config import), so an imported host is written exactly like one saved in the editor.
  """

  alias Termelix.Hosts.ProxyChain
  alias Termelix.Schema.Host

  # --- request validation -----------------------------------------------------

  # Mirrors the Node guard: userId (from the token, always present) + a non-empty ip +
  # a valid numeric port. SSH-key content validation (parseSSHKey) is deferred with the
  # rest of the SSH-key handling breadth work.
  @doc "The upfront guard every host write passes: a non-empty `ip` and a port from 1 to 65535."
  @spec validate(map()) :: :ok | {:error, :invalid}
  def validate(params) do
    if non_empty_string?(params["ip"]) and valid_port?(params["port"]) do
      :ok
    else
      {:error, :invalid}
    end
  end

  # --- attrs builders (port of the `sshDataObj` construction in host.ts) -------

  # SSH is the only protocol the server serves, so `connectionType` is pinned rather than
  # taken from the request — the API must not mint hosts no subsystem can reach.
  @connection_type "ssh"

  @doc "Schema attrs for a new host from request params (string keys)."
  @spec build_create_attrs(map(), String.t()) :: map()
  def build_create_attrs(params, user_id) do
    auth = first_truthy([params["authType"], params["authMethod"]])
    username = effective_username(params)
    name = effective_name(params["name"], username, params["ip"])

    params
    |> base_attrs(auth, username, name)
    |> Map.put(:userId, user_id)
    |> Map.put(:folder, nilify(params["folder"]))
    |> put_create_secrets(params, auth)
    |> put_socks5_password(params, :create)
    |> put_look_fields(params)
  end

  @doc "Schema attrs for an update. Secrets are replace-only: a blank or absent one is left out."
  @spec build_update_attrs(map()) :: map()
  def build_update_attrs(params) do
    auth = first_truthy([params["authType"], params["authMethod"]])
    username = effective_username(params)
    name = effective_name(params["name"], username, params["ip"])

    params
    |> base_attrs(auth, username, name)
    |> Map.put(:folder, params["folder"])
    |> put_update_secrets(params, auth)
    |> put_socks5_password(params, :update)
    |> put_look_fields(params)
  end

  # Host `color` and `icon`, as upstream's `normalizeHostLookFields`: a key left out of the body
  # keeps the stored value, so a client that does not know the fields (the macOS client, an older
  # SPA) never clears them. A value that is not valid stores nil instead of failing the save. The
  # color is stored lowercase.
  defp put_look_fields(attrs, params) do
    attrs
    |> put_look_field(params, "color", :color, &normalize_color/1)
    |> put_look_field(params, "icon", :icon, &normalize_icon/1)
  end

  defp put_look_field(attrs, params, param_key, key, normalize) do
    case Map.fetch(params, param_key) do
      {:ok, value} -> Map.put(attrs, key, normalize.(value))
      :error -> attrs
    end
  end

  defp normalize_color(value) when is_binary(value) do
    if Regex.match?(Host.color_format(), value), do: String.downcase(value), else: nil
  end

  defp normalize_color(_value), do: nil

  defp normalize_icon(value) when is_binary(value) do
    if Regex.match?(Host.icon_format(), value), do: value, else: nil
  end

  defp normalize_icon(_value), do: nil

  # Fields set identically on create and update (folder, userId and the auth-conditional
  # secrets differ and are layered on by the callers above). `socks5Password` is a secret and is
  # written by `put_socks5_password/3`, not here. `sudoPassword` is not written at all any more —
  # see the note above `scrub_blob_secrets/1`.
  defp base_attrs(params, auth, username, name) do
    %{
      connectionType: @connection_type,
      name: name,
      tags: tags_to_string(params["tags"]),
      ip: params["ip"],
      port: params["port"],
      username: username,
      authType: auth,
      useWarpgate: bool_param(params["useWarpgate"]),
      credentialId: nilify(params["credentialId"]),
      vaultProfileId: nilify(params["vaultProfileId"]),
      overrideCredentialUsername: bool_param(params["overrideCredentialUsername"]),
      pin: bool_param(params["pin"]),
      enableTerminal: bool_param(params["enableTerminal"]),
      enableTunnel: bool_param(params["enableTunnel"]),
      tunnelConnections: json_array(params["tunnelConnections"]),
      jumpHosts: json_array(params["jumpHosts"]),
      quickActions: json_array(params["quickActions"]),
      enableFileManager: bool_param(params["enableFileManager"]),
      scpLegacy: bool_param(params["scpLegacy"]),
      enableTmuxMonitor: bool_param(params["enableTmuxMonitor"]),
      # NOT `bool_param/1`. `enableTmuxShell` is tri-state — nil means "not decided, detect tmux
      # and use it if present", which is the default-on behaviour. `bool_param/1` collapses both
      # nil and an absent key to `false`, which would permanently opt every existing host OUT
      # of tmux the first time anything saved it.
      enableTmuxShell: tristate(params["enableTmuxShell"]),
      showTerminalInSidebar: bool_param(params["showTerminalInSidebar"]),
      showFileManagerInSidebar: bool_param(params["showFileManagerInSidebar"]),
      showTunnelInSidebar: bool_param(params["showTunnelInSidebar"]),
      showServerStatsInSidebar: bool_param(params["showServerStatsInSidebar"]),
      defaultPath: nilify(params["defaultPath"]),
      # Both blobs are scrubbed of secret keys before they reach this unencrypted column — see
      # `scrub_blob_secrets/1`. `terminalConfig` is where the old editor put the sudo password;
      # `statsConfig` has no history of it, but the guard costs nothing extra and a client that
      # nests a `password`/`keyPassword` in either blob (by mistake or on an old build) must not
      # have it persisted in the clear.
      statsConfig: json_config(scrub_blob_secrets(params["statsConfig"])),
      terminalConfig: json_config(scrub_blob_secrets(params["terminalConfig"])),
      # Stored as the text "true"/"false" (the column is TEXT). GET returns a real boolean, see
      # `HostNormalizer`.
      forceKeyboardInteractive:
        if(bool_param(params["forceKeyboardInteractive"]), do: "true", else: "false"),
      notes: nilify(params["notes"]),
      useSocks5: bool_param(params["useSocks5"]),
      socks5Host: nilify(params["socks5Host"]),
      socks5Port: nilify(params["socks5Port"]),
      socks5Username: nilify(params["socks5Username"]),
      # A list of node maps (or nil), not JSON: `Termelix.Hosts` splits the node passwords into
      # the encrypted `socks5ProxyChainSecrets` column and merges them replace-only with the
      # stored ones, which needs the stored row. See `Termelix.Hosts.ProxyChain`.
      socks5ProxyChain: ProxyChain.from_param(params["socks5ProxyChain"]),
      macAddress: nilify(params["macAddress"]),
      wolBroadcastAddress: nilify(params["wolBroadcastAddress"]),
      portKnockSequence: json_blob(params["portKnockSequence"]),
      enableSsh: bool_param(params["enableSsh"]),
      sshPort: params["sshPort"] || params["port"] || 22
    }
  end

  # On create the auth-type block always writes password/key/keyPassword/keyType.
  defp put_create_secrets(attrs, params, auth) do
    secrets =
      cond do
        auth == "password" ->
          %{password: nilify(params["password"]), key: nil, keyPassword: nil, keyType: nil}

        auth == "key" ->
          %{
            key: nilify(params["key"]),
            keyPassword: nilify(params["keyPassword"]),
            keyType: params["keyType"],
            password: nilify(params["password"])
          }

        auth == "credential" ->
          %{password: nilify(params["password"]), key: nil, keyPassword: nil, keyType: nil}

        true ->
          # "agent" and any unknown type
          %{password: nil, key: nil, keyPassword: nil, keyType: nil}
      end

    Map.merge(attrs, secrets)
  end

  # On update the auth-type block preserves stored secrets unless a new value is supplied:
  # password/key/keyType are only written when truthy, so an omitted secret keeps its
  # ciphertext.
  defp put_update_secrets(attrs, params, auth) do
    cond do
      auth == "password" ->
        attrs
        |> put_if_truthy(:password, params["password"])
        |> Map.merge(%{key: nil, keyPassword: nil, keyType: nil})

      auth == "key" ->
        attrs
        |> put_if_truthy(:key, params["key"])
        |> put_if_present(:keyPassword, params, "keyPassword")
        |> put_if_truthy(:keyType, params["keyType"])
        |> Map.put(:password, nilify(params["password"]))

      auth == "credential" ->
        Map.merge(attrs, %{
          password: nilify(params["password"]),
          key: nil,
          keyPassword: nil,
          keyType: nil
        })

      true ->
        # "agent" and any unknown type
        Map.merge(attrs, %{password: nil, key: nil, keyPassword: nil, keyType: nil})
    end
  end

  # The SOCKS5 proxy password follows the same replace-only rule as the host password.
  #
  # It used to be written by `base_attrs/4` on every save, so any PUT without it (the SPA and the
  # macOS client never see it, because GET strips it) wiped the stored value. Now:
  #
  # - no single proxy in use (`useSocks5` off, or no `socks5Host`, which is how the SPA sends
  #   chain mode): the stored password is cleared, the same way switching `authType` clears the
  #   secrets of the old auth type;
  # - otherwise a non-blank value replaces it, and on update a blank or absent value keeps it.
  defp put_socks5_password(attrs, params, mode) do
    cond do
      not single_socks5_proxy?(params) -> Map.put(attrs, :socks5Password, nil)
      mode == :create -> Map.put(attrs, :socks5Password, nilify(params["socks5Password"]))
      true -> put_if_truthy(attrs, :socks5Password, params["socks5Password"])
    end
  end

  defp single_socks5_proxy?(params),
    do: bool_param(params["useSocks5"]) and non_empty_string?(params["socks5Host"])

  # --- small value helpers ----------------------------------------------------

  # The `ssh_data.username` column is NOT NULL, so an absent username stores "".
  defp effective_username(params), do: nilify(params["username"]) || ""

  defp effective_name(name, username, ip) do
    cond do
      truthy?(name) -> name
      truthy?(username) -> "#{username}@#{ip}"
      true -> to_string(ip)
    end
  end

  defp put_if_truthy(map, key, value) do
    if truthy?(value), do: Map.put(map, key, value), else: map
  end

  # Sets `key` (to value-or-nil) only when the caller included `param_key` in the body,
  # matching Node's `if (keyPassword !== undefined) ...`.
  defp put_if_present(map, key, params, param_key) do
    if Map.has_key?(params, param_key),
      do: Map.put(map, key, nilify(params[param_key])),
      else: map
  end

  defp tags_to_string(tags) when is_list(tags), do: Enum.join(tags, ",")
  defp tags_to_string(tags) when is_binary(tags), do: tags
  defp tags_to_string(_), do: ""

  # Array.isArray(x) ? JSON.stringify(x) : null
  defp json_array(x) when is_list(x), do: Jason.encode!(x)
  defp json_array(_), do: nil

  # x ? (typeof x === "string" ? x : JSON.stringify(x)) : null
  # --- the sudo password ---------------------------------------------------
  #
  # No longer accepted or stored, and the editor no longer asks for one.
  #
  # It existed for sudo auto-fill, where the server typed it into the PTY at a password prompt.
  # That is a credential-reveal primitive however it is gated — writing into the PTY is
  # indistinguishable from the user typing, so whether it comes back echoed is decided by the
  # REMOTE's terminal settings, which this server cannot see — so the feature was removed. Nothing
  # reads the value now, and a stored secret with no consumer is liability rather than a feature:
  # it can leak and it cannot help.
  #
  # `terminalConfig` and `statsConfig` are both scrubbed on write, because `terminalConfig` is
  # where the old editor put the sudo password, both columns are unencrypted, and a client that
  # has not been updated (or that nests a secret in either blob by mistake) is still sending one.
  #
  # `@secret_fields` still lists `sudoPassword`, so anything left in the column stays redacted and
  # encrypted; migration 20260726210000 nulls it.
  #
  # The key set mirrors `TermelixWeb.HostNormalizer.@blob_secret_keys` (the read-side scrubber)
  # and `Termelix.UserDataExport.@blob_secret_keys` (the export scrubber) — the same three keys
  # must never reach either blob from any of the three sides.
  @blob_secret_keys ~w(sudoPassword password keyPassword)

  # Never store a secret in either blob. Handles both the map the SPA sends and a pre-encoded
  # string, because both reach `json_config/1`.
  # RECURSIVE, for the same reason the normalizer's is: dropping only a top-level map key let
  # `[{"sudoPassword":"x"}]` and `{"a":{"sudoPassword":"x"}}` through to storage in cleartext.
  defp scrub_blob_secrets(config) when is_map(config) do
    config
    |> Enum.reject(fn {key, _value} -> blob_secret_key?(key) end)
    |> Map.new(fn {key, value} -> {key, scrub_blob_secrets(value)} end)
  end

  defp scrub_blob_secrets(config) when is_list(config),
    do: Enum.map(config, &scrub_blob_secrets/1)

  defp scrub_blob_secrets(config) when is_binary(config) do
    case Jason.decode(config) do
      # Decoded and scrubbed whatever the shape — a list is as capable of carrying the key as a
      # map, and an earlier `when is_map(decoded)` guard simply returned those unchanged.
      {:ok, decoded} ->
        scrub_blob_secrets(decoded)

      _undecodable ->
        # DROPPED, not stored verbatim. This clause used to return the string unchanged, which
        # meant a blob that merely fails to parse carried whatever it liked into an unencrypted
        # column — the trigger skips invalid JSON and the read path returns nil for it, so it was
        # invisible from the API and still sat there in the clear. It surfaced in the ENCRYPTED
        # data export, which is documented as never exposing plaintext.
        #
        # Nothing is lost: `HostNormalizer.parse_json/2` already resolves an undecodable blob to
        # nil, so this was never readable as configuration by anyone.
        nil
    end
  end

  defp scrub_blob_secrets(config), do: config

  defp blob_secret_key?(key) when is_atom(key), do: blob_secret_key?(Atom.to_string(key))
  defp blob_secret_key?(key) when is_binary(key), do: key in @blob_secret_keys
  defp blob_secret_key?(_key), do: false

  defp json_config(x) when is_binary(x), do: if(x == "", do: nil, else: x)
  defp json_config(x) when x in [nil, false, 0, 0.0], do: nil
  defp json_config(x), do: Jason.encode!(x)

  # x ? JSON.stringify(x) : null
  defp json_blob(x) when x in [nil, false, 0, 0.0, ""], do: nil
  defp json_blob(x), do: Jason.encode!(x)

  # JS `||` chain — first value that is not JS-falsy, else `default`.
  defp first_truthy(values, default \\ nil), do: Enum.find(values, default, &truthy?/1)

  # JS truthiness for the values the frontend actually sends (booleans/strings/numbers). Right for
  # names and secrets, where a value that happens to be the text "false" must survive. Wrong for
  # boolean fields: use `bool_param/1` there.
  defp truthy?(value), do: value not in [nil, false, 0, 0.0, ""]

  # A boolean field. Real booleans, numbers and nil coerce exactly as `truthy?/1` does. The text
  # "false" and "0" mean false: the host GET returned `forceKeyboardInteractive` as the string
  # "false", and JS truthiness turned every client round-trip of it into ON (Chaku #640).
  defp bool_param(value) when is_binary(value),
    do: String.downcase(String.trim(value)) not in ["", "false", "0"]

  defp bool_param(value), do: truthy?(value)

  # A boolean that is allowed to be undecided. JSON `null` and an absent key both mean "leave it
  # to detection"; anything else is coerced the way the rest of this controller coerces booleans.
  defp tristate(nil), do: nil
  defp tristate(true), do: true
  defp tristate(false), do: false
  defp tristate("true"), do: true
  defp tristate("false"), do: false
  defp tristate(""), do: nil
  defp tristate(other), do: bool_param(other)

  # JS `x || null` for scalars.
  defp nilify(value), do: if(truthy?(value), do: value, else: nil)

  defp non_empty_string?(v), do: is_binary(v) and String.trim(v) != ""

  defp valid_port?(p), do: is_integer(p) and p > 0 and p <= 65_535

  # A rejected private key already carries an operator-facing explanation naming the format
  # problem (`Termelix.SSH.KeyDecode.message/1` via `Hosts.validate_key_formats/1`). Collapsing
  # every changeset into "Invalid SSH data" threw that away and left the user with a key that
  # will not save and no reason — which is the failure mode the write-time check exists to
  # prevent. Only the message is surfaced; no field value ever is.
  @doc "A host changeset's errors as one line naming each field and problem, never a value."
  @spec changeset_message(Ecto.Changeset.t()) :: String.t()
  def changeset_message(%Ecto.Changeset{} = changeset) do
    changeset
    |> Ecto.Changeset.traverse_errors(fn {message, opts} ->
      Regex.replace(~r/%\{(\w+)\}/, message, fn _, key ->
        opts |> Keyword.get(String.to_existing_atom(key), "") |> to_string()
      end)
    end)
    |> Enum.flat_map(fn {field, messages} -> Enum.map(messages, &"#{field}: #{&1}") end)
    |> case do
      [] -> "Invalid SSH data"
      messages -> Enum.join(messages, "; ")
    end
  end
end
