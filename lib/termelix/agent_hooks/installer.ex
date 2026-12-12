defmodule Termelix.AgentHooks.Installer do
  @moduledoc """
  Put the hook configuration on the remote host so the agent CLI actually calls us.

  Feature 1A built the whole server side — mint a per-pane token, authenticate it, normalize the
  event, merge it into the pane's state. What it could not do is make an agent fire a hook. This
  module is that last mile: it writes the token and the Claude Code hook config onto the host the
  session lives on, and it is the only place in the system that touches somebody else's dotfiles.

  ## The three rules that shape everything here

  **The token never reaches an argv.** `Termelix.Tmux.exec/3` puts the whole command into one
  remote argv, which is visible in `ps` to every other user on that box for as long as it runs. So
  the secret travels over SFTP (`Termelix.SSH.Sftp.write_file/4`) into a file, and only the
  non-secret steps — `mkdir`, `chmod`, the symlink probe — go through `exec`. The hook config
  itself never contains the token either: it reads `$(cat ~/.termelix/hook-token)` at hook-exec
  time, which means rotating the token is a one-file write with no re-install, and the config is
  safe for the user to read, paste or commit.

  The residual, stated rather than hidden: curl's OWN argv carries the header, so for the
  sub-second life of each hook the token is readable in `ps` **on the remote host**. That is a
  different exposure from ours — it is the user's own process on the box the agent already runs
  on — but it is not zero, and `curl -K <0600 config file>` closes it if it ever matters. What
  this module guarantees is that the token never appears in a command line *Termelix* sends.

  **We never destroy a file we did not fully understand.** `settings.json` is the user's, not
  ours. `settings_merge/2` is add-only: every key that was there stays there. If the existing
  content will not parse, the merge REFUSES and `install/3` writes nothing — a clobbered
  `settings.json` is a much worse outcome than an install that did not happen. And the path is
  probed with `test -L` first: a symlink means the file we would rewrite is somewhere we were
  never told about, so we stop.

  **Re-installing is not appending.** Our hook entries carry a marker in the command string
  (a trailing `# termelix-hook:v<n>` comment), so a re-install — same version or a bump —
  strips the ones we wrote before and puts the current ones back. Install twice, get one set. The
  marker rides in a shell comment rather than an extra JSON key because an unknown key inside a
  hook group is a schema risk we would be taking with the user's config; a trailing comment in a
  command string is not. The top-level `_termelixHooks` object is a manifest (what version is
  installed, against which URL) and is not what ownership is decided by.

  ## What the hooks send

  Claude Code hands a hook its event JSON on stdin, using its own field names (`session_id`,
  `tool_name`, `message`). `Termelix.AgentHooks.Claude` parses `event` / `sessionId` / `tool` /
  `prompt`. The installed command bridges the two with `jq` when the host has it, and falls back
  to a minimal `printf` payload (event + pane) when it does not. The fallback is deliberate rather
  than fatal: the signal this whole feature exists for is `Stop` -> `:ready`, and that survives
  with no `jq` at all. What degrades is the detail — the tool name, the session id, and the
  approval prompt text.

  No `seq` is emitted. A monotone sub-second counter is not portable across GNU and BSD `date`,
  and a seq that collides within a second is worse than none — `Termelix.AgentHooks.reduce/3`
  drops an event whose seq is not strictly newer, so a colliding seq would silently discard a real
  `Stop`. Ordering therefore rests on the done-holdoff, exactly as `Termelix.AgentHooks`
  documents for an agent that omits `seq`.

  ## Out of scope (follow-ups, deliberately not built here)

    * **Uninstall / cleanup on session end.** `SessionEnd` revokes the token, which is what makes
      the leftover config inert, but the hook entries stay in `settings.json` until the next
      install replaces them. A `remove/2` that strips marked groups is the natural next step.
    * **The reverse-SSH-tunnel transport** for hosts that cannot reach Termelix directly. Today
      the base URL must be reachable *from the host*, and installation is refused when it is not
      configured.
    * **Any agent CLI but Claude.** `agent_kind` is threaded through so a second normalizer +
      block builder is a seam, not a rewrite.
  """

  alias Termelix.AgentHooks.Claude
  alias Termelix.Audit
  alias Termelix.Settings
  alias Termelix.SSH.Sftp
  alias Termelix.Tmux

  @version 1

  # Read by the shell at hook-exec time, never baked into the config. Tilde-expanded inside the
  # command substitution, so this works regardless of what `$HOME` is at install time.
  #
  # PER-PANE, and it has to be. Tokens are minted for `(user, host, pane)`, but `~/.claude/settings.json`
  # is ONE file shared by every Claude process on the host, so a single token path meant the second
  # install overwrote the first and every agent on that host then authenticated as the
  # last-installed pane — misattributing its state, and letting one pane's `SessionEnd` revoke
  # another's. The pane is recovered at hook-exec time from `$TMUX_PANE`, which tmux sets in every
  # pane's environment, so one shared config still resolves the right token per pane. If
  # `$TMUX_PANE` is unset (not under tmux) the `cat` finds nothing, the request carries no valid
  # bearer and the server refuses it — fail-closed, which is the right direction for a credential.
  @token_file "~/.termelix/hook-token-${TMUX_PANE#%}"

  @token_dir_rel ".termelix"
  @settings_rel ".claude/settings.json"

  # Tool-scoped events take a matcher; the lifecycle events do not.
  @matcher_events ~w(PreToolUse PostToolUse)

  @marker_key "_termelixHooks"
  @command_marker "termelix-hook:"

  # Generous next to curl's own `-m 5`: the ceiling is there so a wedged hook cannot hold a turn,
  # and curl's timeout is what actually bounds it.
  @hook_timeout_seconds 10

  @typedoc "What a successful install reports back."
  @type installed :: %{version: pos_integer(), settingsPath: String.t(), tokenPath: String.t()}

  @doc "The hook-config version this build installs."
  @spec version() :: pos_integer()
  def version, do: @version

  @doc "The events the installed config subscribes to — exactly what `Termelix.AgentHooks.Claude` normalizes."
  @spec events() :: [String.t()]
  def events, do: Claude.events()

  # --- the pure builders ------------------------------------------------------

  @doc """
  The curl invocation every installed hook ends in.

  The URL is baked in (it is not a secret) and single-quoted, so nothing in it can be read as
  shell syntax; `validate_base_url/1` refuses a URL that could break out of those quotes anyway.
  The token is NOT baked in — `$(cat #{@token_file})` reads it from the 0600 file at hook-exec
  time.

  `insecure?` defaults to the `agent_hook_insecure_tls` setting (default false). It adds `-k`, and
  it exists for the self-hosted instance behind a private CA that the remote host does not trust;
  everything else should fix the trust store instead.
  """
  @spec hook_command(String.t(), boolean() | nil) :: String.t()
  def hook_command(base_url, insecure? \\ nil) do
    insecure? = if is_nil(insecure?), do: Settings.agent_hook_insecure_tls?(), else: insecure?

    "curl -sS -m 5" <>
      if(insecure?, do: " -k", else: "") <>
      " -H \"Authorization: Bearer $(cat #{@token_file})\"" <>
      " -H 'Content-Type: application/json' -d @- " <> single_quote(base_url)
  end

  @doc """
  The Termelix-owned block as it appears inside `settings.json`: a `hooks` map covering exactly
  `events/0`, plus the `#{@marker_key}` manifest.

  Deliberately timestamp-free — the block is an input to `settings_merge/2`, and a clock in it
  would make re-installing the same version produce a different file every time.
  """
  @spec hook_block(String.t(), pos_integer(), boolean() | nil) :: map()
  def hook_block(base_url, version \\ @version, insecure? \\ nil) do
    insecure? = if is_nil(insecure?), do: Settings.agent_hook_insecure_tls?(), else: insecure?

    %{
      @marker_key => %{"version" => version, "url" => base_url, "events" => events()},
      "hooks" =>
        Map.new(events(), fn event ->
          {event, [group(event, base_url, version, insecure?)]}
        end)
    }
  end

  @doc """
  Merge `block` into the host's existing `settings.json` text and return the text to write.

  The load-bearing function of the whole feature, and the reason it is pure: everything that could
  ruin somebody's day happens here, and none of it needs a network.

    * **Add-only.** Every key the user had survives. Unknown top-level keys, unknown hook events,
      other tools' hook groups — all preserved.
    * **Marker-owned.** Only hook ENTRIES whose command carries `#{@command_marker}` are ours. A
      re-install (or a version bump) replaces them; it never appends a second copy. An entry the
      user added to a group we also write survives — the group goes only when nothing is left in
      it.
    * **Idempotent.** Merging the same block twice is byte-identical to merging it once.
    * **Tolerant, and refusing.** `nil`, `""` and whitespace mean "no settings yet". Anything that
      does not parse as a JSON object — or a `hooks` value that is not a map of lists — yields
      `{:error, :unparseable_settings}`, and `install/3` then writes NOTHING. We would rather
      install no hooks than overwrite a file we could not read.

  Output has recursively sorted keys and is pretty-printed, so re-installing produces a stable
  diff instead of a reshuffled file.
  """
  @spec settings_merge(String.t() | nil, map()) ::
          {:ok, String.t()} | {:error, :unparseable_settings | :unencodable_settings}
  def settings_merge(existing, block) when is_map(block) do
    with {:ok, current} <- decode_settings(existing),
         {:ok, hooks} <- merge_hooks(Map.get(current, "hooks"), Map.fetch!(block, "hooks")) do
      current
      |> Map.put("hooks", hooks)
      |> Map.put(@marker_key, Map.fetch!(block, @marker_key))
      |> encode_settings()
    end
  end

  @doc """
  Whether `url` is safe to bake into a shell command and to hand to curl.

  An http(s) absolute URL with no whitespace, control bytes or single quotes. The quote rule is
  what makes `hook_command/2`'s quoting airtight rather than merely usual.
  """
  @spec validate_base_url(term()) :: :ok | {:error, :invalid_base_url}
  def validate_base_url(url) when is_binary(url) do
    cond do
      not (String.starts_with?(url, "http://") or String.starts_with?(url, "https://")) ->
        {:error, :invalid_base_url}

      String.match?(url, ~r/['\s\x00-\x1f\x7f]/) ->
        {:error, :invalid_base_url}

      true ->
        :ok
    end
  end

  def validate_base_url(_url), do: {:error, :invalid_base_url}

  # --- the remote steps -------------------------------------------------------

  @doc """
  Install the hook config for one pane on `host`.

  `opts` carries `:token` (the plaintext from `Termelix.AgentHooks.Tokens.mint/4`, written to the
  0600 file and never logged), `:base_url` (defaults to the `agent_hook_base_url` setting),
  `:pane`, `:session`, `:agent_kind` and `:username` (the audit actor label).

  The order is not arbitrary: the private directory is created (and made `0700`) before the token
  lands in it, so the token is never briefly readable by another user on the box; the symlink
  probe runs before anything touches `settings.json`; and the merge is proven to succeed before a
  single byte is written.
  """
  @spec install(map(), String.t(), keyword()) :: {:ok, installed()} | {:error, term()}
  def install(host, user_id, opts) do
    base_url = opts[:base_url] || Settings.agent_hook_base_url()
    token = opts[:token]
    version = opts[:version] || @version

    with :ok <- require_token(token),
         :ok <- validate_base_url(base_url),
         {:ok, pane_slug} <- pane_slug(opts[:pane]),
         {:ok, home} <- prepare_dirs(host),
         token_path = join(home, "#{@token_dir_rel}/hook-token-#{pane_slug}"),
         settings_path = join(home, @settings_rel),
         # The token path needs the same symlink refusal the settings path gets. SFTP truncates
         # whatever it opens, so a pre-planted symlink here would let an unprivileged local user
         # redirect our write onto any file the SSH user can write — and unlike the settings write,
         # this one carries a secret. Probe BOTH before writing EITHER.
         :ok <- refuse_symlink(host, token_path),
         :ok <- refuse_symlink(host, settings_path),
         :ok <- write_token(host, user_id, token_path, token),
         {:ok, existing} <- read_settings(host, user_id, settings_path),
         {:ok, merged} <- settings_merge(existing, hook_block(base_url, version)),
         :ok <- write_settings(host, user_id, settings_path, merged) do
      audit(host, user_id, opts, version, settings_path, token_path)
      {:ok, %{version: version, settingsPath: settings_path, tokenPath: token_path}}
    end
  end

  # --- builders, internals ----------------------------------------------------

  defp group(event, base_url, version, insecure?) do
    entry = %{
      "type" => "command",
      "command" => event_command(event, base_url, version, insecure?),
      "timeout" => @hook_timeout_seconds
    }

    base = %{"hooks" => [entry]}
    if event in @matcher_events, do: Map.put(base, "matcher", "*"), else: base
  end

  # `{ jq … || printf … ; } | curl …  || true  # termelix-hook:v1`
  #
  # `|| true` because a hook that exits non-zero is a hook the agent complains about, and an
  # unreachable Termelix must not become the user's problem mid-turn. The comment is the
  # ownership marker `settings_merge/2` reads.
  defp event_command(event, base_url, version, insecure?) do
    "{ " <>
      payload_builder(event) <>
      "; } | " <>
      hook_command(base_url, insecure?) <>
      " || true # #{@command_marker}v#{version}"
  end

  # `notificationType`/`title` are forwarded (jq emits null when absent) because the server has to
  # tell a permission prompt from the idle nudge Claude Code sends on the SAME `Notification`
  # event, and it can only do that from fields we actually pass along. Mapping just
  # `prompt: .message` — as this first did — left the server with nothing to discriminate on, so
  # every notification looked alike and either all of them became "Needs You" items or none did.
  defp payload_builder(event) do
    "jq -c --arg e '#{event}' --arg p \"${TMUX_PANE:-}\" " <>
      "'{event:$e,paneId:$p,ts:(now|floor),sessionId:.session_id," <>
      "tool:.tool_name,notificationType:.notification_type,title:.title," <>
      "prompt:(.message // .prompt)}' 2>/dev/null " <>
      "|| printf '{\"event\":\"#{event}\",\"paneId\":\"%s\",\"ts\":%s}' " <>
      "\"${TMUX_PANE:-}\" \"$(date +%s)\""
  end

  defp single_quote(value), do: "'" <> value <> "'"

  # --- settings merge, internals ---------------------------------------------

  defp decode_settings(nil), do: {:ok, %{}}

  defp decode_settings(text) when is_binary(text) do
    case String.trim(text) do
      "" ->
        {:ok, %{}}

      trimmed ->
        case Jason.decode(trimmed) do
          {:ok, map} when is_map(map) -> {:ok, map}
          _other -> {:error, :unparseable_settings}
        end
    end
  end

  defp decode_settings(_other), do: {:error, :unparseable_settings}

  defp merge_hooks(nil, ours), do: {:ok, ours}

  defp merge_hooks(existing, ours) when is_map(existing) do
    case strip_ours(existing) do
      {:ok, stripped} ->
        {:ok,
         Enum.reduce(ours, stripped, fn {event, groups}, acc ->
           Map.update(acc, event, groups, &(&1 ++ groups))
         end)}

      {:error, _reason} = error ->
        error
    end
  end

  # A `hooks` key that is not an object is a shape we cannot merge into without guessing, and
  # guessing here means overwriting. Refuse instead.
  defp merge_hooks(_existing, _ours), do: {:error, :unparseable_settings}

  # Strip OUR groups from every event — not just the events in the incoming block — so a version
  # that stops subscribing to an event leaves nothing behind. An event whose list was made empty
  # by that stripping loses its key; an event the user had empty stays empty.
  defp strip_ours(hooks) do
    Enum.reduce_while(hooks, {:ok, %{}}, fn
      {event, groups}, {:ok, acc} when is_list(groups) ->
        case Enum.flat_map(groups, &strip_group/1) do
          ^groups -> {:cont, {:ok, Map.put(acc, event, groups)}}
          [] when groups != [] -> {:cont, {:ok, acc}}
          kept -> {:cont, {:ok, Map.put(acc, event, kept)}}
        end

      _pair, _acc ->
        {:halt, {:error, :unparseable_settings}}
    end)
  end

  # Ownership is per ENTRY, not per group. A group that holds one of our entries next to a hook the
  # user added themselves — which is exactly what Claude Code's own `/hooks` editor produces, since
  # it groups by matcher and our lifecycle groups carry none — must lose only ours. The group is
  # dropped only once stripping has emptied it; a group the user left empty stays as it was.
  defp strip_group(%{"hooks" => entries} = group) when is_list(entries) do
    case Enum.reject(entries, &our_entry?/1) do
      ^entries -> [group]
      [] -> []
      kept -> [Map.put(group, "hooks", kept)]
    end
  end

  defp strip_group(group), do: [group]

  defp our_entry?(%{"command" => command}) when is_binary(command),
    do: String.contains?(command, @command_marker)

  defp our_entry?(_entry), do: false

  defp encode_settings(map) do
    case Jason.encode(to_ordered(map), pretty: true) do
      {:ok, json} -> {:ok, json <> "\n"}
      {:error, _reason} -> {:error, :unencodable_settings}
    end
  end

  # Recursively sorted keys via `Jason.OrderedObject`, so two installs of the same block produce
  # byte-identical files rather than a map-ordering diff.
  defp to_ordered(map) when is_map(map) and not is_struct(map) do
    map
    |> Enum.map(fn {key, value} -> {to_string(key), to_ordered(value)} end)
    |> Enum.sort_by(&elem(&1, 0))
    |> Jason.OrderedObject.new()
  end

  defp to_ordered(list) when is_list(list), do: Enum.map(list, &to_ordered/1)
  defp to_ordered(other), do: other

  # --- remote steps, internals ------------------------------------------------

  defp require_token(token) when is_binary(token) and token != "", do: :ok
  defp require_token(_token), do: {:error, :missing_token}

  # A tmux pane id (`%3`) becomes part of a filename, and the hook resolves the same name from
  # `${TMUX_PANE#%}` at exec time — so the two have to agree on exactly one transformation: drop
  # the leading `%`, keep the digits. Anything else is refused rather than sanitised into a
  # different pane's path; a caller that cannot name its pane cannot have per-pane hooks.
  defp pane_slug(pane) when is_binary(pane) do
    case Regex.run(~r/^%?(\d+)$/, pane) do
      [_, digits] -> {:ok, digits}
      _ -> {:error, :invalid_pane}
    end
  end

  defp pane_slug(_pane), do: {:error, :invalid_pane}

  # One exec: create both directories, lock ours down, and report where `$HOME` actually is.
  # SFTP has no tilde, so the absolute home is needed before any file operation — and asking the
  # shell is the only answer that survives a host whose home is not `/home/<user>`.
  defp prepare_dirs(host) do
    script =
      "umask 077; mkdir -p \"$HOME/.termelix\" \"$HOME/.claude\" && " <>
        "chmod 700 \"$HOME/.termelix\" && printf '%s' \"$HOME\""

    case Tmux.exec(host, sh(script), :agent_hook_install) do
      {:ok, out} ->
        case String.trim(out) do
          "" -> {:error, :no_home_directory}
          home -> {:ok, home}
        end

      {:error, reason} ->
        {:error, {:prepare_dirs, reason}}
    end
  end

  # SFTP, never exec: this is the one value in the whole flow that must not appear in an argv.
  # The trailing newline makes it a well-formed text file; `$(cat …)` strips it.
  defp write_token(host, user_id, path, token) do
    case Sftp.write_file(host.id, user_id, path, token <> "\n") do
      {:ok, _result} -> chmod_token(host, path)
      {:error, reason} -> {:error, {:token_write, reason}}
    end
  end

  # `write_file/4` preserves an existing file's mode and creates a new one with the server's
  # default, so the 0600 is asserted here rather than assumed. The 0700 on the parent directory is
  # what covers the instant between the two.
  defp chmod_token(host, path) do
    case Tmux.exec(host, sh("chmod 600 #{Tmux.shell_escape(path)}"), :agent_hook_install) do
      {:ok, _out} -> :ok
      {:error, reason} -> {:error, {:token_chmod, reason}}
    end
  end

  # Fails CLOSED: an inconclusive probe is refused, because "we could not tell whether this is a
  # symlink" and "this is not a symlink" are not the same answer when the next step is a write.
  defp refuse_symlink(host, path) do
    script =
      "if [ -L #{Tmux.shell_escape(path)} ]; then printf 'symlink'; else printf 'regular'; fi"

    case Tmux.exec(host, sh(script), :agent_hook_install) do
      {:ok, out} ->
        case String.trim(out) do
          "regular" -> :ok
          "symlink" -> {:error, :settings_is_symlink}
          _other -> {:error, :symlink_probe_inconclusive}
        end

      {:error, reason} ->
        {:error, {:symlink_probe, reason}}
    end
  end

  defp read_settings(host, user_id, path) do
    case Sftp.read_file(host.id, user_id, path) do
      {:ok, %{content: content, encoding: "utf8"}} -> {:ok, content}
      # A binary settings.json is not something we are going to reason about.
      {:ok, %{encoding: _other}} -> {:error, :unparseable_settings}
      {:error, :not_found} -> {:ok, nil}
      {:error, reason} -> {:error, {:settings_read, reason}}
    end
  end

  defp write_settings(host, user_id, path, content) do
    case Sftp.write_file(host.id, user_id, path, content) do
      {:ok, _result} -> :ok
      {:error, reason} -> {:error, {:settings_write, reason}}
    end
  end

  defp audit(host, user_id, opts, version, settings_path, token_path) do
    Audit.log(
      %{id: user_id, username: opts[:username] || user_id},
      "agent_hooks_install",
      "host",
      %{
        resource_id: to_string(host.id),
        resource_name: opts[:pane],
        details:
          Jason.encode!(%{
            version: version,
            settingsPath: settings_path,
            tokenPath: token_path,
            agentKind: opts[:agent_kind] || "claude",
            session: opts[:session]
          })
      }
    )
  end

  defp join(home, rel), do: String.trim_trailing(home, "/") <> "/" <> rel

  defp sh(script), do: "/bin/sh -c " <> Tmux.shell_escape(script)
end
