defmodule Termelix.AgentHooksInstallerTest do
  @moduledoc """
  The last mile of the hook pipeline: what actually reaches somebody else's machine.

  Feature 1A could be argued about entirely in memory. This one writes a secret and edits a
  config file on a host we do not own, so the tests are mostly about what must NOT happen:

    * the token must never appear in a remote **argv** — every exec is one command line, visible
      in `ps` to every other user on that box. This is the single most important assertion here,
      and it is made against a recording SSH daemon that captures every command that was sent;
    * a `settings.json` we could not parse must be left exactly as it was — an install that does
      not happen is a much better outcome than a config file we destroyed;
    * a `settings.json` that is a symlink must stop us before the write, not after;
    * re-installing must replace our block, never append a second copy, and never drop a key the
      user had.

  The remote half runs against a throwaway `:ssh` daemon that serves BOTH `exec` (recorded, and
  really executed with `HOME` pointed at a scratch directory, so `mkdir`, `chmod` and `test -L`
  behave for real) and the `ssh_sftpd` subsystem (so the SFTP writes land on a real filesystem we
  can then stat).
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, ApiKeys, Hosts}
  alias Termelix.AgentHooks.Claude
  alias Termelix.AgentHooks.Installer
  alias Termelix.AgentHooks.Tokens
  alias Termelix.Schema.AgentHookToken
  alias Termelix.SSH.Pool
  alias Termelix.Tmux.Watcher

  @url "https://termelix.example/agent-hooks/events"

  defp unique, do: System.unique_integer([:positive])

  # --- the pure builders ------------------------------------------------------

  describe "hook_command/2 — what every hook actually runs" do
    test "carries the URL and reads the token from the file, never bakes it in" do
      command = Installer.hook_command(@url, false)

      assert command =~ @url
      # The whole point: rotating the token is a one-file write, and the config is safe to read.
      # PER-PANE, resolved from $TMUX_PANE at hook-exec time: one settings.json is shared by every
      # Claude process on the host, so a single token path would make them all authenticate as
      # whichever pane was installed last.
      assert command =~ "$(cat ~/.termelix/hook-token-${TMUX_PANE#%})"
      assert command =~ "-d @-"
      refute command =~ "tmxh_"
    end

    test "the URL is single-quoted, and a URL that could escape those quotes is refused" do
      assert Installer.hook_command(@url, false) =~ "'#{@url}'"

      assert Installer.validate_base_url(@url) == :ok

      assert Installer.validate_base_url("https://x/'; rm -rf ~; '") ==
               {:error, :invalid_base_url}

      assert Installer.validate_base_url("https://x/a b") == {:error, :invalid_base_url}
      assert Installer.validate_base_url("ftp://x/") == {:error, :invalid_base_url}
      assert Installer.validate_base_url(nil) == {:error, :invalid_base_url}
    end

    test "-k appears only when the instance says the cert is untrusted" do
      refute Installer.hook_command(@url, false) =~ " -k"
      assert Installer.hook_command(@url, true) =~ " -k"

      # And the default comes from the setting, not from a preference baked into the code.
      refute Installer.hook_command(@url) =~ " -k"
      Application.put_env(:termelix, :agent_hook_insecure_tls, true)
      on_exit(fn -> Application.delete_env(:termelix, :agent_hook_insecure_tls) end)
      assert Installer.hook_command(@url) =~ " -k"
    end
  end

  describe "hook_block/3 — the events we subscribe to" do
    test "covers exactly the events the Claude normalizer maps, and nothing it ignores" do
      installed = Map.keys(Installer.hook_block(@url, 1, false)["hooks"])

      assert Enum.sort(installed) == Enum.sort(Claude.events())

      # Both directions matter. Every event we install must be one the normalizer acts on...
      # `Notification` needs a permission-shaped payload: the normalizer deliberately ignores the
      # idle/auth/elicitation notifications Claude Code also sends on that event, so a bare one is
      # correctly ignored and would not prove the pairing.
      for event <- installed do
        payload =
          if event == "Notification",
            do: %{"event" => event, "notificationType" => "permission"},
            else: %{"event" => event}

        assert {:ok, _normalized} = Claude.normalize(payload),
               "installed a hook for #{event}, which the normalizer ignores"
      end

      # ...and an event it does not know must stay ignored, so this list cannot quietly widen.
      assert Claude.normalize(%{"event" => "PreCompact"}) == :ignore
    end

    test "every event's command posts a payload the normalizer can read" do
      block = Installer.hook_block(@url, 1, false)

      for event <- Claude.events() do
        command = command_for(block, event)

        # The jq path names the fields `Termelix.AgentHooks.Claude` reads...
        assert command =~ "--arg e '#{event}'"
        assert command =~ "sessionId:.session_id"
        assert command =~ "tool:.tool_name"
        # ...and the no-jq fallback still names the event, which is the load-bearing field.
        assert command =~ ~s({\\"event\\":\\"#{event}\\") or command =~ ~s({"event":"#{event}")
        # A hook that exits non-zero is a hook the agent complains about mid-turn.
        assert command =~ "|| true"
      end
    end

    test "the tool-scoped events carry a matcher and the lifecycle events do not" do
      block = Installer.hook_block(@url, 1, false)

      assert %{"matcher" => "*"} = hd(block["hooks"]["PreToolUse"])
      assert %{"matcher" => "*"} = hd(block["hooks"]["PostToolUse"])
      refute Map.has_key?(hd(block["hooks"]["Stop"]), "matcher")
    end

    test "the marker records the version and the URL it was installed against" do
      assert %{"_termelixHooks" => %{"version" => 7, "url" => @url}} =
               Installer.hook_block(@url, 7, false)
    end
  end

  # --- the merge: the one place that can ruin somebody's config ---------------

  describe "settings_merge/2 — add-only" do
    test "an absent, empty or whitespace file is simply the first install" do
      for existing <- [nil, "", "   \n"] do
        assert {:ok, json} = Installer.settings_merge(existing, block())
        assert %{"hooks" => hooks} = Jason.decode!(json)
        assert Enum.sort(Map.keys(hooks)) == Enum.sort(Claude.events())
      end
    end

    test "every key the user had survives, including ones we know nothing about" do
      existing = """
      {
        "model": "opus",
        "permissions": {"allow": ["Bash(git *)"], "deny": []},
        "somethingFromNextYear": {"nested": [1, 2, {"deep": true}]}
      }
      """

      assert {:ok, json} = Installer.settings_merge(existing, block())
      merged = Jason.decode!(json)

      assert merged["model"] == "opus"
      assert merged["permissions"] == %{"allow" => ["Bash(git *)"], "deny" => []}
      assert merged["somethingFromNextYear"] == %{"nested" => [1, 2, %{"deep" => true}]}
    end

    test "a user's own hook for an event we also install is kept alongside ours" do
      existing =
        Jason.encode!(%{
          "hooks" => %{
            "Stop" => [%{"hooks" => [%{"type" => "command", "command" => "notify-send done"}]}],
            "PreCompact" => [
              %{"hooks" => [%{"type" => "command", "command" => "echo compacting"}]}
            ]
          }
        })

      assert {:ok, json} = Installer.settings_merge(existing, block())
      merged = Jason.decode!(json)

      commands = commands_for(merged, "Stop")
      assert "notify-send done" in commands
      assert Enum.any?(commands, &String.contains?(&1, "termelix-hook:"))

      # An event we do not subscribe to is left completely alone.
      assert commands_for(merged, "PreCompact") == ["echo compacting"]
    end
  end

  describe "settings_merge/2 — marker-owned" do
    test "re-installing replaces our block instead of appending a second copy" do
      {:ok, once} = Installer.settings_merge(nil, block())
      {:ok, twice} = Installer.settings_merge(once, block())

      # Idempotent to the byte, which is what makes a re-install a no-op diff.
      assert twice == once

      for event <- Claude.events() do
        assert length(Jason.decode!(twice)["hooks"][event]) == 1
      end
    end

    test "a version bump replaces the old block rather than stacking on it" do
      {:ok, v1} = Installer.settings_merge(nil, block(1))
      {:ok, v2} = Installer.settings_merge(v1, block(2))
      merged = Jason.decode!(v2)

      assert merged["_termelixHooks"]["version"] == 2

      for event <- Claude.events() do
        assert [group] = merged["hooks"][event]
        assert [%{"command" => command}] = group["hooks"]
        assert command =~ "termelix-hook:v2"
        refute command =~ "termelix-hook:v1"
      end
    end

    test "an event we stop subscribing to leaves nothing of ours behind" do
      {:ok, v1} = Installer.settings_merge(nil, block())

      # A hypothetical next version that only wants Stop.
      narrowed = %{
        "_termelixHooks" => %{"version" => 2, "url" => @url, "events" => ["Stop"]},
        "hooks" => %{"Stop" => Installer.hook_block(@url, 2, false)["hooks"]["Stop"]}
      }

      assert {:ok, v2} = Installer.settings_merge(v1, narrowed)
      merged = Jason.decode!(v2)

      assert Map.keys(merged["hooks"]) == ["Stop"]
    end

    test "a user entry sharing a group with ours survives the re-install" do
      # What `settings.json` looks like after an install is one group per event holding one entry
      # — ours. Appending a second entry to that visible array is the obvious move for a user, and
      # it is what Claude Code's own /hooks editor does: it groups by matcher, and our lifecycle
      # groups have none. Ownership is therefore per entry; dropping the whole group would eat the
      # user's hook silently.
      {:ok, installed} = Installer.settings_merge(nil, block())

      shared =
        installed
        |> Jason.decode!()
        |> update_in(["hooks", "Stop", Access.at(0), "hooks"], fn [ours] ->
          [ours, %{"type" => "command", "command" => "notify-send done"}]
        end)
        |> Jason.encode!()

      assert {:ok, json} = Installer.settings_merge(shared, block())
      commands = commands_for(Jason.decode!(json), "Stop")

      assert "notify-send done" in commands
      assert Enum.count(commands, &String.contains?(&1, "termelix-hook:")) == 1
    end

    test "a group we emptied by stripping is dropped, not left behind as an empty husk" do
      {:ok, installed} = Installer.settings_merge(nil, block())

      narrowed = %{
        "_termelixHooks" => %{"version" => 2, "url" => @url, "events" => ["Stop"]},
        "hooks" => %{"Stop" => Installer.hook_block(@url, 2, false)["hooks"]["Stop"]}
      }

      assert {:ok, json} = Installer.settings_merge(installed, narrowed)
      merged = Jason.decode!(json)

      assert Map.keys(merged["hooks"]) == ["Stop"]
      assert [%{"hooks" => [_ours]}] = merged["hooks"]["Stop"]
    end

    test "a user hook that merely mentions us is not mistaken for ours" do
      existing =
        Jason.encode!(%{
          "hooks" => %{
            "Stop" => [%{"hooks" => [%{"type" => "command", "command" => "echo about termelix"}]}]
          }
        })

      assert {:ok, json} = Installer.settings_merge(existing, block())
      assert "echo about termelix" in commands_for(Jason.decode!(json), "Stop")
    end
  end

  describe "settings_merge/2 — refusing rather than destroying" do
    test "content that is not a JSON object is refused, so the caller writes nothing" do
      for existing <- ["{oops", "not json at all", "[1,2,3]", ~s("a string"), "42"] do
        assert Installer.settings_merge(existing, block()) == {:error, :unparseable_settings},
               "accepted #{inspect(existing)}"
      end
    end

    test "a hooks shape we cannot merge into is refused, not guessed at" do
      # We would have to overwrite these to proceed, and overwriting is the one thing we do not do.
      assert Installer.settings_merge(~s({"hooks": "everything"}), block()) ==
               {:error, :unparseable_settings}

      assert Installer.settings_merge(~s({"hooks": {"Stop": "nope"}}), block()) ==
               {:error, :unparseable_settings}
    end

    test "an empty list the user wrote themselves stays an empty list" do
      assert {:ok, json} = Installer.settings_merge(~s({"hooks": {"PreCompact": []}}), block())
      assert Jason.decode!(json)["hooks"]["PreCompact"] == []
    end
  end

  # --- the remote steps -------------------------------------------------------

  describe "install/3 against a recording SSH host" do
    setup :remote_host

    test "the token never reaches a remote argv — it goes over SFTP", ctx do
      assert {:ok, result} = install(ctx)

      # THE assertion. Every exec is one command line on the remote, readable in `ps` by anyone
      # else on that box for as long as it runs.
      for command <- recorded(ctx) do
        refute String.contains?(command, ctx.token),
               "the hook token reached a remote argv: #{command}"
      end

      # It did arrive, though — over SFTP, into the file the hook config reads.
      assert File.read!(result.tokenPath) == ctx.token <> "\n"
      # And it is not in the config either; the config only says where to read it from.
      assert File.read!(result.settingsPath) =~ "$(cat ~/.termelix/hook-token-${TMUX_PANE#%})"
      refute File.read!(result.settingsPath) =~ ctx.token
    end

    test "the token file is 0600 inside a 0700 directory", ctx do
      assert {:ok, result} = install(ctx)

      assert Enum.any?(recorded(ctx), &(&1 =~ "chmod 600" and &1 =~ "/.termelix/hook-token"))
      assert %File.Stat{mode: mode} = File.stat!(result.tokenPath)
      assert Bitwise.band(mode, 0o777) == 0o600

      # The directory is what covers the instant between the SFTP write and the chmod.
      assert %File.Stat{mode: dir_mode} = File.stat!(Path.dirname(result.tokenPath))
      assert Bitwise.band(dir_mode, 0o777) == 0o700
    end

    test "settings.json is probed for a symlink before anything touches it", ctx do
      assert {:ok, _result} = install(ctx)
      assert Enum.any?(recorded(ctx), &(&1 =~ "[ -L" and &1 =~ ".claude/settings.json"))
    end

    test "the TOKEN path is probed for a symlink too, before the secret is written", ctx do
      # SFTP truncates whatever it opens, so a pre-planted symlink here redirects our write onto
      # any file the SSH user can write — and unlike the settings write, this one carries a secret.
      assert {:ok, result} = install(ctx)

      probes = Enum.filter(recorded(ctx), &(&1 =~ "[ -L"))
      assert Enum.any?(probes, &(&1 =~ "hook-token")), "the token path was written unprobed"
      assert File.exists?(result.tokenPath)
    end

    test "two panes on one host get two token files, and the first survives the second", ctx do
      # One ~/.claude/settings.json is shared by every Claude process on the host. With a single
      # token path the second install overwrote the first, and every agent then authenticated as
      # whichever pane was installed last — misattributing its state and letting one pane's
      # SessionEnd revoke another's. The hook resolves the per-pane path from $TMUX_PANE.
      assert {:ok, first} =
               Installer.install(ctx.host, ctx.user.id,
                 token: ctx.token,
                 base_url: @url,
                 pane: "%1",
                 session: "sess"
               )

      assert {:ok, second} =
               Installer.install(ctx.host, ctx.user.id,
                 token: ctx.token <> "-other",
                 base_url: @url,
                 pane: "%2",
                 session: "sess"
               )

      refute first.tokenPath == second.tokenPath
      assert first.tokenPath =~ "hook-token-1"
      assert second.tokenPath =~ "hook-token-2"
      # The first pane's credential is still its own.
      assert File.read!(first.tokenPath) == ctx.token <> "\n"
      assert File.read!(second.tokenPath) == ctx.token <> "-other\n"
    end

    test "a pane id that is not a tmux pane is refused rather than sanitised", ctx do
      # The installer and the hook's ${TMUX_PANE#%} must agree on exactly one transformation; a
      # caller that cannot name its pane cannot have per-pane hooks.
      assert {:error, :invalid_pane} =
               Installer.install(ctx.host, ctx.user.id,
                 token: ctx.token,
                 base_url: @url,
                 pane: "../../etc/passwd",
                 session: "sess"
               )
    end

    test "a symlinked settings.json aborts the install and writes nothing", ctx do
      elsewhere = Path.join(ctx.home, "elsewhere.json")
      File.write!(elsewhere, ~s({"model":"opus"}))
      File.mkdir_p!(Path.join(ctx.home, ".claude"))
      File.ln_s!(elsewhere, Path.join(ctx.home, ".claude/settings.json"))

      assert install(ctx) == {:error, :settings_is_symlink}

      # We were never told about that path, so we do not follow into it.
      assert File.read!(elsewhere) == ~s({"model":"opus"})
    end

    test "an unparseable settings.json aborts the install and leaves the file byte-identical",
         ctx do
      path = Path.join(ctx.home, ".claude/settings.json")
      File.mkdir_p!(Path.dirname(path))
      File.write!(path, "{ this was hand-edited and is broken")

      assert install(ctx) == {:error, :unparseable_settings}
      assert File.read!(path) == "{ this was hand-edited and is broken"
    end

    test "an existing settings.json is merged, not replaced", ctx do
      path = Path.join(ctx.home, ".claude/settings.json")
      File.mkdir_p!(Path.dirname(path))
      File.write!(path, ~s({"model":"opus","hooks":{"Stop":[{"hooks":[{"command":"mine"}]}]}}))

      assert {:ok, %{version: 1}} = install(ctx)

      merged = path |> File.read!() |> Jason.decode!()
      assert merged["model"] == "opus"
      assert "mine" in commands_for(merged, "Stop")
    end

    test "installing twice leaves one copy of our hooks", ctx do
      assert {:ok, result} = install(ctx)
      first = File.read!(result.settingsPath)

      assert {:ok, ^result} = install(ctx)
      assert File.read!(result.settingsPath) == first
    end

    test "a missing token or an unusable base URL is refused before any remote step", ctx do
      assert Installer.install(ctx.host, ctx.user.id, base_url: @url) == {:error, :missing_token}

      assert Installer.install(ctx.host, ctx.user.id, token: ctx.token, base_url: "nope") ==
               {:error, :invalid_base_url}

      assert recorded(ctx) == []
    end
  end

  # --- opt-in wiring ----------------------------------------------------------

  describe "Termelix.Agent.ensure_session/4 — installation is opt-in" do
    setup :remote_host
    setup :agent_key

    test "without the opt, nothing is minted and nothing is installed", ctx do
      enable_hooks(@url)

      assert {:ok, result} = Termelix.Agent.ensure_session(ctx.key, ctx.host.id, "sess")

      refute Map.has_key?(result, :hooksInstalled)
      assert tokens_for(ctx) == []
      refute File.exists?(Path.join(ctx.home, ".claude/settings.json"))
    end

    test "with the opt but hooks disabled instance-wide, nothing is installed", ctx do
      Application.put_env(:termelix, :agent_hooks_enabled, false)
      Application.put_env(:termelix, :agent_hook_base_url, @url)
      on_exit(&clear_hook_env/0)

      assert {:ok, result} =
               Termelix.Agent.ensure_session(ctx.key, ctx.host.id, "sess",
                 install_agent_hooks: true
               )

      assert result.hooksInstalled == false
      assert result.hooksError =~ "disabled"
      assert tokens_for(ctx) == []
    end

    test "with the opt and no base URL, nothing is installed and the caller is told why", ctx do
      Application.put_env(:termelix, :agent_hooks_enabled, true)
      on_exit(&clear_hook_env/0)

      assert {:ok, result} =
               Termelix.Agent.ensure_session(ctx.key, ctx.host.id, "sess",
                 install_agent_hooks: true
               )

      assert result.hooksInstalled == false
      assert result.hooksError =~ "agent_hook_base_url"
      assert tokens_for(ctx) == []
    end

    test "with both, a per-pane token is minted and the config lands on the host", ctx do
      enable_hooks(@url)

      assert {:ok, result} =
               Termelix.Agent.ensure_session(ctx.key, ctx.host.id, "sess",
                 install_agent_hooks: true
               )

      assert result.paneId == "%0"
      assert result.hooksInstalled == true
      assert result.hooksVersion == Installer.version()

      assert [%AgentHookToken{paneId: "%0", sessionName: "sess", agentKind: "claude"}] =
               tokens_for(ctx)

      settings = Path.join(ctx.home, ".claude/settings.json") |> File.read!() |> Jason.decode!()
      assert Enum.sort(Map.keys(settings["hooks"])) == Enum.sort(Claude.events())

      # The plaintext exists once, at mint. Nothing that reached the remote argv carries it, and
      # the config only points at the file.
      for command <- recorded(ctx), do: refute(command =~ "tmxh_")
    end

    test "an installer failure still returns the session the caller asked for", ctx do
      # A symlinked settings.json: the install refuses, the session must not.
      File.mkdir_p!(Path.join(ctx.home, ".claude"))
      File.write!(Path.join(ctx.home, "elsewhere.json"), "{}")

      File.ln_s!(
        Path.join(ctx.home, "elsewhere.json"),
        Path.join(ctx.home, ".claude/settings.json")
      )

      enable_hooks(@url)

      assert {:ok, result} =
               Termelix.Agent.ensure_session(ctx.key, ctx.host.id, "sess",
                 install_agent_hooks: true
               )

      assert result.session == "sess"
      assert result.paneId == "%0"
      assert result.hooksInstalled == false
      assert result.hooksError =~ "settings_is_symlink"
    end
  end

  # --- helpers ----------------------------------------------------------------

  defp block(version \\ 1), do: Installer.hook_block(@url, version, false)

  defp command_for(block, event) do
    block["hooks"][event] |> hd() |> Map.fetch!("hooks") |> hd() |> Map.fetch!("command")
  end

  defp commands_for(settings, event) do
    settings["hooks"]
    |> Map.get(event, [])
    |> Enum.flat_map(&Map.get(&1, "hooks", []))
    |> Enum.map(&Map.get(&1, "command"))
  end

  defp install(ctx) do
    Installer.install(ctx.host, ctx.user.id,
      token: ctx.token,
      base_url: @url,
      pane: "%0",
      session: "sess"
    )
  end

  defp recorded(ctx), do: Agent.get(ctx.sink, & &1)

  defp tokens_for(ctx) do
    AgentHookToken
    |> Repo.all()
    |> Enum.filter(&(&1.hostId == ctx.host.id and &1.id != ctx.setup_token_id))
  end

  defp enable_hooks(url) do
    Application.put_env(:termelix, :agent_hooks_enabled, true)
    Application.put_env(:termelix, :agent_hook_base_url, url)
    ExUnit.Callbacks.on_exit(&clear_hook_env/0)
  end

  defp clear_hook_env do
    Application.delete_env(:termelix, :agent_hooks_enabled)
    Application.delete_env(:termelix, :agent_hook_base_url)
  end

  defp agent_key(ctx) do
    {:ok, key, _token} =
      ApiKeys.create(ctx.user.id, %{
        name: "hooks",
        scopes: ["tmux:read", "tmux:write"],
        host_ids: [ctx.host.id]
      })

    %{key: key}
  end

  # A daemon that serves exec AND sftp: the exec side records every command and then really runs
  # it with `HOME` pointed at a scratch directory, so `mkdir`, `chmod` and `test -L` produce real
  # answers; the sftp side writes to that same directory, so the token's mode can be stat-ed.
  # tmux commands are answered from a fixture instead of being run — this is a developer's laptop,
  # and it has a real tmux on it.
  defp remote_host(_context) do
    Pool.stop_all()
    {:ok, _} = Application.ensure_all_started(:ssh)

    {:ok, user, _} = Accounts.register_user("hookinst-#{unique()}", "password-123-abc")

    dir = Path.join(System.tmp_dir!(), "termelix_hookinst_#{unique()}")
    home = Path.join(dir, "home")
    File.mkdir_p!(home)

    {_, 0} =
      System.cmd("ssh-keygen", [
        "-t",
        "ed25519",
        "-f",
        Path.join(dir, "ssh_host_ed25519_key"),
        "-N",
        "",
        "-q"
      ])

    sink = start_supervised!({Agent, fn -> [] end}, id: {:sink, unique()})

    handler = fn command ->
      cmd = to_string(command)
      Agent.update(sink, &[cmd | &1])

      cond do
        String.contains?(cmd, "list-panes") -> {:ok, "%0\n"}
        String.contains?(cmd, "tmux ") -> {:ok, ""}
        true -> {:ok, run_locally(cmd, home)}
      end
    end

    {:ok, daemon} =
      :ssh.daemon(0,
        system_dir: String.to_charlist(dir),
        user_passwords: [{~c"tester", ~c"secret"}],
        auth_methods: ~c"password",
        exec: {:direct, handler},
        subsystems: [:ssh_sftpd.subsystem_spec([])]
      )

    port = daemon |> :ssh.daemon_info() |> elem(1) |> Keyword.fetch!(:port)

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "hookinst",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "secret",
        enableTmuxMonitor: true
      })

    on_exit(fn ->
      Watcher.stop(user.id, host.id)
      Pool.stop_all()
      :ssh.stop_daemon(daemon)
      File.rm_rf(dir)
    end)

    # The installer tests need a plaintext token to hand `install/3` directly; the wiring tests
    # count what `ensure_session` minted, so this one is excluded from that count by id.
    {:ok, row, token} = Tokens.mint(user.id, host.id, "%0", session_name: "sess")

    %{user: user, host: host, home: home, sink: sink, token: token, setup_token_id: row.id}
  end

  defp run_locally(command, home) do
    {out, _status} =
      System.cmd("/bin/sh", ["-c", command], env: [{"HOME", home}], stderr_to_stdout: true)

    out
  end
end
