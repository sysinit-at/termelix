defmodule Termelix.MixProject do
  use Mix.Project

  def project do
    [
      app: :termelix,
      version: "0.5.2",
      elixir: "~> 1.17",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      aliases: aliases(),
      deps: deps(),
      releases: releases(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  # Configuration for the OTP application.
  #
  # Type `mix help compile.app` for more information.
  def application do
    [
      mod: {Termelix.Application, []},
      # `:os_mon` watches the data volume (`Termelix.HostAlarms`). Disk-full is this
      # deployment's most probable silent death: SQLite runs `:immediate` transactions,
      # recordings are written continuously, and both share one docker volume that nothing
      # observed. It also pulls in SASL's `:alarm_handler`, which is how the alarms arrive.
      extra_applications: [
        :logger,
        :runtime_tools,
        :ssh,
        :public_key,
        :crypto,
        :eldap,
        :inets,
        :os_mon
      ]
    ]
  end

  def cli do
    [
      preferred_envs: [precommit: :test]
    ]
  end

  # Specifies which paths to compile per environment.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # Specifies your project dependencies.
  #
  # Type `mix help deps` for examples and options.
  defp deps do
    [
      # Property tests over the tmux parsers and the UTF-8 splitter — the two places where
      # hand-written cases keep missing the input that actually breaks them.
      {:stream_data, "~> 1.4", only: [:dev, :test]},
      {:phoenix, "~> 1.8.18"},
      {:phoenix_ecto, "~> 4.5"},
      {:ecto_sql, "~> 3.13"},
      {:ecto_sqlite3, "~> 0.27.0"},
      {:telemetry_metrics, "~> 1.0"},
      {:telemetry_poller, "~> 1.0"},
      {:jason, "~> 1.2"},
      {:bandit, "~> 1.16"},

      # Auth / crypto
      {:joken, "~> 2.6"},
      {:bcrypt_elixir, "~> 4.0"},
      {:nimble_totp, "~> 1.0"},
      {:eqrcode, "~> 0.2"},

      # Outbound HTTP + config formats
      {:req, "~> 0.7"},
      {:sentry, "~> 14.2"},
      {:yaml_elixir, "~> 2.13"}
    ]
  end

  # Release definition. The security-relevant settings live in `rel/env.sh.eex`, which `mix
  # release` picks up automatically and bakes into `releases/<vsn>/env.sh` — sourced by
  # `bin/termelix` before every command (see that file for what it turns off and why).
  defp releases do
    [
      termelix: [
        # The image is Linux-only (`docker/Dockerfile`). The Windows launchers source `env.bat`,
        # generated from a separate template we do not ship, so they would run without the
        # hardening in `rel/env.sh.eex`.
        include_executables_for: [:unix],
        steps: [:assemble, &exclude_test_data/1]
      ]
    ]
  end

  # Older checkouts put test keys and recordings under priv/tmp. Docker ignores
  # that directory, but a local release copies it. Remove only the assembled copy.
  defp exclude_test_data(release) do
    version = release.applications.termelix[:vsn]
    File.rm_rf!(Path.join([release.path, "lib", "termelix-#{version}", "priv", "tmp"]))
    release
  end

  # Aliases are shortcuts or tasks specific to the current project.
  # For example, to install project dependencies and perform other setup tasks, run:
  #
  #     $ mix setup
  #
  # See the documentation for `Mix` for more info on aliases.
  defp aliases do
    [
      setup: ["deps.get", "ecto.setup"],
      "ecto.setup": ["ecto.create", "ecto.migrate", "run priv/repo/seeds.exs"],
      "ecto.reset": ["ecto.drop", "ecto.setup"],
      test: ["ecto.create --quiet", "ecto.migrate --quiet", "test"],
      precommit: ["compile --warnings-as-errors", "deps.unlock --unused", "format", "test"]
    ]
  end
end
