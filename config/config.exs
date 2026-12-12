# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :termelix,
  ecto_repos: [Termelix.Repo],
  generators: [timestamp_type: :utc_datetime],
  # Outbound GitHub release checks are opt-in for self-hosted installations.
  update_check_enabled: false

# Error reporting is opt-in: every event passes through the ErrorReporting gate, which
# drops it unless an admin has enabled reporting (persisted setting; see that module).
# Sentry also scrubs query_params/path_params on captured connections independently
# of the request body and URL callbacks in the endpoint.
config :sentry,
  before_send: {Termelix.ErrorReporting, :before_send},
  scrubber: [param_keys: ~w(ticket verifier code state passphrase command content text config)]

# SQLite concurrency: WAL lets readers run alongside the single writer, and a busy timeout
# makes pool connections wait instead of erroring during the migrate-on-boot race.
config :termelix, Termelix.Repo,
  journal_mode: :wal,
  busy_timeout: 5_000,
  cache_size: -64_000

# Configure the endpoint
# `Plug.Conn.Utils`/Phoenix map an Accept header to an extension through this table, and
# `plug :accepts, ["sse"]` needs `text/event-stream` to have one. Without it a browser's
# `new EventSource("/events")` — which sends `Accept: text/event-stream` — is answered 406.
config :mime, :types, %{"text/event-stream" => ["sse"]}

config :termelix, TermelixWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [json: TermelixWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Termelix.PubSub,
  live_view: [signing_salt: "66rNSMJo"]

# Configure Elixir's Logger. `:request_id` only ever populates on HTTP request processes —
# the session/socket processes carry their identity in the other keys, and metadata not on
# this allowlist is silently dropped from the formatted line.
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id, :session_id, :user_id, :host_id]

# Use Jason for JSON parsing in Phoenix
config :phoenix, :json_library, Jason

# Request params are logged at :debug. Phoenix filters a param whose NAME CONTAINS one of these
# terms, case-sensitive, so each term is listed in both casings: "password" alone misses
# `keyPassword` and `sudoPassword`, "key" alone misses `privateKey`. The default was only
# ["password"], so a private key in a host or credential body reached the dev log. Harmless
# names such as `keyType` or `forceKeyboardInteractive` are filtered too, on purpose.
config :phoenix, :filter_parameters, [
  "password",
  "Password",
  "passphrase",
  "Passphrase",
  "key",
  "Key",
  "secret",
  "Secret",
  "token",
  "Token",
  "ticket",
  "Ticket",
  "verifier",
  "Verifier",
  "state",
  "command",
  "Command",
  "content",
  "text",
  "config",
  "code",
  "Code",
  "jwt",
  "Jwt",
  "cert",
  "Cert"
]

# Import environment specific config. This must remain at the bottom
# of this file so it overrides the configuration defined above.
import_config "#{config_env()}.exs"
