defmodule Termelix.Crypto.SystemCrypto do
  @moduledoc """
  Root key material for the instance, mirroring the original `system-crypto.ts`.

  Two secrets live in `<DATA_DIR>/.env` (env vars override the file). Each is loaded
  on boot, or generated and persisted if absent:

    * `JWT_SECRET`     — 32-byte hex string; the HS256 signing secret. Used as the
                         *string itself* (not decoded), exactly as the Node backend.
    * `ENCRYPTION_KEY` — 32-byte hex, decoded to 32 raw bytes; the master key that wraps
                         every per-user DEK (`Termelix.Crypto.DekWrap`).

  **The database file itself is not encrypted.** Only the columns listed in
  `Termelix.Crypto.FieldCrypto`'s `@encrypted_fields` (field_crypto.ex:19) are sealed,
  under the user's DEK. Everything else in the SQLite file — hostnames, usernames,
  session recordings, audit rows — is plaintext on disk.

  Older installs also have `DATABASE_KEY` and `INTERNAL_AUTH_TOKEN` lines in their
  `.env`. Neither was ever read by this port: `DATABASE_KEY` named a whole-file
  encryption that does not exist, `INTERNAL_AUTH_TOKEN` belonged to the retired Node
  services. They are no longer generated. Existing `.env` files are left untouched —
  the stale lines are inert, and rewriting a file full of root secrets to drop a
  comment-level wart is the riskier move.

  ## An unreadable `.env` is fatal, not empty

  Only `:enoent` means "no secrets yet, generate them". Every other `File.read` error
  (`:eacces`, `:eio`, a mid-restart unmounted volume) is a file that may *contain*
  secrets we simply could not read, and treating it as absent is how this instance
  quietly mints a fresh `ENCRYPTION_KEY` and makes every stored credential permanently
  undecryptable — `Termelix.Crypto.UserKeyManager` reports every DEK as `:locked`
  forever after, with no error anywhere pointing at the cause. So a read that fails for
  any other reason raises out of `start_link/1`, and `Termelix.CoreSupervisor`'s deliberately
  tight intensity (3 restarts / 30 s) escalates it to an application exit the container
  supervisor restarts and an operator can see. A visible restart loop is recoverable;
  silent total credential loss is not.
  """
  use GenServer
  require Logger

  alias Termelix.Crypto.SecretFile

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(_opts) do
    # This is the first static boot dependency. Validate the keys before the
    # supervisor can start the Repo or its consumers.
    dir = data_dir()
    File.mkdir_p!(dir)
    secrets = SecretFile.resolve!(Path.join(dir, ".env"), ["JWT_SECRET", "ENCRYPTION_KEY"])

    state = %{
      jwt_secret: secrets["JWT_SECRET"],
      encryption_key: Base.decode16!(secrets["ENCRYPTION_KEY"], case: :mixed)
    }

    GenServer.start_link(__MODULE__, state, name: __MODULE__)
  end

  # Key material never changes after boot, so `init/1` publishes the whole state
  # map to `:persistent_term` under this key and the accessors below read it back
  # with zero message passing (the GenServer is only the one-time loader/persister).
  @keys_term {__MODULE__, :keys}

  @doc "The HS256 JWT signing secret (the hex string itself, as the original uses it)."
  @spec jwt_secret() :: String.t()
  def jwt_secret, do: get_key(:jwt_secret)

  @doc "32-byte master key used to wrap/unwrap per-user DEKs."
  @spec encryption_key() :: binary()
  def encryption_key, do: get_key(:encryption_key)

  # Zero-cost read; falls back to the GenServer if called before init published
  # the state (e.g. unusual boot ordering in tests).
  defp get_key(key) do
    case :persistent_term.get(@keys_term, nil) do
      %{^key => value} -> value
      _ -> GenServer.call(__MODULE__, {:get, key})
    end
  end

  @impl true
  def init(state) do
    :persistent_term.put(@keys_term, state)
    Logger.info("SystemCrypto initialized (data_dir=#{data_dir()})")
    {:ok, state}
  end

  @impl true
  def handle_call({:get, key}, _from, state), do: {:reply, Map.fetch!(state, key), state}

  @impl true
  def format_status(status), do: %{status | state: :redacted}

  @doc false
  defdelegate read_env_file(path), to: SecretFile

  defp data_dir do
    Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "./db/data"
  end
end
