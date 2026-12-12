defmodule Termelix.Hosts.ChainSecretMigration do
  @moduledoc """
  Moves clear-text SOCKS5 proxy chain passwords into encrypted storage, once per boot.

  Before `socks5_proxy_chain_secrets` existed, the host editor stored each chain node's password
  inside the plain `socks5_proxy_chain` JSON column. This job finds rows that still have a
  `password` key in a node, encrypts the passwords into `socks5_proxy_chain_secrets` under the
  owner's DEK (`Termelix.Hosts.ProxyChain.merge/3`, so an already-encrypted secret is kept) and
  rewrites the plain column without them.

  Why a boot job and not an Ecto migration: the encryption needs the owner's DEK, which
  `Termelix.Crypto.UserKeyManager` unseals from the instance `ENCRYPTION_KEY`. Migrations run
  before that process starts, and migration `20260726200000` sets the rule that a migration does
  not unlock DEKs.

  Safe to re-run: a migrated row has no `password` key left, so it no longer matches. A row whose
  owner's DEK cannot be unsealed is skipped and logged, and the next boot tries again. Until then
  the read path (`TermelixWeb.HostNormalizer`) strips the clear passwords, so they do not leak.

  `restart: :transient` and a normal stop after the sweep make it a one-shot job. The work runs in
  `handle_continue/2`, never in `init/1` (AGENTS.md).
  """
  use GenServer, restart: :transient

  require Logger

  import Ecto.Query, only: [from: 2]

  alias Termelix.Crypto.{FieldCrypto, UserKeyManager}
  alias Termelix.Hosts.ProxyChain
  alias Termelix.Repo

  @field "socks5ProxyChainSecrets"

  @doc "Start the one-shot sweep. `name: nil` starts it unregistered (tests)."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    {name, _opts} = Keyword.pop(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, :ok, name: name)
  end

  @impl true
  def init(:ok), do: {:ok, nil, {:continue, :migrate}}

  @impl true
  def handle_continue(:migrate, state) do
    %{migrated: migrated, locked: locked} = safe_run()

    if migrated > 0 or locked > 0 do
      Logger.info(
        "proxy chain secrets: moved clear-text node passwords of #{migrated} host(s) into " <>
          "encrypted storage, #{locked} host(s) skipped because the owner's key is locked"
      )
    end

    {:stop, :normal, state}
  end

  # A sweep that cannot even query (a database that is not ready) must not crash-loop the runtime
  # supervisor. It is logged and retried on the next boot.
  defp safe_run do
    run()
  rescue
    error ->
      Logger.warning("proxy chain secrets: sweep skipped (#{inspect(error.__struct__)})")
      %{migrated: 0, locked: 0}
  end

  @doc """
  Migrate every row that still has a clear-text node password. Returns the counts.
  """
  @spec run() :: %{migrated: non_neg_integer(), locked: non_neg_integer()}
  def run do
    from(h in "ssh_data",
      where: like(h.socks5_proxy_chain, "%\"password\"%"),
      select: {h.id, h.user_id, h.socks5_proxy_chain, h.socks5_proxy_chain_secrets}
    )
    |> Repo.all()
    |> Enum.filter(fn {_id, _user, chain, _secrets} -> ProxyChain.clear_passwords?(chain) end)
    |> Enum.reduce(%{migrated: 0, locked: 0}, fn row, acc ->
      case migrate_row(row) do
        :ok -> Map.update!(acc, :migrated, &(&1 + 1))
        :locked -> Map.update!(acc, :locked, &(&1 + 1))
      end
    end)
  end

  # A row that cannot be migrated (no owner, a secret that will not decrypt) is counted as locked
  # and left as it is. Raising here would restart the job and repeat the same failure.
  defp migrate_row({_id, user_id, _chain, _secrets}) when not is_binary(user_id), do: :locked

  defp migrate_row(row) do
    do_migrate_row(row)
  rescue
    error ->
      Logger.warning(
        "proxy chain secrets: host #{elem(row, 0)} not migrated (#{inspect(error.__struct__)})"
      )

      :locked
  end

  defp do_migrate_row({id, user_id, chain, stored_secrets}) do
    case UserKeyManager.try_get_user_dek(user_id) do
      nil ->
        :locked

      dek ->
        secrets = if stored_secrets in [nil, ""], do: nil, else: decrypt(stored_secrets, dek, id)
        {public, new_secrets} = ProxyChain.merge(ProxyChain.from_param(chain), chain, secrets)

        encrypted =
          if new_secrets, do: FieldCrypto.encrypt_field(new_secrets, dek, id, @field), else: nil

        Repo.update_all(from(h in "ssh_data", where: h.id == ^id),
          set: [socks5_proxy_chain: public, socks5_proxy_chain_secrets: encrypted]
        )

        :ok
    end
  end

  defp decrypt(value, dek, id), do: FieldCrypto.decrypt_field(value, dek, id, @field)
end
