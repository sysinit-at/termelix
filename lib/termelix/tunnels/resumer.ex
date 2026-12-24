defmodule Termelix.Tunnels.Resumer do
  @moduledoc """
  Brings the tunnels an operator marked auto-start back up after a restart.

  Every `docker compose up -d` — the ordinary update path — used to drop every tunnel on the
  floor. `Termelix.Tunnels.connect/2` is only reachable from a frontend POST, so nothing put
  them back: a forward that some other service depends on stayed down until a human opened the
  UI and re-clicked it, which is precisely the moment nobody is watching. On a self-hosted box
  a tunnel is infrastructure, so this is the difference between a deploy being invisible and it
  quietly breaking things. The retired Node backend did resume them (a bare `setTimeout(2000)`
  plus an HTTP retry loop against its own sibling module); this restores that parity without
  the retry loop, because `Termelix.Tunnels.Tunnel` already owns bounded exponential backoff
  and the terminal auth-failure rule. None of that is re-implemented here — this module's whole
  job is to issue, once per flagged tunnel, the same `connect/2` call the browser would have.

  **"Should be up" is the per-tunnel `autoStart` flag** already stored in the host's
  `tunnelConnections` JSON ("Automatically connect this tunnel when the host is loaded" in the
  host editor). No new column, and no blanket resume: an entry without the flag is never
  touched, so this can never resurrect a forward the operator did not ask for. The host-level
  "enable tunneling" switch is honoured too — a host with the feature switched off does not
  dial, whatever its entries say.

  What is restored is the *configured* state, not the last runtime state. A manual disconnect
  is not persisted anywhere (`Tunnels.disconnect/2` merely stops the process; Node kept the
  same fact in an in-memory `manualDisconnects` set that died with the process), so the only
  durable way to say "leave this one down" is to clear `autoStart` — and that is honoured
  exactly.

  Boot behaviour:

    * the enumeration runs in `handle_continue/2`, never `init/1` — a database read inside a
      child's init serializes every sibling behind it (AGENTS.md);
    * starts are **paced**, one per `stagger_ms`, via `Process.send_after/3`. The per-tunnel
      backoff bounds *retries*, but nothing stops a fleet of dead hosts from being dialed in
      the same instant at boot, when the node is at its busiest;
    * a tunnel whose vault is still sealed (`{:error, :data_locked}`), whose host has gone, or
      whose config is refused is logged and skipped: one unreachable host must not cost the
      others their resume, and nothing here may take the boot down;
    * `restart: :transient` plus a normal stop once the queue drains makes this a one-shot boot
      job — a crash mid-sweep is worth retrying, a completed sweep is not.

  Supervise it after the `Repo`/migrator and after `Termelix.Tunnels.Registry` +
  `Termelix.Tunnels.TunnelSupervisor`; `application.ex` is not edited here.
  """
  use GenServer, restart: :transient

  require Logger

  import Ecto.Query, only: [from: 2]

  alias Termelix.Hosts
  alias Termelix.Repo
  alias Termelix.Schema.Host
  alias Termelix.Tunnels

  # Half a second between starts. Long enough that a dozen dead hosts do not produce one
  # simultaneous burst of SSH handshakes on a node that is still finishing its boot, short
  # enough that a realistic fleet is fully up within seconds.
  @stagger_ms 500

  @doc """
  Start the boot sweep.

  Options: `:stagger_ms` (pacing between starts) and `:connect` (the 2-arity function used to
  start a tunnel, defaulting to `&Termelix.Tunnels.connect/2` — the seam the tests drive so
  they can assert on pacing and failure handling without dialing anything). `name: nil` starts
  it unregistered, which is how the tests run it alongside the application-tree copy.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    {name, opts} = Keyword.pop(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @doc """
  The connect requests a boot replays: `{user_id, params}` pairs, in the order they are issued,
  one per stored tunnel entry carrying `autoStart`.

  `params` is deliberately the *same* string-keyed map the SPA posts to
  `POST /ssh/tunnel/connect`, including the
  `hostId::index::label::sourcePort::endpointHost::endpointPort` name both tunnel screens build
  and `TermelixWeb.TunnelController` re-derives to validate a request. A resumed tunnel
  registered under any other name would be invisible to the UI: shown as DISCONNECTED next to a
  Connect button that then opens a *second* forward on the same local port.

  Public because it is the whole decision this module makes, and asserting on it is how the
  "only flagged tunnels, under the name the UI expects" rule is pinned down.
  """
  @spec autostart_requests() :: [{String.t(), map()}]
  def autostart_requests do
    Repo.all(from h in Host, distinct: true, select: h.userId, order_by: [asc: h.userId])
    |> Enum.flat_map(fn user_id ->
      # `decrypt: false`: nothing here reads a secret. `Tunnels.connect/2` resolves the host's
      # credentials itself through `Hosts.fetch_for_connect/2`, which is also the only place
      # allowed to decide that a sealed vault means "do not dial" (defect 40). Duplicating the
      # DEK work here would mean two answers to that question.
      user_id
      |> Hosts.list_for_user(decrypt: false)
      |> Enum.flat_map(&requests_for_host(user_id, &1))
    end)
  end

  # --- server ---------------------------------------------------------------

  @impl true
  def init(opts) do
    state = %{
      connect: Keyword.get(opts, :connect, &Tunnels.connect/2),
      stagger_ms: Keyword.get(opts, :stagger_ms, @stagger_ms),
      pending: []
    }

    {:ok, state, {:continue, :enumerate}}
  end

  @impl true
  def handle_continue(:enumerate, state) do
    case safely_enumerate() do
      [] ->
        # No hosts, no tunnels, or nothing flagged — the overwhelmingly common case on a fresh
        # install. Stop rather than idle: there is nothing left for this process to do.
        {:stop, :normal, state}

      pending ->
        Logger.info("tunnel resumer: resuming #{length(pending)} auto-start tunnel(s)")
        {:noreply, schedule_next(%{state | pending: pending})}
    end
  end

  @impl true
  def handle_info(:resume_next, %{pending: []} = state), do: {:stop, :normal, state}

  def handle_info(:resume_next, %{pending: [{user_id, params} | rest]} = state) do
    resume_one(state.connect, user_id, params)
    {:noreply, schedule_next(%{state | pending: rest})}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp schedule_next(state) do
    Process.send_after(self(), :resume_next, state.stagger_ms)
    state
  end

  # One tunnel's failure is one tunnel's failure. A sealed vault, a host deleted since the flag
  # was set, a bind host an admin has since disallowed — all of them are reasons to log and move
  # on, never to abandon the tunnels still queued behind this one. The rescue/catch is not
  # defensive padding: `connect/2` reaches the database, the crypto layer and a
  # `DynamicSupervisor`, so it can raise or exit for reasons that have nothing to do with the
  # rest of the queue.
  defp resume_one(connect, user_id, %{"name" => name} = params) do
    case connect.(user_id, params) do
      {:ok, _name} ->
        :ok

      {:error, :data_locked} ->
        Logger.warning("tunnel resumer: '#{name}' skipped, the owner's secrets are still sealed")

      {:error, reason} ->
        Logger.warning("tunnel resumer: '#{name}' could not be resumed: #{inspect(reason)}")
    end
  rescue
    error ->
      Logger.warning("tunnel resumer: '#{name}' raised: #{Exception.message(error)}")
  catch
    kind, reason ->
      Logger.warning("tunnel resumer: '#{name}' #{kind}: #{inspect(reason)}")
  end

  # A database that cannot be read at boot is not worth a crash loop: the supervisor would
  # restart this transient child straight back into the same failing query. Log it and let the
  # sweep end — the tunnels stay down, exactly as they did before this module existed.
  defp safely_enumerate do
    autostart_requests()
  rescue
    error ->
      Logger.warning(
        "tunnel resumer: could not read tunnel configuration: " <>
          Exception.message(error)
      )

      []
  end

  # --- enumeration ----------------------------------------------------------

  defp requests_for_host(user_id, host) do
    if tunneling_enabled?(host) do
      host
      |> decode_entries()
      # Indexed BEFORE filtering: the index is the entry's position in the stored array, which
      # is what both tunnel screens put in the name. Numbering the flagged entries instead
      # would produce names the UI never looks up.
      |> Enum.with_index()
      |> Enum.filter(fn {entry, _index} -> autostart?(entry) end)
      |> Enum.map(fn {entry, index} -> {user_id, request(host, entry, index)} end)
    else
      []
    end
  end

  # The host-level master switch. Only an explicit `false` refuses: the column is NULL on rows
  # written before it existed, and "not decided" must not silently mean "never resume".
  defp tunneling_enabled?(host), do: Map.get(host, :enableTunnel) != false

  # `tunnelConnections` is an opaque JSON blob written by the browser. Anything that is not a
  # list of objects tells us nothing about what should be up, so it contributes nothing —
  # a malformed blob on one host must not be an exception on the boot path.
  defp decode_entries(%{tunnelConnections: json}) when is_binary(json) do
    case Jason.decode(json) do
      {:ok, entries} when is_list(entries) -> Enum.filter(entries, &is_map/1)
      _ -> []
    end
  end

  defp decode_entries(_host), do: []

  # Opt-in, so anything that is not recognisably "yes" is "no". The SPA writes a real boolean
  # (`autoStart: Boolean(tunnel.autoStart)`); rows written by the Node era or by an API client
  # can carry the string or the integer instead.
  defp autostart?(entry) do
    case Map.get(entry, "autoStart") do
      true -> true
      "true" -> true
      1 -> true
      _ -> false
    end
  end

  defp request(host, entry, index) do
    %{
      "name" => tunnel_name(host, entry, index),
      "sourceHostId" => host.id,
      "tunnelIndex" => index,
      "mode" => entry["mode"] || entry["tunnelType"] || "local",
      "bindHost" => entry["bindHost"],
      "sourcePort" => entry["sourcePort"],
      "targetHost" => entry["targetHost"],
      "endpointHost" => endpoint_host(entry),
      "endpointPort" => entry["endpointPort"],
      "maxRetries" => entry["maxRetries"],
      "retryInterval" => retry_interval_ms(entry)
    }
  end

  # `${host.id}::${index}::${label}::${sourcePort}::${endpointHost}::${endpointPort}`, the
  # string `TunnelTab.tsx` and `HostEditor.tsx` both build and `valid_tunnel_config?/2` parses.
  # A nil endpoint host renders as "" and not JS's "undefined", because the controller compares
  # that segment against `to_string(params["endpointHost"] || "")` — "" is the server's own
  # canonical rendering, and an entry with no endpoint at all is a direct forward anyway.
  defp tunnel_name(host, entry, index) do
    Enum.join(
      [
        host.id,
        index,
        host_label(host),
        to_string(entry["sourcePort"]),
        endpoint_host(entry),
        to_string(entry["endpointPort"])
      ],
      "::"
    )
  end

  # `host.name || `${username}@${ip}`` — in JS an empty name is falsy and falls back too.
  defp host_label(host) do
    case host.name do
      name when is_binary(name) and name != "" -> name
      _ -> "#{host.username}@#{host.ip}"
    end
  end

  defp endpoint_host(entry), do: to_string(entry["endpointHost"])

  # The editor stores this in SECONDS (its default is 10) while `connect/2` reads
  # milliseconds. The web client converts both of its connect requests with one helper
  # (`retryIntervalMs`), and this is the server's counterpart. Without it a 10 ms backoff base
  # would turn one dead host into a tight reconnect loop. Anything unusable falls through to
  # `connect/2`'s own 5 s default.
  defp retry_interval_ms(entry) do
    case entry["retryInterval"] do
      seconds when is_integer(seconds) and seconds > 0 -> seconds * 1000
      _ -> nil
    end
  end
end
