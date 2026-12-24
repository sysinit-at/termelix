defmodule Termelix.SSHGate do
  @moduledoc """
  A TCP relay in front of an in-VM `:ssh` daemon. It can hold back what the daemon sends and
  deliver it later in one piece.

  A forward is only safe if the client copes with "channel confirmed" and the first bytes of the
  target arriving together. A real network does that by chance (a retransmission, Wi-Fi batching,
  a paused container). The gate does it every time, driven by messages and without a sleep:

    1. `hold/1`, called from the daemon's `tcpip_tunnel_in` fun, so before the daemon confirms the
       channel. From here on the daemon's bytes stay in the gate.
    2. `release_with_next/1`, called by the target when it has accepted the connection. It returns
       once the confirmation is in the gate.
    3. The target sends. The gate passes on the confirmation and these bytes with a single send,
       and is an ordinary relay from then on.

  One gate serves one connection.
  """
  use GenServer

  def start_link(_opts \\ []), do: GenServer.start_link(__MODULE__, nil)

  @doc "Listen on a loopback port and relay the first connection to `upstream_port`."
  def serve(gate, upstream_port), do: GenServer.call(gate, {:serve, upstream_port})

  @doc "Keep everything the daemon sends from now on."
  def hold(gate), do: GenServer.call(gate, :hold)

  @doc "Wait until the gate holds something, then deliver it together with the next bytes."
  def release_with_next(gate), do: GenServer.call(gate, :release_with_next)

  @impl true
  def init(nil), do: {:ok, %{client: nil, server: nil, mode: :open, held: "", waiter: nil}}

  @impl true
  def handle_call({:serve, upstream_port}, _from, state) do
    {:ok, lsock} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(lsock)
    {:reply, port, state, {:continue, {:accept, lsock, upstream_port}}}
  end

  def handle_call(:hold, _from, state), do: {:reply, :ok, %{state | mode: :holding}}

  def handle_call(:release_with_next, from, %{held: ""} = state),
    do: {:noreply, %{state | waiter: from}}

  def handle_call(:release_with_next, _from, state),
    do: {:reply, :ok, %{state | mode: :release_with_next}}

  @impl true
  def handle_continue({:accept, lsock, upstream_port}, state) do
    {:ok, client} = :gen_tcp.accept(lsock, 15_000)
    :gen_tcp.close(lsock)
    {:ok, server} = :gen_tcp.connect({127, 0, 0, 1}, upstream_port, [:binary, active: true])
    :ok = :inet.setopts(client, active: true)
    {:noreply, %{state | client: client, server: server}}
  end

  @impl true
  def handle_info({:tcp, client, data}, %{client: client} = state) do
    :gen_tcp.send(state.server, data)
    {:noreply, state}
  end

  def handle_info({:tcp, server, data}, %{server: server, mode: :holding} = state) do
    state = %{state | held: state.held <> data}

    if state.waiter do
      GenServer.reply(state.waiter, :ok)
      {:noreply, %{state | waiter: nil, mode: :release_with_next}}
    else
      {:noreply, state}
    end
  end

  def handle_info({:tcp, server, data}, %{server: server} = state) do
    :gen_tcp.send(state.client, state.held <> data)
    {:noreply, %{state | held: "", mode: :open}}
  end

  def handle_info({:tcp_closed, _socket}, state) do
    :gen_tcp.close(state.client)
    :gen_tcp.close(state.server)
    {:noreply, state}
  end
end
