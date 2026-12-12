defmodule Termelix.SSH.Close do
  @moduledoc """
  Bounded, detached close for `:ssh` connections — shared by `Termelix.SSH.Conn`,
  `Termelix.SSH.Client`, and `Termelix.Tunnels.Tunnel`, the three owners of a raw `:ssh`
  connection ref.

  `:ssh.close/1` is a `gen_statem` call with an `:infinity` timeout (ssh.erl:422 →
  ssh_connection_handler.erl:149-155) that writes a disconnect message to the socket first.
  On a half-open connection — peer rebooted, NAT dropped the flow, no keepalive on the data
  plane — that write can block forever, and calling it straight from `terminate/2` wedges the
  caller's own shutdown right along with it: a supervisor's brutal-kill only replaces the
  *outer* process, it does not unstick a `gen_statem` call already blocked inside `terminate/2`.
  For `Conn` specifically that also holds the Registry name, so every later checkout would
  queue on a connection that is already dying — worse than the leak being avoided.

  Close from a detached, monitored process instead and wait only a bounded slice for it; if
  the polite close never lands, the connection is simply abandoned — each caller's own
  reaper (`Conn`'s `idle_time`, the owning session/tunnel's supervisor shutdown) cleans up
  around it, which is a far smaller hazard than a `terminate/2` that never returns.
  """

  @default_timeout 1_000

  @doc "The bound `bounded/1` waits for the detached close before abandoning it."
  @spec default_timeout() :: pos_integer()
  def default_timeout, do: @default_timeout

  @doc "Same as `bounded/2` with the default #{@default_timeout} ms bound."
  @spec bounded(term()) :: :ok
  def bounded(conn), do: bounded(conn, @default_timeout)

  @doc """
  Close `conn` from a detached process and wait up to `timeout` for it, then return `:ok`
  regardless — the caller never blocks longer than `timeout` no matter how wedged the
  connection is.
  """
  @spec bounded(term(), timeout()) :: :ok
  def bounded(conn, timeout) do
    close = close_fun()

    closer =
      spawn(fn ->
        try do
          close.(conn)
        catch
          _, _ -> :ok
        end
      end)

    ref = Process.monitor(closer)

    receive do
      {:DOWN, ^ref, :process, ^closer, _reason} -> :ok
    after
      timeout ->
        Process.demonitor(ref, [:flush])
        :ok
    end
  end

  # Test seam: `Application.put_env(:termelix, :ssh_close_fun, fun)` swaps in a stub that
  # hangs, so a regression test can force exactly the wedge this module exists to survive
  # without needing a real half-open socket.
  defp close_fun, do: Application.get_env(:termelix, :ssh_close_fun, &:ssh.close/1)
end
