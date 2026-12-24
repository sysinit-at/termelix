defmodule Termelix.SSH.Forward do
  @moduledoc """
  A local port forward (`ssh -L`) over an OTP `:ssh` connection that keeps the first bytes the
  target sends.

  It replaces `:ssh.tcpip_tunnel_to_server/6`, which can lose them. There the acceptor process
  opens the `direct-tcpip` channel and is its receiver until the connection handler has started
  the process that really reads the channel (`ssh_tcpip_forward_acceptor.erl`,
  `fwd_connect_received` in `ssh_connection_handler.erl`). Data that arrives in between goes to
  the acceptor, which never looks at it. For a target that speaks first (SSH, MySQL, SMTP) the
  greeting is gone. Whether that happens depends only on how close together the channel
  confirmation and the greeting reach us. OTP 27 to 29 and `master` (December 2026) all do this.

  Here one process per client opens the channel and also reads it. OTP delivers channel messages
  to the process that opened the channel, so there is no handover in which data can get lost.

  `:ssh_connection.open_channel/4` is exported for use inside OTP's ssh application and is not
  documented. OTP has no public function that opens a `direct-tcpip` channel. If an OTP upgrade
  changes it, `jump_chain_test.exs` fails.
  """

  require Logger

  # Errors of `accept` that last for a while. All others concern only the one client.
  @out_of_resources [:emfile, :enfile, :enobufs, :enomem, :system_limit]

  @doc """
  Listen on `bind_host:bind_port` (port 0: the OS picks one) and forward every connection through
  `conn` to `host:port`, as seen from the server. Returns the port it listens on.

  The listener and all forwarded connections end with `conn`.
  """
  @spec to_server(pid(), String.t(), :inet.port_number(), String.t(), :inet.port_number()) ::
          {:ok, :inet.port_number()} | {:error, term()}
  def to_server(conn, bind_host, bind_port, host, port) do
    with {:ok, address_opts} <- address_opts(bind_host),
         :ok <- still_open(conn) do
      :proc_lib.start(__MODULE__, :listen, [conn, address_opts, bind_port, {host, port}])
    end
  end

  @doc false
  def listen(conn, address_opts, bind_port, target) do
    opts = [:binary, {:active, false}, {:reuseaddr, true}] ++ address_opts

    with {:ok, lsock} <- :gen_tcp.listen(bind_port, opts),
         {:ok, listen_port} <- :inet.port(lsock) do
      monitor = Process.monitor(conn)
      spawn_link(fn -> accept_loop(lsock, conn, target) end)
      :proc_lib.init_ack({:ok, listen_port})

      # This process owns the listener, so the port is free again when the connection is gone.
      receive do
        {:DOWN, ^monitor, :process, ^conn, _reason} -> :gen_tcp.close(lsock)
      end
    else
      {:error, reason} -> :proc_lib.init_ack({:error, reason})
    end
  end

  # Some servers hang up right after the login, for example at a session limit. Without this the
  # caller would take the forward for a working one.
  defp still_open(conn) do
    case :ssh.connection_info(conn, :user) do
      {:error, reason} -> {:error, reason}
      _info -> :ok
    end
  end

  # A name or an address, IPv4 first, as `:ssh.tcpip_tunnel_to_server/6` reads it.
  defp address_opts(bind_host) do
    name = String.to_charlist(bind_host)

    case :inet.getaddr(name, :inet) do
      {:ok, address} ->
        {:ok, [ip: address]}

      {:error, _} ->
        with {:ok, address} <- :inet.getaddr(name, :inet6), do: {:ok, [:inet6, ip: address]}
    end
  end

  defp accept_loop(lsock, conn, target) do
    case :gen_tcp.accept(lsock) do
      {:ok, sock} ->
        pid = spawn(fn -> receive(do: (:start -> serve(sock, conn, target))) end)
        # An error means that the client is already gone. `serve/3` sees the same and ends.
        _ = :gen_tcp.controlling_process(sock, pid)
        send(pid, :start)
        accept_loop(lsock, conn, target)

      {:error, :closed} ->
        :ok

      {:error, reason} when reason in @out_of_resources ->
        # The listener is still good. Do not spin on it.
        Logger.warning("SSH forward could not accept a connection: #{inspect(reason)}")
        Process.sleep(100)
        accept_loop(lsock, conn, target)

      {:error, _reason} ->
        # This client was gone before we took it. A pause here would hold up the next ones.
        accept_loop(lsock, conn, target)
    end
  end

  # Everything from the open to the last byte runs in this one process. That is the point.
  defp serve(sock, conn, {host, port}) do
    with {:ok, origin} <- :inet.peername(sock),
         {:ok, channel} <- open_channel(conn, host, port, origin) do
      Process.monitor(conn)
      if :inet.setopts(sock, active: :once) == :ok, do: relay(sock, conn, channel)
      :ssh_connection.close(conn, channel)
    else
      # The client only sees its connection close, so this line is the one place with the reason.
      refused -> Logger.debug("SSH forward to #{host}:#{port} not opened: #{inspect(refused)}")
    end

    :gen_tcp.close(sock)
  end

  # RFC 4254 section 7.2.
  defp open_channel(conn, host, port, {origin_ip, origin_port}) do
    origin = origin_ip |> :inet.ntoa() |> to_string()

    data =
      <<byte_size(host)::32, host::binary, port::32, byte_size(origin)::32, origin::binary,
        origin_port::32>>

    :ssh_connection.open_channel(conn, ~c"direct-tcpip", data, :infinity)
  end

  # `{:active, :once}` and a blocking send on both sides, so a slow reader slows the sender down
  # and nothing piles up here. The SSH window is opened again only for bytes the client took.
  defp relay(sock, conn, channel) do
    receive do
      {:tcp, ^sock, data} ->
        # An error means that the channel is closed. The last words of the target are then still
        # in the mailbox, so go on until `:closed` arrives.
        _ = :ssh_connection.send(conn, channel, data)
        with :ok <- :inet.setopts(sock, active: :once), do: relay(sock, conn, channel)

      {:ssh_cm, ^conn, {:data, ^channel, _type, data}} ->
        # An error means that the client is gone. What it sent before that is still on its way to
        # this process, so go on until `:tcp_closed` arrives.
        _ = :gen_tcp.send(sock, data)
        :ssh_connection.adjust_window(conn, channel, byte_size(data))
        relay(sock, conn, channel)

      {:tcp_closed, ^sock} ->
        :ssh_connection.send_eof(conn, channel)

      {:tcp_error, ^sock, _reason} ->
        :ok

      {:ssh_cm, ^conn, {ended, ^channel}} when ended in [:eof, :closed] ->
        :ok

      {:DOWN, _ref, :process, ^conn, _reason} ->
        :ok
    end
  end
end
