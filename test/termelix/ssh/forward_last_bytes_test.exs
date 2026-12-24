defmodule Termelix.SSH.ForwardLastBytesTest do
  @moduledoc """
  The last bytes of either side must survive the end of the other side.

  The timing that loses them cannot be forced with a real daemon, so `FakeConn` answers the calls
  of `:ssh_connection` in the order that matters. No sleep decides the result.
  """
  use ExUnit.Case, async: true

  alias Termelix.SSH.Forward

  defmodule FakeConn do
    @moduledoc false
    use GenServer

    def init(test), do: {:ok, test}

    def handle_call({:open, relay, _type, _win, _pkt, _data, _timeout}, _from, test) do
      send(test, {:relay, relay})
      {:reply, {:open, 0}, test}
    end

    # The target answers and closes while the send of the client's data is still in progress. OTP
    # delivers the answer first and lets the send fail after it (`ssh_connection.erl`,
    # `ssh_msg_channel_close`: "if there was a send() in progress, make it fail").
    def handle_call({:data, 0, _type, "upload", _timeout}, {relay, _tag}, test) do
      for m <- [{:data, 0, 0, "ERR too large"}, {:eof, 0}, {:closed, 0}],
          do: send(relay, {:ssh_cm, self(), m})

      {:reply, {:error, :closed}, test}
    end

    def handle_call({:data, 0, _type, data, _timeout}, _from, test) do
      send(test, {:at_target, data})
      {:reply, :ok, test}
    end

    def handle_call(_eof_or_close, _from, test), do: {:reply, :ok, test}
    def handle_cast(_adjust_window, test), do: {:noreply, test}
  end

  setup do
    conn = start_supervised!(%{id: FakeConn, start: {GenServer, :start_link, [FakeConn, self()]}})
    {:ok, port} = Forward.to_server(conn, "127.0.0.1", 0, "target", 1)
    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, {:active, false}], 5_000)
    assert_receive {:relay, relay}, 5_000
    %{conn: conn, client: client, relay: relay}
  end

  test "the last answer of a target that closes during an upload reaches the client", ctx do
    :ok = :gen_tcp.send(ctx.client, "upload")
    assert {:ok, "ERR too large"} = :gen_tcp.recv(ctx.client, 0, 5_000)
    assert {:error, :closed} = :gen_tcp.recv(ctx.client, 0, 5_000)
  end

  test "the last command of a client that leaves without reading reaches the target", ctx do
    %{client: client, relay: relay, conn: conn} = ctx
    ref = Process.monitor(relay)
    # The answer proves that the relay is in its loop and reads the socket.
    send(relay, {:ssh_cm, conn, {:data, 0, 0, "ready"}})
    assert {:ok, "ready"} = :gen_tcp.recv(client, 0, 5_000)

    # Stopped here, the relay finds in its mailbox: data for the client, then the command. By
    # then the client is gone, so the write to it fails.
    :erlang.suspend_process(relay)
    for _ <- 1..3, do: send(relay, {:ssh_cm, conn, {:data, 0, 0, "push"}})
    :ok = :gen_tcp.send(client, "COMMIT")
    wait_for_command(relay, System.monotonic_time(:millisecond) + 5_000)
    :ok = :inet.setopts(client, linger: {true, 0})
    :gen_tcp.close(client)
    :erlang.resume_process(relay)

    assert_receive {:at_target, "COMMIT"}, 2_000
    # And the relay still ends.
    assert_receive {:DOWN, ^ref, :process, _pid, _reason}, 5_000
  end

  defp wait_for_command(relay, deadline) do
    {:messages, messages} = Process.info(relay, :messages)

    cond do
      Enum.any?(messages, &match?({:tcp, _, "COMMIT"}, &1)) -> :ok
      System.monotonic_time(:millisecond) > deadline -> flunk("no data at the relay")
      true -> wait_for_command(relay, deadline)
    end
  end
end
