defmodule Termelix.SSH.CloseTest do
  @moduledoc """
  `Termelix.SSH.Close` is the bounded, detached close shared by `Conn`, `Client`, and
  `Tunnel` specifically so a wedged `:ssh.close/1` (half-open connection, gen_statem call
  with an `:infinity` timeout) can never hold up a `terminate/2`. These pin the bound
  directly, via the `:ssh_close_fun` test seam, rather than needing a real half-open socket.
  """
  use ExUnit.Case, async: false

  alias Termelix.SSH.Close

  setup do
    on_exit(fn -> Application.delete_env(:termelix, :ssh_close_fun) end)
  end

  test "returns within the bound even when the underlying close never returns" do
    Application.put_env(:termelix, :ssh_close_fun, fn _conn ->
      # Never returns — models a half-open connection wedged inside `:ssh.close/1`.
      receive do
      end
    end)

    started = System.monotonic_time(:millisecond)
    assert Close.bounded(:fake_conn, 100) == :ok
    elapsed = System.monotonic_time(:millisecond) - started

    # Bounded to the 100 ms timeout given, not the caller's own (much larger) shutdown
    # budget — a generous margin above it still proves this isn't blocking on the hang.
    assert elapsed < 1_000
  end

  test "returns as soon as the close finishes when it finishes quickly" do
    Application.put_env(:termelix, :ssh_close_fun, fn _conn -> :ok end)

    assert Close.bounded(:fake_conn, 5_000) == :ok
  end

  test "an exception from the close function is swallowed" do
    Application.put_env(:termelix, :ssh_close_fun, fn _conn -> raise "boom" end)

    assert Close.bounded(:fake_conn) == :ok
  end

  test "bounded/1 uses the default timeout" do
    assert Close.default_timeout() > 0
    Application.put_env(:termelix, :ssh_close_fun, fn _conn -> :ok end)
    assert Close.bounded(:fake_conn) == :ok
  end
end
