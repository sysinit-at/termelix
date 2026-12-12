defmodule Termelix.TunnelsTest do
  @moduledoc """
  The status broadcast contract, pinned on its own.

  `test/termelix/tunnels/tunnel_test.exs` proves the lifecycle end to end against a real `:ssh`
  daemon; this file covers only what a subscriber sees, because the SSE stream's scoping now
  depends on it: `TermelixWeb.TunnelController` subscribes to the per-user topic ALONE, so a
  status that reached only the global topic would be a status the owner's stream never shows.
  """
  use ExUnit.Case, async: true

  alias Termelix.Tunnels

  @global "tunnels:status"

  setup do
    %{
      user: "u-#{System.unique_integer([:positive])}",
      other: "u-#{System.unique_integer([:positive])}"
    }
  end

  test "the per-user topic is derived from the global one and differs per user", ctx do
    assert Tunnels.user_topic(ctx.user) == @global <> ":" <> ctx.user
    refute Tunnels.user_topic(ctx.user) == Tunnels.user_topic(ctx.other)
  end

  test "a status reaches the owner's topic and the global one, and no other user's", ctx do
    Phoenix.PubSub.subscribe(Termelix.PubSub, Tunnels.user_topic(ctx.user))
    Phoenix.PubSub.subscribe(Termelix.PubSub, @global)

    Tunnels.broadcast_status(ctx.user, "t::0::x::1::y::2", :connected)

    # Twice: once per subscribed topic. The global one is kept deliberately — it is the older
    # contract and dropping it would be a silent break for anything still watching it.
    assert_receive {:tunnel_status, "t::0::x::1::y::2", :connected}, 1_000
    assert_receive {:tunnel_status, "t::0::x::1::y::2", :connected}, 1_000

    Phoenix.PubSub.unsubscribe(Termelix.PubSub, @global)
    Tunnels.broadcast_status(ctx.other, "theirs::0::x::1::y::2", :connected)
    refute_receive {:tunnel_status, "theirs::0::x::1::y::2", _}, 200
  end

  test "disconnect announces on the owner's topic — the event that cannot be attributed later",
       ctx do
    # This is the one broadcast whose owner is NOT recoverable by the subscriber: it fires after
    # the Registry entry is gone, and the name is user-chosen, so a stream filtering on the
    # global topic could not tell whose teardown it was. Hence the topic carries the scope.
    Phoenix.PubSub.subscribe(Termelix.PubSub, Tunnels.user_topic(ctx.user))

    :ok = Tunnels.disconnect(ctx.user, "gone::0::x::1::y::2")

    assert_receive {:tunnel_status, "gone::0::x::1::y::2", :disconnected}, 1_000
  end
end
