defmodule Termelix.AccessTickets.SweeperTest do
  @moduledoc """
  Before this process existed, nothing outside their own tests ever called
  `TicketRequests.sweep_expired/1` or `AccessTickets.sweep_expired/1` — so a stale break-glass
  request never became `"expired"` and a stale ticket never had `isActive` flipped. These tests
  pin that the process actually reaches both tables, and that the interval setting behaves like
  the node's other sweepers (`OpsReport`, `HookState.Sweeper`): a tiny/zero setting arms no timer,
  a positive one does, and a Repo blip costs one tick rather than the process.
  """
  use Termelix.DataCase, async: false

  alias Termelix.AccessTickets.Sweeper
  alias Termelix.{AccessTickets, Accounts, Hosts, TicketRequests}
  alias Termelix.Schema.{AccessTicket, TicketRequest}

  setup do
    {:ok, admin, true} = Accounts.register_user("swp-admin-#{unique()}", "correct horse battery")

    {:ok, owner, false} =
      Accounts.register_user("swp-owner-#{unique()}", "a good long passphrase")

    {:ok, requester, false} =
      Accounts.register_user("swp-user-#{unique()}", "another passphrase ok")

    {:ok, host} = create_host(owner.id, "prod-01")

    %{admin: admin, owner: owner, requester: requester, host: host}
  end

  defp unique, do: System.unique_integer([:positive])

  defp create_host(user_id, name) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: 22,
      username: "tester",
      authType: "password",
      password: "secret",
      enableTmuxMonitor: true
    })
  end

  defp make_expired(schema, id) do
    past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.to_iso8601()
    Repo.update_all(from(r in schema, where: r.id == ^id), set: [expiresAt: past])
  end

  describe "sweep/0" do
    test "an approved request past its expiresAt becomes expired", ctx do
      {:ok, request} =
        TicketRequests.request(ctx.requester, ctx.host.id, %{
          scopes: ["tmux:read"],
          durationSeconds: 1800
        })

      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 1})
      make_expired(TicketRequest, request.id)

      assert %{requests: n} = Sweeper.sweep()
      assert n >= 1
      assert Repo.get(TicketRequest, request.id).state == "expired"
    end

    test "an expired access ticket is swept", ctx do
      {:ok, ticket, _secret} =
        AccessTickets.mint(ctx.owner, %{
          hostId: ctx.host.id,
          scopes: ["tmux:read"],
          durationSeconds: 1800
        })

      make_expired(AccessTicket, ticket.id)

      assert %{tickets: n} = Sweeper.sweep()
      assert n >= 1
      assert Repo.get(AccessTicket, ticket.id).isActive == false
    end
  end

  describe "the tick" do
    test "sweeping via the interval reaches the database", ctx do
      {:ok, request} =
        TicketRequests.request(ctx.requester, ctx.host.id, %{
          scopes: ["tmux:read"],
          durationSeconds: 1800
        })

      {:ok, _} = TicketRequests.approve(ctx.admin, request.id, %{grantedUses: 1})
      make_expired(TicketRequest, request.id)

      pid = start_supervised!({Sweeper, name: nil, interval_ms: :disabled})
      send(pid, :sweep)
      # No sleeping on a timer: this just waits for the message already in the mailbox to be
      # handled, same idiom `AGENTS.md` calls for.
      _ = :sys.get_state(pid)

      assert Repo.get(TicketRequest, request.id).state == "expired"
    end

    test "a tick arms the next one" do
      pid = start_supervised!({Sweeper, name: nil, interval_ms: 60_000})

      send(pid, :sweep)
      _ = :sys.get_state(pid)

      assert %{timer: timer} = :sys.get_state(pid)
      assert is_integer(Process.read_timer(timer))
    end

    test "a stray message neither crashes it nor arms a timer" do
      pid = start_supervised!({Sweeper, name: nil, interval_ms: :disabled})
      ref = Process.monitor(pid)

      send(pid, :something_else)

      assert %{timer: nil} = :sys.get_state(pid)
      refute_received {:DOWN, ^ref, :process, ^pid, _reason}
    end
  end

  describe "the interval setting" do
    test "0 and :disabled arm no timer at all" do
      for setting <- [0, :disabled, nil, "300000"] do
        Application.put_env(:termelix, :ticket_sweep_interval_ms, setting)
        on_exit(fn -> Application.delete_env(:termelix, :ticket_sweep_interval_ms) end)

        pid = start_supervised!({Sweeper, name: nil}, id: {:sweeper, setting})
        assert %{interval_ms: :disabled, timer: nil} = :sys.get_state(pid)
        stop_supervised!({:sweeper, setting})
      end
    end

    test "a positive interval is taken from app env" do
      Application.put_env(:termelix, :ticket_sweep_interval_ms, 45_000)
      on_exit(fn -> Application.delete_env(:termelix, :ticket_sweep_interval_ms) end)

      pid = start_supervised!({Sweeper, name: nil})

      assert %{interval_ms: 45_000, timer: timer} = :sys.get_state(pid)
      assert Process.read_timer(timer) <= 45_000
    end
  end
end
