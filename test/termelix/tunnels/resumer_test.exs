defmodule Termelix.Tunnels.ResumerTest do
  @moduledoc """
  Coverage for the boot-time tunnel resume (`Termelix.Tunnels.Resumer`).

  Two halves. The enumeration is asserted directly on `autostart_requests/0`, because *which*
  tunnels come back and under *what name* is the whole decision this module makes: the name has
  to be byte-identical to the one `TunnelTab.tsx` / `HostEditor.tsx` build, or the UI shows a
  resumed forward as DISCONNECTED next to a Connect button that opens a second one.

  The process half is driven through the injected `:connect` seam so pacing, skipping and crash
  isolation can be asserted without dialing anything. One test does use the real
  `Termelix.Tunnels.connect/2` against a closed port, to prove the params this module builds are
  actually accepted by the control plane it hands them to.
  """
  use Termelix.DataCase, async: false

  alias Termelix.Accounts
  alias Termelix.Hosts
  alias Termelix.Tunnels
  alias Termelix.Tunnels.Resumer

  @password "correct horse battery staple"

  setup do
    {:ok, user, _first?} = Accounts.register_user("alice", @password)
    %{user: user}
  end

  describe "autostart_requests/0" do
    test "only entries flagged autoStart are resumed", %{user: user} do
      {:ok, host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 8080, "autoStart" => true}),
          tunnel(%{"sourcePort" => 9090, "autoStart" => false}),
          tunnel(%{"sourcePort" => 7070})
        ])

      assert [{user_id, params}] = Resumer.autostart_requests()
      assert user_id == user.id
      assert params["sourceHostId"] == host.id
      assert params["sourcePort"] == 8080
    end

    test "a tunnel the operator left disabled stays down", %{user: user} do
      {:ok, _host} = create_host(user, [tunnel(%{"autoStart" => false})])

      assert Resumer.autostart_requests() == []
    end

    test "the index in the name is the entry's position in the stored array", %{user: user} do
      {:ok, host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 1111}),
          tunnel(%{"sourcePort" => 2222, "autoStart" => true})
        ])

      assert [{_user_id, params}] = Resumer.autostart_requests()
      assert params["tunnelIndex"] == 1
      assert params["name"] == "#{host.id}::1::web-1::2222::127.0.0.1::80"
    end

    test "a blank host name falls back to username@ip, as the SPA does", %{user: user} do
      {:ok, host} = create_host(user, [tunnel(%{"autoStart" => true})], %{name: ""})

      assert [{_user_id, params}] = Resumer.autostart_requests()
      assert params["name"] == "#{host.id}::0::root@10.0.0.5::8080::127.0.0.1::80"
    end

    test "the name and the params agree with the controller's own derivation", %{user: user} do
      {:ok, _host} = create_host(user, [tunnel(%{"autoStart" => true})])

      assert [{_user_id, params}] = Resumer.autostart_requests()

      # `TunnelController.valid_tunnel_config?/2` splits the name and compares each segment
      # against the body; a mismatch is a 400 there and an invisible tunnel here.
      assert [host_id, index, _label, source_port, endpoint_host, endpoint_port] =
               String.split(params["name"], "::")

      assert host_id == to_string(params["sourceHostId"])
      assert index == to_string(params["tunnelIndex"])
      assert source_port == to_string(params["sourcePort"])
      assert endpoint_host == to_string(params["endpointHost"] || "")
      assert endpoint_port == to_string(params["endpointPort"])
    end

    test "retryInterval is converted from the stored seconds to milliseconds", %{user: user} do
      {:ok, _host} =
        create_host(user, [tunnel(%{"autoStart" => true, "retryInterval" => 10})])

      assert [{_user_id, %{"retryInterval" => 10_000}}] = Resumer.autostart_requests()
    end

    test "an unusable retryInterval defers to the control plane's own default", %{user: user} do
      {:ok, _host} =
        create_host(user, [tunnel(%{"autoStart" => true, "retryInterval" => "soon"})])

      assert [{_user_id, %{"retryInterval" => nil}}] = Resumer.autostart_requests()
    end

    test "a host with tunneling switched off contributes nothing", %{user: user} do
      {:ok, _host} =
        create_host(user, [tunnel(%{"autoStart" => true})], %{enableTunnel: false})

      assert Resumer.autostart_requests() == []
    end

    test "hosts with no, empty or malformed tunnel configuration are skipped", %{user: user} do
      {:ok, _} = create_host(user, nil, %{name: "no-column"})
      {:ok, _} = create_host(user, [], %{name: "empty-array"})
      {:ok, _} = create_host(user, nil, %{name: "not-json", tunnelConnections: "{oops"})
      {:ok, _} = create_host(user, nil, %{name: "not-a-list", tunnelConnections: "{}"})
      {:ok, _} = create_host(user, nil, %{name: "not-objects", tunnelConnections: "[1, 2]"})

      assert Resumer.autostart_requests() == []
    end

    test "an empty database yields no requests" do
      assert Resumer.autostart_requests() == []
    end

    test "every user's flagged tunnels are resumed under their own id", %{user: alice} do
      {:ok, bob, _first?} = Accounts.register_user("bob", @password)
      {:ok, _} = create_host(alice, [tunnel(%{"autoStart" => true})])
      {:ok, _} = create_host(bob, [tunnel(%{"autoStart" => true})])

      requests = Resumer.autostart_requests()

      assert length(requests) == 2
      assert Enum.sort(Enum.map(requests, &elem(&1, 0))) == Enum.sort([alice.id, bob.id])
    end
  end

  describe "the boot sweep" do
    test "starts each flagged tunnel exactly once, then stops normally", %{user: user} do
      {:ok, _host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 8080, "autoStart" => true}),
          tunnel(%{"sourcePort" => 9090, "autoStart" => false}),
          tunnel(%{"sourcePort" => 7070, "autoStart" => true})
        ])

      pid = start_resumer(collector(self()))

      assert_receive {:connect, user_id, %{"sourcePort" => 8080}}, 1_000
      assert user_id == user.id
      assert_receive {:connect, _user_id, %{"sourcePort" => 7070}}, 1_000
      refute_receive {:connect, _user_id, _params}, 200

      assert_stopped_normally(pid)
    end

    test "an empty database is a no-op the sweep does not crash on" do
      pid = start_resumer(collector(self()))

      refute_receive {:connect, _user_id, _params}, 200
      assert_stopped_normally(pid)
    end

    test "starts are paced rather than fired in one instant", %{user: user} do
      {:ok, _host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 1, "autoStart" => true}),
          tunnel(%{"sourcePort" => 2, "autoStart" => true})
        ])

      _pid = start_resumer(collector(self()), stagger_ms: 300)

      assert_receive {:connect, _user_id, %{"sourcePort" => 1}}, 1_000
      # A boot-time dial storm against a fleet of dead hosts is the failure this prevents: the
      # second start must still be waiting out the pacing timer here.
      refute_receive {:connect, _user_id, %{"sourcePort" => 2}}, 150
      assert_receive {:connect, _user_id, %{"sourcePort" => 2}}, 1_000
    end

    test "a sealed vault skips that tunnel and the rest still start", %{user: user} do
      {:ok, _host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 1, "autoStart" => true}),
          tunnel(%{"sourcePort" => 2, "autoStart" => true})
        ])

      test_pid = self()

      connect = fn user_id, params ->
        send(test_pid, {:connect, user_id, params})
        if params["sourcePort"] == 1, do: {:error, :data_locked}, else: {:ok, params["name"]}
      end

      pid = start_resumer(connect)

      assert_receive {:connect, _user_id, %{"sourcePort" => 1}}, 1_000
      assert_receive {:connect, _user_id, %{"sourcePort" => 2}}, 1_000
      assert_stopped_normally(pid)
    end

    test "a connect that raises or exits does not take the queue with it", %{user: user} do
      {:ok, _host} =
        create_host(user, [
          tunnel(%{"sourcePort" => 1, "autoStart" => true}),
          tunnel(%{"sourcePort" => 2, "autoStart" => true}),
          tunnel(%{"sourcePort" => 3, "autoStart" => true})
        ])

      test_pid = self()

      connect = fn user_id, params ->
        send(test_pid, {:connect, user_id, params})

        case params["sourcePort"] do
          1 -> raise "the host row went away mid-sweep"
          2 -> exit(:noproc)
          _ -> {:ok, params["name"]}
        end
      end

      pid = start_resumer(connect)

      assert_receive {:connect, _user_id, %{"sourcePort" => 1}}, 1_000
      assert_receive {:connect, _user_id, %{"sourcePort" => 2}}, 1_000
      assert_receive {:connect, _user_id, %{"sourcePort" => 3}}, 1_000
      assert_stopped_normally(pid)
    end

    test "the real control plane accepts the resumed request", %{user: user} do
      # Port 1 on loopback: the SSH connect is refused immediately, so this exercises the whole
      # `Tunnels.connect/2` path (ownership, DEK decryption, config building, registration)
      # without a daemon — what is being proven is that the params this module builds are
      # accepted and register under the name the UI looks up.
      {:ok, host} =
        create_host(user, [tunnel(%{"autoStart" => true, "maxRetries" => 0})], %{
          ip: "127.0.0.1",
          port: 1
        })

      name = "#{host.id}::0::web-1::8080::127.0.0.1::80"
      on_exit(fn -> Tunnels.stop_user_tunnels(user.id) end)
      Phoenix.PubSub.subscribe(Termelix.PubSub, "tunnels:status")

      _pid = start_resumer(nil)

      assert_receive {:tunnel_status, ^name, :connecting}, 5_000
      assert Map.has_key?(Tunnels.statuses_for_user(user.id), name)
    end
  end

  # --- helpers --------------------------------------------------------------

  # The seam: record every request and pretend it started.
  defp collector(test_pid) do
    fn user_id, params ->
      send(test_pid, {:connect, user_id, params})
      {:ok, params["name"]}
    end
  end

  # `name: nil` keeps the sweep unregistered, so it never collides with the copy the
  # application tree runs.
  defp start_resumer(connect, opts \\ []) do
    opts = Keyword.merge([name: nil, stagger_ms: 0], opts)
    opts = if connect, do: Keyword.put(opts, :connect, connect), else: opts
    start_supervised!({Resumer, opts})
  end

  # `restart: :transient` only makes the sweep one-shot if it really exits `:normal`; a dead
  # pid monitored after the fact reports `:noproc`, which is the same outcome observed later.
  defp assert_stopped_normally(pid) do
    ref = Process.monitor(pid)
    assert_receive {:DOWN, ^ref, :process, ^pid, reason}, 2_000
    assert reason in [:normal, :noproc]
  end

  defp tunnel(overrides) do
    Map.merge(
      %{
        "mode" => "local",
        "sourcePort" => 8080,
        "endpointHost" => "127.0.0.1",
        "endpointPort" => 80,
        "bindHost" => "127.0.0.1",
        "maxRetries" => 3,
        "retryInterval" => 10
      },
      overrides
    )
  end

  defp create_host(user, tunnels, overrides \\ %{}) do
    attrs =
      %{
        name: "web-1",
        ip: "10.0.0.5",
        port: 22,
        username: "root",
        authType: "password",
        password: "s3cr3t",
        connectionType: "ssh",
        enableTunnel: true
      }
      |> Map.merge(if(tunnels, do: %{tunnelConnections: Jason.encode!(tunnels)}, else: %{}))
      |> Map.merge(overrides)

    Hosts.create_host(user.id, attrs)
  end
end
