defmodule TermelixWeb.FileManagerControllerTest do
  @moduledoc """
  What the file manager tells the browser when the node — not the host — is the thing that
  refused.

  `Termelix.SSH.Pool` answers a checkout with `:pool_exhausted` once `ConnSupervisor` sits at its
  `max_children` bound, and that arrived here inside the same `{:connect_failed, _}` envelope a
  rejected password uses. The browser got a 500 reading "SSH connection failed: pool_exhausted":
  a server error, blamed on the host, phrased in an internal atom — three wrong signals from one
  condition that is transient, not anyone's fault, and worth retrying. These tests pin the 503
  and, just as importantly, that a genuine SSH failure is still a 500.

  No SSH daemon is involved: the supervisor refuses before a connection is attempted, which is
  what makes the exhaustion path deterministic to drive.
  """
  use TermelixWeb.ConnCase

  alias Termelix.SSH.Pool

  @password "correct horse battery staple"
  @supervisor Termelix.SSH.ConnSupervisor

  describe "a pool at its bound" do
    setup do
      {token, _user} = register_and_login("fm-pool-#{System.unique_integer([:positive])}")
      host_id = create_host(token, closed_port())
      fill_supervisor(@supervisor)
      %{token: token, host_id: host_id}
    end

    test "connect answers 503, not a 500 blaming the host", %{token: token, host_id: host_id} do
      body =
        authed(token)
        |> post_json("/ssh/file_manager/ssh/connect", %{
          sessionId: to_string(host_id),
          hostId: host_id,
          ip: "127.0.0.1",
          username: "tester",
          port: 22
        })
        |> json_response(503)

      assert body["error"] =~ "Server at SSH capacity"
      assert body["error"] =~ "retry"

      # The connection-log viewer renders the same text, so the two must not drift apart.
      assert Enum.any?(body["connectionLogs"], &(&1["message"] == body["error"]))
    end

    test "an operation refused mid-session is a 503 too", %{token: token, host_id: host_id} do
      # `connect` builds its own message and status; every other action funnels through
      # `respond_error/2`. Both paths have to agree, or the browser sees a 503 on connect and a
      # 500 on the next click for one condition.
      body =
        authed(token)
        |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{host_id}&path=/")
        |> json_response(503)

      assert body["error"] =~ "Server at SSH capacity"
      refute body["error"] =~ "pool_exhausted"
    end

    test "the message avoids the words the SPA swallows", %{token: token, host_id: host_id} do
      # `FileWindow.tsx` replaces any message containing "connection" or "established" with its
      # generic "check your connection to <host>" toast — the exact misdirection this 503 exists
      # to remove. The wording is the only thing preventing it.
      body =
        authed(token)
        |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{host_id}&path=/")
        |> json_response(503)

      lowered = String.downcase(body["error"])
      refute lowered =~ "connection"
      refute lowered =~ "established"
    end
  end

  describe "a pool with room" do
    test "a host that refuses the TCP connect is still a 500" do
      # The other half of the contract: 503 must mean "the node is full", so a real SSH failure
      # has to keep its old status and its old message. This host points at a closed port.
      {token, _user} = register_and_login("fm-real-#{System.unique_integer([:positive])}")
      host_id = create_host(token, closed_port())
      on_exit(&Pool.stop_all/0)

      body =
        authed(token)
        |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{host_id}&path=/")
        |> json_response(500)

      assert body["error"] =~ "SSH connection failed"
      refute body["error"] =~ "capacity"
    end
  end

  # --- helpers ---

  # Fill a DynamicSupervisor to its configured bound with throwaway children. Filling until it
  # refuses (rather than starting exactly `max_children`) keeps this honest when the number in
  # application.ex changes or another test is holding pooled connections.
  defp fill_supervisor(supervisor) do
    spec = %{id: :filler, start: {Agent, :start_link, [fn -> :filler end]}, restart: :temporary}

    pids = start_fillers(supervisor, spec, [])
    on_exit(fn -> Enum.each(pids, &DynamicSupervisor.terminate_child(supervisor, &1)) end)
    pids
  end

  defp start_fillers(supervisor, spec, acc) do
    case DynamicSupervisor.start_child(supervisor, spec) do
      {:ok, pid} -> start_fillers(supervisor, spec, [pid | acc])
      {:error, :max_children} -> acc
    end
  end

  # A loopback port that is (almost certainly) closed right now, so a dial fails fast.
  defp closed_port do
    {:ok, sock} = :gen_tcp.listen(0, reuseaddr: true)
    {:ok, port} = :inet.port(sock)
    :gen_tcp.close(sock)
    port
  end

  defp create_host(token, port) do
    %{"id" => id} =
      authed(token)
      |> post_json("/host/db/host", %{
        name: "fm-host",
        ip: "127.0.0.1",
        port: port,
        username: "tester",
        authType: "password",
        password: "s3cr3t"
      })
      |> json_response(200)

    id
  end

  defp register_and_login(username) do
    conn = build_conn()

    conn
    |> post("/users/create", %{username: username, password: @password})
    |> json_response(200)

    login = post(conn, "/users/login", %{username: username, password: @password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Termelix.Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end
end
