defmodule TermelixWeb.ConnectPolicyDoorsTest do
  @moduledoc """
  The HTTP doors of the human connect policy: the file-manager `connect` and its data calls, and
  the tunnel `connect`. Each is gated at open, reads and status are not, the kill switch off
  leaves everything as it was, and the tunnel context `Resumer` uses at boot is never gated.

  No SSH daemon: the host points at a closed loopback port, so a call that passes the gate fails
  at the dial (500) or at a deterministic validation (400). Either proves the gate let it through.
  """
  use TermelixWeb.ConnCase

  alias Termelix.{Accounts, FileManagerSessions, Hosts, Settings, StepUp, Tunnels}

  @password "correct horse battery staple"

  setup do
    StepUp.reset_all()
    {token, user} = register_and_login("door-#{System.unique_integer([:positive])}")
    {:ok, guarded} = create_host(user.id, "guarded", true)
    {:ok, open} = create_host(user.id, "open", false)

    # `FileManagerSessions` is node-lived ETS keyed by `sessionId`, which is the host id, and host
    # ids repeat across tests because the sandbox rollback also rolls back SQLite's sequence. A
    # successful connect in an earlier test left an entry owned by ANOTHER user under one of
    # these ids, and `status` then answered 403 "Session access denied" (seen once, seed 525732).
    Enum.each([guarded, open], &FileManagerSessions.remove(to_string(&1.id)))
    {:ok, %{claims: %{"sessionId" => sid}}} = Accounts.verify_token(token)
    %{token: token, user: user, guarded: guarded, open: open, sid: sid}
  end

  defp on!, do: Settings.put_value("human_step_up_enabled", "true")

  describe "file manager" do
    test "connect on a guarded host answers 403 step_up_required with connection logs", ctx do
      on!()

      body = fm_connect(ctx.token, ctx.guarded.id) |> json_response(403)

      assert body["error"] == "step_up_required"
      assert body["hostId"] == ctx.guarded.id
      assert body["method"] == "password"
      assert is_list(body["connectionLogs"])
    end

    test "with a grace, connect passes the gate (and fails at the closed port)", ctx do
      on!()
      StepUp.grant(ctx.user.id, ctx.sid, ctx.guarded.id, 60_000)

      body = fm_connect(ctx.token, ctx.guarded.id) |> json_response(500)
      assert body["error"] =~ "SSH connection failed"
    end

    test "a data call without connect is gated on a guarded host", ctx do
      on!()

      body =
        authed(ctx.token)
        |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{ctx.guarded.id}&path=/")
        |> json_response(403)

      assert body["error"] == "step_up_required"
    end

    # `resolvePath` logs in over SFTP and tells whether a path exists. The SPA calls it after
    # `connect`, so it rides on the open marker like every other data call.
    test "resolvePath without connect is gated on a guarded host", ctx do
      on!()

      body =
        authed(ctx.token)
        |> get("/ssh/file_manager/ssh/resolvePath?sessionId=#{ctx.guarded.id}&path=/etc/shadow")
        |> json_response(403)

      assert body["error"] == "step_up_required"
    end

    test "a sessionId that is not a scalar is a 400, not a crash", ctx do
      on!()

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/listFiles?sessionId[a]=1&path=/")
      |> json_response(400)
    end

    # The `:upload` pipeline parsed the whole multipart body, writing the file to a temp file,
    # before the controller's policy plug ran. Now the check runs before the file part: nothing is
    # parsed or written, and the rest of the body is read and discarded so the client still gets
    # the 403 (see `upload_refusal_socket_test.exs` for why the drain matters).
    test "a refused upload is answered before its file part is parsed", ctx do
      on!()
      conn = post_upload(ctx.token, ctx.guarded.id, 8_000_000)

      assert json_response(conn, 403)["error"] == "step_up_required"
      refute Map.has_key?(conn.params, "file")
      assert conn.params["sessionId"] == to_string(ctx.guarded.id)
      # Drained, not kept: the adapter has nothing left for Bandit to give up on.
      {Plug.Adapters.Test.Conn, %{req_body: unread}} = conn.adapter
      assert unread == ""
    end

    test "an allowed upload is still parsed in full and reaches the controller", ctx do
      on!()
      StepUp.grant(ctx.user.id, ctx.sid, ctx.guarded.id, 60_000)
      conn = post_upload(ctx.token, ctx.guarded.id, 2_000_000)

      # Past the gate the closed port fails the SFTP dial; the body was read to the end.
      refute conn.status in [403, 413]
      {Plug.Adapters.Test.Conn, %{req_body: unread}} = conn.adapter
      assert unread == ""
      assert %Plug.Upload{filename: "big.bin"} = conn.params["file"]
      assert conn.params["path"] == "/tmp"
    end

    test "a data call with a grace writes the open marker and later calls ride on it", ctx do
      on!()
      StepUp.grant(ctx.user.id, ctx.sid, ctx.guarded.id, 60_000)

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{ctx.guarded.id}&path=/")
      |> json_response(500)

      # The grace lapses; the marker keeps the browsing session going, so reads never re-prompt.
      :ets.match_delete(:termelix_step_up, {{:grace, :_, :_, :_}, :_})
      assert StepUp.touch_open(ctx.user.id, ctx.sid, ctx.guarded.id)

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/readFile?sessionId=#{ctx.guarded.id}&path=/etc/hosts")
      |> json_response(500)
    end

    test "another auth session's marker does not open data calls", ctx do
      on!()
      StepUp.mark_open(ctx.user.id, "other-device", ctx.guarded.id)

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{ctx.guarded.id}&path=/")
      |> json_response(403)
    end

    test "status and keepalive are never gated", ctx do
      on!()

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/status?sessionId=#{ctx.guarded.id}")
      |> json_response(200)

      authed(ctx.token)
      |> post_json("/ssh/file_manager/ssh/keepalive", %{sessionId: to_string(ctx.guarded.id)})
      |> json_response(400)
    end

    test "an unguarded host and the kill switch off pass straight through", ctx do
      on!()
      fm_connect(ctx.token, ctx.open.id) |> json_response(500)

      Settings.put_value("human_step_up_enabled", "false")
      fm_connect(ctx.token, ctx.guarded.id) |> json_response(500)

      authed(ctx.token)
      |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{ctx.guarded.id}&path=/")
      |> json_response(500)
    end
  end

  describe "tunnel" do
    test "connect on a guarded source host answers 403 step_up_required", ctx do
      on!()

      body =
        authed(ctx.token)
        |> post_json("/ssh/tunnel/connect", tunnel_params(ctx.guarded.id))
        |> json_response(403)

      assert body == %{
               "error" => "step_up_required",
               "hostId" => ctx.guarded.id,
               "method" => "password"
             }
    end

    test "with a grace the request reaches the tunnel context", ctx do
      on!()
      StepUp.grant(ctx.user.id, ctx.sid, ctx.guarded.id, 60_000)

      # A non-loopback bind is refused by `Tunnels.connect/3` itself: proof the gate let it by,
      # without starting a tunnel process.
      body =
        authed(ctx.token)
        |> post_json("/ssh/tunnel/connect", tunnel_params(ctx.guarded.id))
        |> json_response(400)

      assert body["error"] =~ "bindHost"
    end

    test "status is never gated", ctx do
      on!()
      authed(ctx.token) |> get("/ssh/tunnel/status") |> json_response(200)
    end

    # The gate read "5 " as no host of the caller and let the request by, and the tunnel
    # context read the same value as host 5 and dialled it. Both now read it the same way.
    test "a source host id with trailing text does not slip past the gate", ctx do
      on!()
      padded = %{tunnel_params(ctx.guarded.id) | sourceHostId: "#{ctx.guarded.id} ", name: "t1"}

      body = authed(ctx.token) |> post_json("/ssh/tunnel/connect", padded) |> json_response(400)
      assert body["error"] == "Invalid tunnel configuration"

      assert {:error, :access_denied} =
               Tunnels.connect(ctx.user.id, stringify(%{padded | bindHost: "127.0.0.1"}))
    end

    test "an endpointHost that is not a string is a 400, not a crash", ctx do
      id = ctx.open.id
      params = %{tunnel_params(id) | endpointHost: %{}, name: "#{id}::0::x::2222::h::22"}

      authed(ctx.token) |> post_json("/ssh/tunnel/connect", params) |> json_response(400)
    end

    # A negative interval made `Process.send_after/3` raise on the first reconnect and the
    # tunnel stopped without a word. Zero made it redial with no pause.
    test "a retry interval that is not positive falls back to the default" do
      assert Tunnels.retry_interval(-1) == 5000
      assert Tunnels.retry_interval(0) == 5000
      assert Tunnels.retry_interval("soon") == 5000
      assert Tunnels.retry_interval(nil) == 5000
      assert Tunnels.retry_interval("250") == 250
      assert Tunnels.retry_interval(10_000) == 10_000
    end

    test "the context Resumer uses at boot is not gated (autostart is exempt)", ctx do
      on!()

      assert {:error, :bind_host_not_allowed} =
               Tunnels.connect(ctx.user.id, tunnel_params(ctx.guarded.id) |> stringify())
    end
  end

  describe "sealed vault" do
    test "every guarded door answers 423 locked instead of a step-up", ctx do
      on!()
      seal_vault!(ctx.user.id)

      body = fm_connect(ctx.token, ctx.guarded.id) |> json_response(423)
      assert body["error"] == "Encrypted data is locked"
      assert is_list(body["connectionLogs"])

      assert %{"error" => "Encrypted data is locked"} =
               authed(ctx.token)
               |> get("/ssh/file_manager/ssh/listFiles?sessionId=#{ctx.guarded.id}&path=/")
               |> json_response(423)

      assert %{"error" => "Encrypted data is locked"} =
               authed(ctx.token)
               |> post_json("/ssh/tunnel/connect", tunnel_params(ctx.guarded.id))
               |> json_response(423)
    end
  end

  test "pooled agent I/O is not gated by the human policy", ctx do
    # `Termelix.SSH.Sftp` is the pooled layer agents and the file manager share. It must answer
    # with the dial's failure, never a step-up, whatever the human policy says.
    on!()
    assert {:error, reason} = Termelix.SSH.Sftp.stat(ctx.guarded.id, ctx.user.id, "/")
    refute match?({:step_up_required, _}, reason)
  end

  # --- helpers ----------------------------------------------------------------

  defp seal_vault!(user_id) do
    Settings.put_value("user_dek_v3_#{user_id}", "sealed")
    Termelix.Crypto.UserKeyManager.invalidate(user_id)
    assert Termelix.Crypto.UserKeyManager.try_get_user_dek(user_id) == nil
  end

  defp fm_connect(token, host_id) do
    authed(token)
    |> post_json("/ssh/file_manager/ssh/connect", %{
      sessionId: to_string(host_id),
      hostId: host_id,
      ip: "127.0.0.1",
      username: "tester",
      port: 22
    })
  end

  defp tunnel_params(host_id) do
    %{
      name: "t-#{host_id}",
      sourceHostId: host_id,
      tunnelIndex: 0,
      sourcePort: 2222,
      endpointHost: "127.0.0.1",
      endpointPort: 22,
      bindHost: "0.0.0.0"
    }
  end

  defp stringify(map), do: Map.new(map, fn {k, v} -> {to_string(k), v} end)

  defp create_host(user_id, name, flag) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: closed_port(),
      username: "tester",
      authType: "password",
      password: "s3cret",
      connectionType: "ssh",
      requireWebApproval: flag
    })
  end

  defp closed_port do
    {:ok, sock} = :gen_tcp.listen(0, reuseaddr: true)
    {:ok, port} = :inet.port(sock)
    :gen_tcp.close(sock)
    port
  end

  defp register_and_login(username) do
    build_conn()
    |> post("/users/create", %{username: username, password: @password})
    |> json_response(200)

    login = post(build_conn(), "/users/login", %{username: username, password: @password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  # The field order all three clients use: sessionId, path, then the file.
  defp post_upload(token, host_id, file_size) do
    boundary = "----termelixPolicyBoundary"

    body =
      IO.iodata_to_binary([
        "--#{boundary}\r\n",
        ~s(Content-Disposition: form-data; name="sessionId"\r\n\r\n),
        "#{host_id}\r\n--#{boundary}\r\n",
        ~s(Content-Disposition: form-data; name="path"\r\n\r\n),
        "/tmp\r\n--#{boundary}\r\n",
        ~s(Content-Disposition: form-data; name="file"; filename="big.bin"\r\n),
        "Content-Type: application/octet-stream\r\n\r\n",
        :binary.copy(<<0>>, file_size),
        "\r\n--#{boundary}--\r\n"
      ])

    authed(token)
    |> put_req_header("content-type", "multipart/form-data; boundary=#{boundary}")
    |> post("/ssh/file_manager/ssh/uploadFileStream", body)
  end

  defp post_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post(path, Jason.encode!(payload))
  end
end
