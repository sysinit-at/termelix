defmodule TermelixWeb.SessionRecordingControllerTest do
  @moduledoc """
  HTTP tests for the `/session_logs` surface: listing (host-joined, `sizeBytes` stamped),
  single-row metadata, ownership-enforced fetch/delete, the content 404 ladder (capture is
  deferred so no file exists) plus the content-type fallthrough for an unknown format, and the
  admin-gated retention setting. Requires the returned routes wired into an authenticated
  `/session_logs` scope.

  `alice` is admin (first user); `bob` is a non-admin who owns a host and a recording.
  """
  use TermelixWeb.ConnCase

  alias Termelix.Crypto.{StreamEnvelope, UserKeyManager}
  alias Termelix.Schema.SessionRecording
  alias Termelix.Terminal.NdjsonRecorder
  alias Termelix.{Accounts, Repo, Settings}

  @password "correct horse battery staple"

  setup do
    {alice_token, _alice} = register_and_login("alice", @password)
    {bob_token, bob} = register_and_login("bob", "another good long passphrase")
    host_id = create_host(bob_token)
    rec = insert_recording(host_id, bob.id)

    %{alice_token: alice_token, bob_token: bob_token, bob: bob, host_id: host_id, rec: rec}
  end

  describe "GET /session_logs" do
    test "lists the user's recordings joined to the host, sizeBytes stamped", ctx do
      body = authed(ctx.bob_token) |> get("/session_logs/") |> json_response(200)

      assert [log] = body["logs"]
      assert log["id"] == ctx.rec.id
      assert log["hostId"] == ctx.host_id
      assert log["hostName"] == "web-1"
      assert log["hostIp"] == "10.0.0.5"
      assert log["protocol"] == "ssh"
      assert log["format"] == "text"
      # No recording file on disk (capture deferred) → null.
      assert log["sizeBytes"] == nil
    end

    test "does not leak another user's recordings", ctx do
      body = authed(ctx.alice_token) |> get("/session_logs/") |> json_response(200)
      assert body["logs"] == []
    end
  end

  describe "GET /session_logs/:id" do
    test "returns a single recording's metadata for the owner", ctx do
      body = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}") |> json_response(200)

      assert body["log"]["id"] == ctx.rec.id
      assert body["log"]["userId"] == ctx.bob.id
      assert body["log"]["hostId"] == ctx.host_id
    end

    test "a non-owner cannot read it (404)", ctx do
      assert %{"error" => "Not found"} =
               authed(ctx.alice_token)
               |> get("/session_logs/#{ctx.rec.id}")
               |> json_response(404)
    end

    test "a non-numeric id is 400", ctx do
      assert %{"error" => "Invalid id"} =
               authed(ctx.bob_token) |> get("/session_logs/abc") |> json_response(400)
    end
  end

  describe "GET /session_logs/:id/content" do
    test "is 404 when the recording has no file (capture deferred)", ctx do
      assert %{"error" => "No recording file"} =
               authed(ctx.bob_token)
               |> get("/session_logs/#{ctx.rec.id}/content")
               |> json_response(404)
    end

    test "a non-owner cannot read content (404)", ctx do
      assert %{"error" => "Not found"} =
               authed(ctx.alice_token)
               |> get("/session_logs/#{ctx.rec.id}/content")
               |> json_response(404)
    end

    # The remote-desktop subsystem is gone, so "guacamole" is no longer a known format; a legacy
    # row carrying it must still serve, falling through to the text/plain default.
    test "a row with the retired \"guacamole\" format serves as text/plain", ctx do
      point_at_file(ctx.rec, "guacamole", "legacy recording bytes")

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")

      assert response(resp, 200) == "legacy recording bytes"
      assert ["text/plain" <> _] = get_resp_header(resp, "content-type")
    end

    # BUG FIX (see docs/BUG_REFERENCE.md): the content route used to ship the RAW SEALED
    # StreamEnvelope bytes labelled `application/x-asciicast` — ciphertext no player can read,
    # so playback of every real recording was broken. It now decrypts under the owner's DEK.
    # This test previously asserted the ciphertext-passthrough behaviour and is corrected to
    # assert the decrypted asciicast comes back.
    test "an encrypted asciicast recording is decrypted on serve for its owner", ctx do
      dek = UserKeyManager.get_user_dek(ctx.bob.id)
      header = Jason.encode!(%{version: 2, width: 80, height: 24})
      event = Jason.encode!([0.1, "o", "echo hi\r\n"])
      sealed = seal_stream(dek, [header, event])

      point_at_file(ctx.rec, "asciicast-v2-enc", sealed, "recordings", ".cast")

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")

      body = response(resp, 200)
      assert ["application/x-asciicast" <> _] = get_resp_header(resp, "content-type")
      # The decrypted asciicast, not the sealed bytes.
      assert body == header <> "\n" <> event <> "\n"
      refute body == sealed
    end

    # It read the whole file and decrypted it into a second whole copy, per request, so one long
    # recording cost twice its size in memory for every viewer. It is now verified record by
    # record, then streamed in chunks.
    test "an encrypted asciicast recording is streamed, not read whole", ctx do
      dek = UserKeyManager.get_user_dek(ctx.bob.id)
      header = Jason.encode!(%{version: 2, width: 80, height: 24})
      events = for n <- 1..300, do: Jason.encode!([n * 0.01, "o", String.duplicate("x", 4_000)])

      point_at_file(
        ctx.rec,
        "asciicast-v2-enc",
        seal_stream(dek, [header | events]),
        "recordings",
        ".cast"
      )

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")

      assert resp.state == :chunked
      assert response(resp, 200) == Enum.map_join([header | events], &(&1 <> "\n"))
      assert ["application/x-asciicast" <> _] = get_resp_header(resp, "content-type")
    end

    test "a damaged encrypted asciicast answers 422 before any byte", ctx do
      dek = UserKeyManager.get_user_dek(ctx.bob.id)
      sealed = seal_stream(dek, [Jason.encode!(%{version: 2}), Jason.encode!([0.1, "o", "hi"])])
      <<head::binary-size(40), byte, tail::binary>> = sealed

      point_at_file(
        ctx.rec,
        "asciicast-v2-enc",
        head <> <<Bitwise.bxor(byte, 1)>> <> tail,
        "recordings",
        ".cast"
      )

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")

      assert json_response(resp, 422)["error"] == "Recording could not be decrypted"
      refute resp.state == :chunked
    end

    test "an encrypted asciicast without a trailer (a crashed session) still plays", ctx do
      dek = UserKeyManager.get_user_dek(ctx.bob.id)
      {env_header, writer} = StreamEnvelope.init(dek)
      {record, _writer} = StreamEnvelope.seal(writer, "line\n")
      point_at_file(ctx.rec, "asciicast-v2-enc", env_header <> record, "recordings", ".cast")

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")
      assert response(resp, 200) == "line\n"
    end

    # The NDJSON container is transcoded to asciicast v2 and streamed on serve.
    test "an NDJSON recording is decrypted and transcoded to asciicast for its owner", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content")

      assert resp.state == :chunked
      body = response(resp, 200)
      assert ["application/x-asciicast" <> _] = get_resp_header(resp, "content-type")

      [header | events] = body |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)
      assert header["version"] == 2
      out = for [_t, "o", d] <- events, into: "", do: d
      assert out =~ "echo hi"
      assert Enum.any?(events, &match?([_t, "r", "100x30"], &1))
    end

    test "?format=ndjson returns the decrypted raw event stream for its owner", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)

      resp = authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/content?format=ndjson")

      # Streamed record by record, like the asciicast routes; it was read and sent whole.
      assert resp.state == :chunked
      body = response(resp, 200)
      assert ["application/x-ndjson" <> _] = get_resp_header(resp, "content-type")

      [header | _] = body |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)
      assert header["type"] == "header"
      assert header["gen"] == 1
    end

    test "a locked owner DEK yields a clear error, never ciphertext (423)", ctx do
      {carol_token, carol} = register_and_login("carol-#{unique()}", @password)
      dir = write_ndjson_recording(carol.id, ctx.host_id)

      rec =
        Repo.insert!(%SessionRecording{
          hostId: ctx.host_id,
          userId: carol.id,
          startedAt: "2026-07-20T10:00:00.000Z",
          protocol: "ssh",
          format: "ndjson-index-enc",
          recordingPath: dir
        })

      # Lock: drop the wrapped DEK and clear the cache, so try_get_user_dek/1 returns nil.
      Settings.delete("user_dek_v3_#{carol.id}")
      UserKeyManager.invalidate(carol.id)

      resp = authed(carol_token) |> get("/session_logs/#{rec.id}/content")

      assert %{"error" => message} = json_response(resp, 423)
      assert message =~ "owner's key is unavailable"
    end

    test "a path outside every recording root is still refused (403)", ctx do
      outside =
        Path.join(System.tmp_dir!(), "not-recordings-#{System.unique_integer([:positive])}")

      File.mkdir_p!(outside)
      path = Path.join(outside, "rec.log")
      File.write!(path, "x")
      on_exit(fn -> File.rm_rf!(outside) end)

      ctx.rec |> Ecto.Changeset.change(%{recordingPath: path}) |> Repo.update!()

      assert %{"error" => "Forbidden"} =
               authed(ctx.bob_token)
               |> get("/session_logs/#{ctx.rec.id}/content")
               |> json_response(403)
    end
  end

  describe "GET /session_logs/:id/index" do
    test "returns the decrypted index for the owner", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)

      body =
        authed(ctx.bob_token) |> get("/session_logs/#{ctx.rec.id}/index") |> json_response(200)

      assert [header | rest] = body["index"]
      assert header["type"] == "header"
      assert Enum.any?(rest, &(&1["type"] == "resize"))
      assert List.last(rest)["type"] == "end"
    end

    test "a non-owner (admin included) cannot read the index (404, never ciphertext)", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)

      assert %{"error" => "Not found"} =
               authed(ctx.alice_token)
               |> get("/session_logs/#{ctx.rec.id}/index")
               |> json_response(404)
    end

    test "an asciicast row has no index (404)", ctx do
      point_at_file(ctx.rec, "asciicast-v2-enc", "x", "recordings", ".cast")

      assert %{"error" => "No index for this recording"} =
               authed(ctx.bob_token)
               |> get("/session_logs/#{ctx.rec.id}/index")
               |> json_response(404)
    end
  end

  describe "cross-user content access" do
    # alice is the admin (first user). An admin fetching another user's recording content is
    # ownership-scoped away with a 404 before any file is read — it never yields ciphertext.
    test "an admin cannot read another user's NDJSON content (404)", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)

      assert %{"error" => "Not found"} =
               authed(ctx.alice_token)
               |> get("/session_logs/#{ctx.rec.id}/content")
               |> json_response(404)
    end
  end

  describe "DELETE /session_logs/:id" do
    test "the owner deletes their recording", ctx do
      assert %{"success" => true} =
               authed(ctx.bob_token)
               |> delete("/session_logs/#{ctx.rec.id}")
               |> json_response(200)

      assert Repo.get(SessionRecording, ctx.rec.id) == nil
    end

    test "deleting also unlinks the file, so no ciphertext is orphaned on the volume", ctx do
      path = point_at_file(ctx.rec, "asciicast-v2-enc", "sealed bytes", "recordings")
      assert File.exists?(path)

      assert %{"success" => true} =
               authed(ctx.bob_token)
               |> delete("/session_logs/#{ctx.rec.id}")
               |> json_response(200)

      refute File.exists?(path)
    end

    test "deleting an NDJSON recording removes its whole directory", ctx do
      dir = write_ndjson_recording(ctx.bob.id, ctx.host_id)
      point_at_dir(ctx.rec, dir)
      assert File.dir?(dir)

      assert %{"success" => true} =
               authed(ctx.bob_token)
               |> delete("/session_logs/#{ctx.rec.id}")
               |> json_response(200)

      refute File.exists?(dir)
    end

    test "a non-owner cannot delete it (404, row survives)", ctx do
      assert %{"error" => "Not found"} =
               authed(ctx.alice_token)
               |> delete("/session_logs/#{ctx.rec.id}")
               |> json_response(404)

      assert Repo.get(SessionRecording, ctx.rec.id) != nil
    end
  end

  describe "GET/PUT /session_logs/retention (admin)" do
    test "admin reads the default retention", ctx do
      assert %{"retentionDays" => 30} =
               authed(ctx.alice_token) |> get("/session_logs/retention") |> json_response(200)
    end

    test "admin updates retention and reads it back", ctx do
      assert %{"retentionDays" => 45} =
               authed(ctx.alice_token)
               |> put_json("/session_logs/retention", %{retentionDays: 45})
               |> json_response(200)

      assert %{"retentionDays" => 45} =
               authed(ctx.alice_token) |> get("/session_logs/retention") |> json_response(200)
    end

    test "out-of-range retention is rejected", ctx do
      assert %{"error" => "Retention must be between 1 and 3650 days"} =
               authed(ctx.alice_token)
               |> put_json("/session_logs/retention", %{retentionDays: 5000})
               |> json_response(400)
    end

    test "a non-admin cannot read or set retention", ctx do
      assert %{"error" => "Admin access required"} =
               authed(ctx.bob_token) |> get("/session_logs/retention") |> json_response(403)

      assert %{"error" => "Admin access required"} =
               authed(ctx.bob_token)
               |> put_json("/session_logs/retention", %{retentionDays: 45})
               |> json_response(403)
    end
  end

  # --- helpers ---------------------------------------------------------------

  defp register_and_login(username, password) do
    conn = build_conn()
    conn |> post("/users/create", %{username: username, password: password}) |> json_response(200)
    login = post(conn, "/users/login", %{username: username, password: password})
    %{"jwt" => %{value: token}} = login.resp_cookies
    {token, Accounts.get_user_by_username(username)}
  end

  defp authed(token), do: build_conn() |> put_req_header("authorization", "Bearer #{token}")

  defp put_json(conn, path, payload) do
    conn
    |> put_req_header("content-type", "application/json")
    |> put(path, Jason.encode!(payload))
  end

  defp create_host(token) do
    %{"id" => id} =
      authed(token)
      |> put_req_header("content-type", "application/json")
      |> post(
        "/host/db/host",
        Jason.encode!(%{
          name: "web-1",
          ip: "10.0.0.5",
          port: 22,
          username: "root",
          authType: "password",
          password: "s3cr3t"
        })
      )
      |> json_response(200)

    id
  end

  # Writes a recording file under the resolved data dir (the same chain the controller's
  # allowlist uses: app env, then DATA_DIR) so the content route accepts it, and points
  # the row at it with the given format. Returns the path for existence assertions.
  defp point_at_file(rec, format, body, subdir \\ "session_logs", ext \\ ".log") do
    data_dir =
      Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "./db/data"

    dir = Path.join(data_dir, subdir)
    File.mkdir_p!(dir)
    path = Path.join(dir, "rec-#{rec.id}-#{System.unique_integer([:positive])}#{ext}")
    File.write!(path, body)

    on_exit(fn -> File.rm(path) end)

    rec |> Ecto.Changeset.change(%{recordingPath: path, format: format}) |> Repo.update!()
    path
  end

  defp unique, do: System.unique_integer([:positive])

  # Seal `lines` (JSON strings) into one StreamEnvelope stream, one line per record — the exact
  # on-disk shape `Termelix.Terminal.Recorder` produces for an asciicast recording.
  defp seal_stream(dek, lines) do
    {header, writer} = StreamEnvelope.init(dek)
    {records, writer} = Enum.map_reduce(lines, writer, &StreamEnvelope.seal(&2, &1 <> "\n"))
    IO.iodata_to_binary([header | records] ++ [StreamEnvelope.finish(writer)])
  end

  # Produce a real NDJSON recording under the resolved data dir, sealed with the user's own DEK
  # (what the content route resolves on serve). Returns the recording directory.
  defp write_ndjson_recording(user_id, host_id) do
    dek = UserKeyManager.get_user_dek(user_id)

    data_dir =
      Application.get_env(:termelix, :data_dir) || System.get_env("DATA_DIR") || "./db/data"

    session_id = "sess-#{unique()}"

    {:ok, rec} =
      NdjsonRecorder.start_link(%{
        session_id: session_id,
        user_id: user_id,
        host_id: host_id,
        host_name: "web-1",
        key: dek,
        cols: 80,
        rows: 24,
        dir: data_dir
      })

    NdjsonRecorder.record(rec, "echo hi\r\n")
    NdjsonRecorder.resize(rec, 100, 30)
    NdjsonRecorder.record(rec, "hi\r\n")
    :ok = NdjsonRecorder.stop(rec)

    dir = NdjsonRecorder.session_directory(data_dir, user_id, session_id)
    on_exit(fn -> File.rm_rf(dir) end)
    dir
  end

  defp point_at_dir(rec, dir) do
    rec
    |> Ecto.Changeset.change(%{recordingPath: dir, format: "ndjson-index-enc"})
    |> Repo.update!()
  end

  defp insert_recording(host_id, user_id) do
    Repo.insert!(%SessionRecording{
      hostId: host_id,
      userId: user_id,
      startedAt: "2026-07-20T10:00:00.000Z",
      endedAt: "2026-07-20T10:05:00.000Z",
      duration: 300,
      protocol: "ssh",
      format: "text"
    })
  end
end
