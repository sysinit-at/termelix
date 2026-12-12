defmodule Termelix.Terminal.NdjsonRecorderTest do
  @moduledoc """
  The NDJSON + offset-index container. Two properties matter most: it is genuinely encrypted at
  rest (like the asciicast writer), and its sidecar index describes real record boundaries a
  byte-range seek can trust. The base64 payload also makes it binary-safe — the exact regression
  the asciicast writer's `Jason.encode!` over raw bytes cannot survive.
  """
  use Termelix.DataCase, async: false

  alias Termelix.Crypto.StreamEnvelope
  alias Termelix.{Accounts, Hosts, SessionRecordings}
  alias Termelix.Terminal.{NdjsonRecorder, RecordingPruner, RecordingReader}

  @key :crypto.strong_rand_bytes(32)
  # A cleanly-closed data.ndjson ends with the 28-byte StreamEnvelope trailer.
  @trailer_bytes 28

  setup do
    {:ok, user, _} = Accounts.register_user("nrec-#{unique()}", "password-123-abc")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "nrec-host",
        ip: "127.0.0.1",
        port: 22,
        username: "t",
        authType: "password",
        password: "s"
      })

    dir = Path.join(System.tmp_dir!(), "termelix_nrec_#{unique()}")
    on_exit(fn -> File.rm_rf(dir) end)

    %{user: user, host: host, dir: dir}
  end

  defp unique, do: System.unique_integer([:positive])

  defp opts(ctx, overrides \\ %{}) do
    Map.merge(
      %{
        session_id: "sess-#{unique()}",
        user_id: ctx.user.id,
        host_id: ctx.host.id,
        host_name: ctx.host.name,
        key: @key,
        cols: 80,
        rows: 24,
        dir: ctx.dir
      },
      overrides
    )
  end

  defp rec_dir(ctx, session_id),
    do: NdjsonRecorder.session_directory(ctx.dir, ctx.user.id, session_id)

  defp data_bytes(dir), do: File.read!(Path.join(dir, "data.ndjson"))
  defp index_bytes(dir), do: File.read!(Path.join(dir, "index.ndjson"))

  # Decrypt a whole file (cleanly closed or not) and parse its NDJSON lines.
  defp records(bytes) do
    plain =
      case StreamEnvelope.open(bytes, @key) do
        {:ok, p} -> p
        {:ok, p, :unterminated} -> p
      end

    plain |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)
  end

  defp outputs(records),
    do: for(%{"type" => "data", "d" => d} <- records, into: "", do: Base.decode64!(d))

  describe "the container" do
    test "round-trips header + data + resize; payloads are base64; gen is 1", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "hello ")
      NdjsonRecorder.resize(rec, 120, 40)
      NdjsonRecorder.record(rec, "world\r\n")
      :ok = NdjsonRecorder.stop(rec)

      dir = rec_dir(ctx, o.session_id)
      [header | events] = records(data_bytes(dir))

      assert header["type"] == "header"
      assert header["gen"] == 1
      assert header["width"] == 80
      assert header["height"] == 24

      assert outputs(events) == "hello world\r\n"
      assert Enum.any?(events, &match?(%{"type" => "resize", "cols" => 120, "rows" => 40}, &1))
    end

    test "is encrypted at rest — neither the secret nor its base64 is in the raw file", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "hunter2-super-secret")
      :ok = NdjsonRecorder.stop(rec)

      raw = data_bytes(rec_dir(ctx, o.session_id))

      refute raw =~ "hunter2-super-secret"
      refute raw =~ Base.encode64("hunter2-super-secret")
      assert {:error, _} = StreamEnvelope.open(raw, :crypto.strong_rand_bytes(32))

      {:ok, plain} = StreamEnvelope.open(raw, @key)
      # The base64 of the secret IS in the decrypted stream — that is the payload encoding.
      assert plain =~ Base.encode64("hunter2-super-secret")
    end

    test "records arbitrary bytes (invalid UTF-8) without crashing, exact round-trip", ctx do
      # The asciicast writer's `Jason.encode!` over raw bytes raises on exactly this input; the
      # base64 payload is why the NDJSON writer does not. This is that regression guard.
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      invalid = <<0xFF, 0xFE, 0x00, 0x80, 0x81>> <> "text" <> <<0xC0>>
      NdjsonRecorder.record(rec, invalid)
      :ok = NdjsonRecorder.stop(rec)

      [_header | events] = records(data_bytes(rec_dir(ctx, o.session_id)))
      assert outputs(events) == invalid
    end

    test "a huge paint is split into bounded records", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, :binary.copy("x", 200 * 1024))
      :ok = NdjsonRecorder.stop(rec)

      [_header | events] = records(data_bytes(rec_dir(ctx, o.session_id)))
      datas = for %{"type" => "data"} = e <- events, do: e
      assert length(datas) >= 4
      assert outputs(events) == :binary.copy("x", 200 * 1024)
    end

    test "drops output past the queue watermark instead of growing without bound", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      _ = :sys.get_state(rec)
      :ok = :sys.suspend(rec)

      results = for _ <- 1..1_100, do: NdjsonRecorder.record(rec, "x")

      :ok = :sys.resume(rec)

      cast = Enum.count(results, &(&1 == :ok))
      dropped = Enum.count(results, &(&1 == :dropped))

      assert cast <= 1_000
      assert dropped >= 100
      assert cast + dropped == 1_100

      :ok = NdjsonRecorder.stop(rec)
    end
  end

  describe "the index" do
    test "carries one entry per resize + an end; offsets and counters strictly increase", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "aaa")
      NdjsonRecorder.resize(rec, 100, 30)
      NdjsonRecorder.record(rec, "bbb")
      NdjsonRecorder.resize(rec, 90, 20)
      NdjsonRecorder.record(rec, "ccc")
      :ok = NdjsonRecorder.stop(rec)

      dir = rec_dir(ctx, o.session_id)
      [ih | rest] = records(index_bytes(dir))

      assert ih["type"] == "header"
      assert ih["gen"] == 1
      assert ih["of"] == o.session_id

      resizes = Enum.filter(rest, &(&1["type"] == "resize"))
      assert length(resizes) == 2

      end_entry = List.last(rest)
      assert end_entry["type"] == "end"

      seekable = resizes ++ [end_entry]
      offs = Enum.map(seekable, & &1["off"])
      cnts = Enum.map(seekable, & &1["cnt"])
      assert offs == Enum.sort(offs) and Enum.uniq(offs) == offs
      assert cnts == Enum.sort(cnts) and Enum.uniq(cnts) == cnts

      # end.off is the data.ndjson content size (the file minus its trailer); end.cnt is the
      # total records written (header line + every data/resize record).
      assert end_entry["off"] == byte_size(data_bytes(dir)) - @trailer_bytes
      assert end_entry["cnt"] == length(records(data_bytes(dir)))
    end

    test "every index offset is a real record boundary; off±1 is not", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "one")
      NdjsonRecorder.resize(rec, 111, 41)
      NdjsonRecorder.record(rec, "two")
      :ok = NdjsonRecorder.stop(rec)

      dir = rec_dir(ctx, o.session_id)
      data = data_bytes(dir)
      <<_magic::binary-size(8), _v, salt::binary-size(16), _::binary>> = data

      seekable = for e <- records(index_bytes(dir)), e["type"] in ["resize", "end"], do: e
      assert seekable != []

      for %{"off" => off, "cnt" => cnt} <- seekable do
        range = binary_part(data, off, byte_size(data) - off)

        assert match?({:ok, _}, StreamEnvelope.open_from(range, @key, salt, cnt)),
               "offset #{off} should be a record boundary"

        # A clean {:ok, _} (complete, trailer verified) is only reachable from a real boundary;
        # off±1 misaligns the framing and cannot produce one.
        lo = binary_part(data, off - 1, byte_size(data) - (off - 1))
        hi = binary_part(data, off + 1, byte_size(data) - (off + 1))
        refute match?({:ok, _}, StreamEnvelope.open_from(lo, @key, salt, cnt))
        refute match?({:ok, _}, StreamEnvelope.open_from(hi, @key, salt, cnt))
      end
    end
  end

  describe "seek" do
    test "replays from the last resize anchor; the byte tail equals a full replay's tail", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "before-resize")
      NdjsonRecorder.resize(rec, 100, 30)
      NdjsonRecorder.record(rec, "after-one")
      NdjsonRecorder.record(rec, "after-two")
      :ok = NdjsonRecorder.stop(rec)

      dir = rec_dir(ctx, o.session_id)
      resize = Enum.find(records(index_bytes(dir)), &(&1["type"] == "resize"))

      tail =
        case RecordingReader.seek(dir, @key, resize["t"] + 0.001) do
          {:ok, bytes} -> bytes
          {:ok, bytes, :unterminated} -> bytes
        end

      seek_records = tail |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)

      # Naive full replay: decrypt everything, drop the records before the anchor's counter.
      naive = records(data_bytes(dir)) |> Enum.drop(resize["cnt"])

      assert outputs(seek_records) == outputs(naive)
      assert outputs(seek_records) == "after-one" <> "after-two"
      refute outputs(seek_records) =~ "before-resize"
    end
  end

  describe "a session that dies badly" do
    test "leaves both files readable as :unterminated, with a row from the start", ctx do
      o = opts(ctx)
      {:ok, rec} = NdjsonRecorder.start_link(o)
      NdjsonRecorder.record(rec, "work-that-happened\r\n")
      # Force the cast through so this tests an interrupted CLOSE, not a lost message.
      :sys.get_state(rec)

      assert length(SessionRecordings.list_for_user_with_host(ctx.user.id)) == 1

      Process.unlink(rec)
      ref = Process.monitor(rec)
      Process.exit(rec, :kill)
      assert_receive {:DOWN, ^ref, :process, ^rec, _}, 5000

      dir = rec_dir(ctx, o.session_id)
      assert {:ok, data_plain, :unterminated} = StreamEnvelope.open(data_bytes(dir), @key)
      assert {:ok, _index_plain, :unterminated} = StreamEnvelope.open(index_bytes(dir), @key)
      assert data_plain =~ Base.encode64("work-that-happened\r\n")

      # The reader still transcodes what survived, and the row is present from the start.
      assert {:ok, records} = RecordingReader.verify_data(dir, @key)

      {:ok, out, _count} =
        RecordingReader.reduce_data(dir, @key, :asciicast, "", &{:cont, &2 <> &1}, records)

      assert out =~ "work-that-happened"
      assert length(SessionRecordings.list_for_user_with_host(ctx.user.id)) == 1
    end
  end

  describe "the pruner" do
    test "removes an expired NDJSON recording's whole directory", ctx do
      session_dir = Path.join([ctx.dir, "recordings", ctx.user.id, "sess-old"])
      File.mkdir_p!(session_dir)
      File.write!(Path.join(session_dir, "data.ndjson"), "x")
      File.write!(Path.join(session_dir, "index.ndjson"), "y")

      old =
        SessionRecordings.create(%{
          userId: ctx.user.id,
          hostId: ctx.host.id,
          startedAt: DateTime.utc_now() |> DateTime.add(-40 * 86_400) |> DateTime.to_iso8601(),
          recordingPath: session_dir,
          format: "ndjson-index-enc"
        })

      assert old
      assert RecordingPruner.sweep(retention_days: 30, data_dir: ctx.dir) == 1

      refute File.exists?(session_dir)
      assert SessionRecordings.list_for_user_with_host(ctx.user.id) == []
    end
  end
end
