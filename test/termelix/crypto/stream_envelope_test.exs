defmodule Termelix.Crypto.StreamEnvelopeTest do
  @moduledoc """
  The format exists so a transcript can be written a chunk at a time and still be tamper-
  evident as a whole. These tests are mostly about the second half: every edit an attacker (or
  a corrupt disk) can make to a file of independently-encrypted records must be detected.

  A per-record MAC alone gives an attacker a cut-and-paste primitive — reorder, duplicate,
  drop, splice from another file — because a record that authenticates only itself says nothing
  about where it belongs. That is why the counter is in the AAD, and why there is a trailer.
  """
  use ExUnit.Case, async: true

  alias Termelix.Crypto.StreamEnvelope, as: Env

  @key :crypto.strong_rand_bytes(32)

  defp write(chunks, key \\ @key) do
    {header, writer} = Env.init(key)

    {records, writer} =
      Enum.reduce(chunks, {[], writer}, fn chunk, {acc, w} ->
        {record, w} = Env.seal(w, chunk)
        {[record | acc], w}
      end)

    {IO.iodata_to_binary([header | Enum.reverse(records)]), writer}
  end

  defp sealed(chunks, key \\ @key) do
    {bytes, writer} = write(chunks, key)
    bytes <> Env.finish(writer)
  end

  describe "round trip" do
    test "chunks come back as one stream, in order" do
      assert {:ok, "onetwothree"} = Env.open(sealed(["one", "two", "three"]), @key)
    end

    test "an empty stream is valid" do
      assert {:ok, ""} = Env.open(sealed([]), @key)
    end

    test "binary chunks, including empty ones and NULs" do
      chunks = [<<0, 1, 2>>, "", :binary.copy(<<0xFF>>, 100_000), <<0>>]
      assert {:ok, joined} = Env.open(sealed(chunks), @key)
      assert joined == IO.iodata_to_binary(chunks)
    end

    test "the ciphertext does not contain the plaintext" do
      secret = "hunter2-and-a-very-distinctive-string"
      assert {:ok, ^secret} = Env.open(sealed([secret]), @key)
      refute sealed([secret]) =~ secret
    end
  end

  describe "the wrong key" do
    test "cannot open it, and fails on the FIRST record rather than returning garbage" do
      assert {:error, :bad_record} = Env.open(sealed(["secret"]), :crypto.strong_rand_bytes(32))
    end
  end

  describe "tamper detection" do
    test "flipping a byte anywhere in a record is caught" do
      bytes = sealed(["alpha", "bravo", "charlie"])

      for position <- [30, 60, byte_size(bytes) - 40] do
        <<head::binary-size(position), byte, tail::binary>> = bytes
        corrupted = head <> <<Bitwise.bxor(byte, 0x01)>> <> tail
        assert match?({:error, _}, Env.open(corrupted, @key)), "byte #{position} not detected"
      end
    end

    test "REORDERING two records is caught — the counter is in the AAD" do
      {header, writer} = Env.init(@key)
      {a, writer} = Env.seal(writer, "first")
      {b, writer} = Env.seal(writer, "second")

      swapped = header <> b <> a <> Env.finish(writer)

      # Without the counter in the AAD each record would verify happily in either position, and
      # an attacker could rewrite the story a transcript tells without breaking a single MAC.
      assert {:error, :bad_record} = Env.open(swapped, @key)
    end

    test "DUPLICATING a record is caught" do
      {header, writer} = Env.init(@key)
      {a, writer} = Env.seal(writer, "once")
      assert {:error, :bad_record} = Env.open(header <> a <> a <> Env.finish(writer), @key)
    end

    test "SPLICING a record from another stream is caught" do
      {header, writer} = Env.init(@key)
      {a, writer} = Env.seal(writer, "mine")
      {_other_header, other_writer} = Env.init(@key)
      {foreign, _} = Env.seal(other_writer, "theirs")

      # Same key material, different stream: the per-stream salt makes the content keys differ.
      assert {:error, :bad_record} = Env.open(header <> a <> foreign <> Env.finish(writer), @key)
    end

    test "TRUNCATING whole records from the end is caught by the trailer" do
      {header, writer} = Env.init(@key)
      {a, writer} = Env.seal(writer, "kept")
      {_b, writer} = Env.seal(writer, "removed")
      trailer = Env.finish(writer)

      # Every remaining record is individually valid — this is the one edit a per-record MAC
      # cannot see, and the only reason the trailer exists.
      assert {:error, :record_count_mismatch} = Env.open(header <> a <> trailer, @key)
    end

    test "a forged trailer is caught" do
      bytes = sealed(["a", "b"])
      forged = binary_part(bytes, 0, byte_size(bytes) - 16) <> :crypto.strong_rand_bytes(16)
      assert {:error, :bad_trailer} = Env.open(forged, @key)
    end
  end

  describe "an interrupted write" do
    test "reads back what survived, and SAYS it is unterminated" do
      {bytes, _writer} = write(["kept-one", "kept-two"])

      # A session killed mid-write leaves no trailer. The bytes are still worth reading, and a
      # caller that cannot tell "complete" from "as much as survived" will show one as the other
      # — so this is a distinct return, not a plain {:ok, _}.
      assert {:ok, "kept-onekept-two", :unterminated} = Env.open(bytes, @key)
    end

    test "a half-written final record is dropped, and everything before it survives" do
      {bytes, _writer} = write(["complete", "partial"])
      chopped = binary_part(bytes, 0, byte_size(bytes) - 10)
      assert {:ok, "complete", :unterminated} = Env.open(chopped, @key)
    end
  end

  describe "framing" do
    test "a file that is not ours is refused by name" do
      assert {:error, :not_an_envelope} = Env.open("just some bytes", @key)
      assert {:error, :not_an_envelope} = Env.open("", @key)
    end

    test "a future version is refused rather than misread" do
      <<_magic::binary-size(8), _version, rest::binary>> = sealed(["x"])
      assert {:error, :unsupported_version} = Env.open(Env.magic() <> <<99>> <> rest, @key)
    end
  end

  # `reduce_file/5` reads a file one record at a time, so the content route never holds a whole
  # recording. It must agree with `open/2` on every case `open/2` decides, tampering included.
  describe "reduce_file — the streaming reader" do
    defp on_disk(bytes) do
      path = Path.join(System.tmp_dir!(), "env-#{System.unique_integer([:positive])}.bin")
      File.write!(path, bytes)
      on_exit(fn -> File.rm(path) end)
      path
    end

    defp collect(path, opts \\ []) do
      collected =
        Env.reduce_file(path, @key, [], fn chunk, acc -> {:cont, [chunk | acc]} end, opts)

      case collected do
        {:ok, acc, _count} ->
          {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary()}

        {:ok, acc, _count, :unterminated} ->
          {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary(), :unterminated}

        {:error, reason, _acc} ->
          {:error, reason}
      end
    end

    test "agrees with open/2 on every case open/2 decides" do
      {header, writer} = Env.init(@key)
      {a, writer} = Env.seal(writer, "first")
      {b, writer} = Env.seal(writer, "second")
      trailer = Env.finish(writer)
      complete = header <> a <> b <> trailer

      {_other_header, other_writer} = Env.init(@key)
      {foreign, _} = Env.seal(other_writer, "theirs")
      <<head::binary-size(40), byte, tail::binary>> = complete

      cases = %{
        complete: complete,
        empty_stream: sealed([]),
        unterminated: header <> a <> b,
        half_record: binary_part(header <> a <> b, 0, byte_size(header <> a <> b) - 3),
        half_length: header <> a <> <<0, 0>>,
        half_trailer: header <> a <> b <> binary_part(trailer, 0, 10),
        flipped_byte: head <> <<Bitwise.bxor(byte, 1)>> <> tail,
        reordered: header <> b <> a <> trailer,
        duplicated: header <> a <> a <> trailer,
        spliced: header <> a <> foreign <> trailer,
        truncated_records: header <> a <> trailer,
        forged_trailer:
          binary_part(complete, 0, byte_size(complete) - 16) <> :binary.copy(<<7>>, 16),
        trailing_garbage: complete <> "ignored",
        not_ours: "just some bytes",
        nothing: "",
        future_version:
          Env.magic() <> <<99>> <> binary_part(complete, 9, byte_size(complete) - 9),
        short_header: Env.magic() <> <<1, 2, 3>>
      }

      for {name, bytes} <- cases do
        assert collect(on_disk(bytes)) == Env.open(bytes, @key), "case #{name}"
      end
    end

    test "never holds more than one record" do
      chunks = for n <- 1..50, do: :binary.copy(<<n>>, 1_000)
      path = on_disk(sealed(chunks))

      sizes =
        Env.reduce_file(path, @key, [], fn chunk, acc -> {:cont, [byte_size(chunk) | acc]} end)

      assert {:ok, seen, 50} = sizes
      assert Enum.all?(seen, &(&1 == 1_000))
    end

    test "stops after `limit` records and when the callback halts" do
      path = on_disk(sealed(["a", "b", "c"]))
      add = fn chunk, acc -> {:cont, acc <> chunk} end

      assert {:ok, "ab", 2} = Env.reduce_file(path, @key, "", add, limit: 2)

      halt_at_b = fn chunk, acc ->
        if chunk == "b", do: {:halt, acc <> chunk}, else: {:cont, acc <> chunk}
      end

      assert {:ok, "ab", 2, :halted} = Env.reduce_file(path, @key, "", halt_at_b)
    end

    test "a file that is not there" do
      assert {:error, :missing, :acc} =
               Env.reduce_file("/nonexistent/x", @key, :acc, fn _, a -> {:cont, a} end)
    end
  end

  describe "open_from — the range reader" do
    # 25-byte header, then LENGTH(4) ‖ CIPHERTEXT(=plaintext) ‖ TAG(16) per record.
    defp framed(chunk), do: 4 + byte_size(chunk) + 16
    defp salt_of(bytes), do: binary_part(bytes, 9, 16)

    test "decrypts a slice that starts at a record boundary, seeded with that counter" do
      full = sealed(["alpha", "bravo", "charlie", "delta"])
      off = Env.header_size() + framed("alpha") + framed("bravo")
      slice = binary_part(full, off, byte_size(full) - off)

      # Reaching the trailer, the count is NOT compared against the local counter (which began
      # at 2), only the trailer MAC is verified — so this is a clean {:ok, _}, not a mismatch.
      assert {:ok, "charliedelta"} = Env.open_from(slice, @key, salt_of(full), 2)
    end

    test "a mid-stream slice that stops before the trailer reads back :unterminated" do
      {bytes, _writer} = write(["one", "two", "three"])
      off = Env.header_size() + framed("one")
      # Stop at the next boundary rather than EOF: exactly what a byte-range seek reads.
      upper = off + framed("two")
      slice = binary_part(bytes, off, upper - off)

      assert {:ok, "two", :unterminated} = Env.open_from(slice, @key, salt_of(bytes), 1)
    end

    test "the counter is bound: a wrong start counter fails to authenticate" do
      full = sealed(["aa", "bb", "cc"])
      off = Env.header_size() + framed("aa")
      slice = binary_part(full, off, byte_size(full) - off)

      # The record at `off` is number 1; claiming any other number breaks its AAD.
      assert {:error, :bad_record} = Env.open_from(slice, @key, salt_of(full), 2)
      assert {:error, :bad_record} = Env.open_from(slice, @key, salt_of(full), 0)
      assert {:ok, "bbcc"} = Env.open_from(slice, @key, salt_of(full), 1)
    end

    test "a slice from the wrong salt cannot open" do
      full = sealed(["secret-here"])
      off = Env.header_size()
      slice = binary_part(full, off, byte_size(full) - off)

      assert {:error, :bad_record} =
               Env.open_from(slice, @key, :crypto.strong_rand_bytes(16), 0)
    end
  end

  describe "key separation" do
    test "two streams from the SAME key material use different content keys" do
      # The per-stream salt is what makes deterministic counter IVs safe: without it, record 0
      # of every recording would share an IV under one key, which is the classic GCM failure.
      one = sealed(["same text"])
      two = sealed(["same text"])

      body = fn bytes -> binary_part(bytes, 25, 9) end
      refute body.(one) == body.(two)
    end
  end
end
