defmodule Termelix.Terminal.RecordingReader do
  @moduledoc """
  Reads an NDJSON + offset-index recording (`Termelix.Terminal.NdjsonRecorder`) back out, given
  its directory and the owner's DEK.

  The reader is where the container earns its keep:

    * `verify_data/2` and `reduce_data/6` read `data.ndjson` one record at a time, raw or
      transcoded into asciicast v2 (a header line then `[t, "o", data]` / `[t, "r", "CxR"]`
      events) so v1 plays in every existing asciicast player — no native NDJSON player needed
      yet. They replaced a reader that decrypted the whole file per request;
    * `read_index/2` hands back the decrypted sidecar for a future native scrubbing player;
    * `seek/3` binary-searches the index for the latest render anchor at or before a target
      time, range-reads `data.ndjson` from that anchor to the next index-supplied boundary, and
      opens just that slice with `StreamEnvelope.open_from/4`. The upper bound is ALWAYS an
      index `off` (a real record boundary) or the `end` entry's `off` — never `File.stat`, which
      cannot promise a boundary.

  Every read needs the owner DEK; the controller resolves it and a locked DEK surfaces as a
  clear error there, never ciphertext. A crashed recording (no trailer) still reads: the
  underlying envelope reports `:unterminated`, which is content, not corruption.
  """

  alias Termelix.Crypto.StreamEnvelope

  @doc """
  Verify `data.ndjson` record by record without holding it in memory. `{:ok, record_count}`,
  where a crashed recording (no trailer) counts what survived, or `{:error, reason}`. A caller
  verifies first so a damaged recording is refused before any byte of a response goes out.
  """
  @spec verify_data(String.t(), binary()) :: {:ok, non_neg_integer()} | {:error, atom()}
  def verify_data(dir, dek) do
    case StreamEnvelope.reduce_file(data_path(dir), dek, nil, fn _record, acc -> {:cont, acc} end) do
      {:ok, _acc, count} -> {:ok, count}
      {:ok, _acc, count, :unterminated} -> {:ok, count}
      {:error, reason, _acc} -> {:error, reason}
    end
  end

  @doc """
  Reduce over `data.ndjson` one record at a time. The recorder seals one event line per record,
  so nothing larger than a line is ever held.

    * `:ndjson` — `fun` gets the raw event lines;
    * `:asciicast` — `fun` gets them transcoded to asciicast v2 (the header line first, then
      `[t, "o", data]` / `[t, "r", "CxR"]` events), so v1 plays in every asciicast player.
      A line that transcodes to nothing (a reserved keyframe, anything unknown) is skipped.

  `limit` is the count `verify_data/2` returned, so a recording still being written cannot add
  records nobody verified. Returns what `StreamEnvelope.reduce_file/5` returns.
  """
  @spec reduce_data(
          String.t(),
          binary(),
          :ndjson | :asciicast,
          acc,
          (binary(), acc ->
             {:cont, acc}
             | {:halt, acc}),
          non_neg_integer()
        ) :: tuple()
        when acc: term()
  def reduce_data(dir, dek, format, acc, fun, limit) do
    each =
      case format do
        :ndjson ->
          fun

        :asciicast ->
          fn record, acc ->
            case transcode_record(record) do
              "" -> {:cont, acc}
              lines -> fun.(lines, acc)
            end
          end
      end

    StreamEnvelope.reduce_file(data_path(dir), dek, acc, each, limit: limit)
  end

  @doc "The decrypted `index.ndjson` parsed into a list of entry maps (string keys)."
  @spec read_index(String.t(), binary()) :: {:ok, [map()]} | {:error, atom()}
  def read_index(dir, dek) do
    with {:ok, plain} <- open_file(Path.join(dir, "index.ndjson"), dek) do
      {:ok, plain |> String.split("\n", trim: true) |> Enum.map(&Jason.decode!/1)}
    end
  end

  @doc """
  Decrypt the slice of `data.ndjson` needed to render the frame at `target_t`.

  Returns the raw NDJSON of the segment from the latest render anchor at or before `target_t`
  (start-of-stream or the last resize) up to the next index boundary. A mid-stream slice has no
  trailer, so `{:ok, bytes, :unterminated}` is the normal, expected shape.
  """
  @spec seek(String.t(), binary(), number()) ::
          {:ok, binary()} | {:ok, binary(), :unterminated} | {:error, atom()}
  def seek(dir, dek, target_t) do
    data_path = Path.join(dir, "data.ndjson")

    with {:ok, salt} <- read_salt(data_path),
         {:ok, entries} <- read_index(dir, dek) do
      {off, cnt, upper} = seek_bounds(entries, target_t)
      range = read_range(data_path, off, upper - off)
      StreamEnvelope.open_from(range, dek, salt, cnt)
    end
  end

  # --- internals --------------------------------------------------------------

  defp data_path(dir), do: Path.join(dir, "data.ndjson")

  defp transcode_record(record) do
    record
    |> String.split("\n", trim: true)
    |> Enum.map(&transcode_line/1)
    |> Enum.reject(&is_nil/1)
    |> IO.iodata_to_binary()
  end

  # A crashed recording (no trailer) is content, not corruption — serve what survived.
  defp open_file(path, dek) do
    case File.read(path) do
      {:ok, bytes} ->
        case StreamEnvelope.open(bytes, dek) do
          {:ok, plain} -> {:ok, plain}
          {:ok, plain, :unterminated} -> {:ok, plain}
          {:error, reason} -> {:error, reason}
        end

      {:error, _} ->
        {:error, :missing}
    end
  end

  defp transcode_line(line) do
    case Jason.decode(line) do
      {:ok, %{"type" => "header"} = h} ->
        Jason.encode!(%{
          version: 2,
          width: h["width"],
          height: h["height"],
          timestamp: h["ts"],
          title: h["title"],
          env: %{"TERM" => h["term"] || "xterm-256color"}
        }) <> "\n"

      {:ok, %{"type" => "data", "t" => t, "d" => d}} ->
        case Base.decode64(d) do
          {:ok, bytes} -> Jason.encode!([t, "o", bytes]) <> "\n"
          :error -> nil
        end

      {:ok, %{"type" => "resize", "t" => t, "cols" => c, "rows" => r}} ->
        Jason.encode!([t, "r", "#{c}x#{r}"]) <> "\n"

      # A reserved gen-2 keyframe, or anything unknown: skipped, never fatal.
      _ ->
        nil
    end
  end

  # Anchor + upper bound for a seek. Anchors, in stream order, are the start-of-stream (the first
  # record, at the header offset, counter 0) and every resize entry. The anchor is the last one
  # at or before `target_t`; the upper bound is the next anchor's offset, or the `end` offset.
  defp seek_bounds(entries, target_t) do
    resizes =
      for %{"type" => "resize"} = e <- entries,
          do: {e["t"] * 1.0, e["off"], e["cnt"]}

    end_off =
      case Enum.find(entries, &(&1["type"] == "end")) do
        %{"off" => off} -> off
        _ -> nil
      end

    anchors = [{0.0, StreamEnvelope.header_size(), 0} | Enum.sort_by(resizes, &elem(&1, 0))]

    {_t, off, cnt} =
      anchors
      |> Enum.filter(fn {t, _off, _cnt} -> t <= target_t end)
      |> List.last()
      |> Kernel.||(hd(anchors))

    upper =
      anchors
      |> Enum.map(&elem(&1, 1))
      |> Enum.find(end_off || off, &(&1 > off))

    {off, cnt, upper}
  end

  defp read_salt(path) do
    case :file.open(path, [:read, :binary, :raw]) do
      {:ok, fd} ->
        result = :file.pread(fd, 0, StreamEnvelope.header_size())
        :file.close(fd)

        case result do
          {:ok, <<_magic::binary-size(8), _version, salt::binary-size(16)>>} -> {:ok, salt}
          _ -> {:error, :bad_header}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp read_range(path, off, len) when len > 0 do
    case :file.open(path, [:read, :binary, :raw]) do
      {:ok, fd} ->
        result = :file.pread(fd, off, len)
        :file.close(fd)

        case result do
          {:ok, bytes} -> bytes
          _ -> <<>>
        end

      _ ->
        <<>>
    end
  end

  defp read_range(_path, _off, _len), do: <<>>
end
