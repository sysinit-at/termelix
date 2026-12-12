defmodule Termelix.Utf8 do
  @moduledoc """
  Byte-safe handling of text that arrives from a remote host.

  Terminal output, tmux session/window/pane names, SFTP file names and `ps` fields are all
  arbitrary bytes on the wire; nothing requires them to be valid UTF-8, and `Jason.encode!/1`
  raises on the first byte that is not. One crash site of that class took a live terminal down
  (a glyph split across two SSH reads); the same class 500s a fleet overview or a directory
  listing when one name on one host is Latin-1. Two shapes cover every caller:

    * `sanitize/1` — for a **stream**: returns `{sendable, held_tail}` so a multi-byte glyph
      split across two reads is carried into the next chunk instead of being replaced.
    * `repair/1` — for a **value** (a name, a path, a line): every invalid or incomplete
      sequence becomes U+FFFD and the result is always valid UTF-8. Accepts the shapes OTP
      hands back for remote strings: a binary, a charlist, or the `{:error, ..}` /
      `{:incomplete, ..}` tuple `:unicode.characters_to_list/1` returns when the remote bytes
      did not decode.
  """

  @replacement "\u{FFFD}"

  @doc """
  Split a byte stream into `{sendable_utf8, held_tail}`.

  Invalid bytes are replaced with U+FFFD; an incomplete trailing codepoint is returned as the
  tail for the caller to prepend to the next chunk.
  """
  @spec sanitize(binary()) :: {binary(), binary()}
  def sanitize(bin) when is_binary(bin), do: sanitize(bin, [])

  defp sanitize(bin, acc) do
    case :unicode.characters_to_binary(bin, :utf8, :utf8) do
      valid when is_binary(valid) ->
        {IO.iodata_to_binary(Enum.reverse([valid | acc])), <<>>}

      {:incomplete, valid, rest} ->
        {IO.iodata_to_binary(Enum.reverse([valid | acc])), rest}

      {:error, valid, <<_bad, rest::binary>>} ->
        sanitize(rest, [@replacement, valid | acc])
    end
  end

  @doc """
  Return a valid UTF-8 binary for a single remote value, replacing anything that does not
  decode. `nil` passes through so optional fields need no special casing.
  """
  @spec repair(binary() | charlist() | tuple() | nil) :: binary() | nil
  def repair(nil), do: nil

  def repair(bin) when is_binary(bin) do
    case sanitize(bin) do
      {valid, <<>>} -> valid
      {valid, _incomplete} -> valid <> @replacement
    end
  end

  def repair(list) when is_list(list) do
    # A charlist from OTP is codepoints when the remote bytes decoded, and may carry values
    # that are not codepoints at all when they did not; characters_to_binary reports both.
    case :unicode.characters_to_binary(list) do
      bin when is_binary(bin) -> repair(bin)
      {:error, valid, rest} -> repair(valid) <> @replacement <> repair_rest(rest)
      {:incomplete, valid, _rest} -> repair(valid) <> @replacement
    end
  end

  # What `:unicode.characters_to_list/1` returns for undecodable remote bytes — ssh's SFTP
  # name decoding passes that tuple straight through instead of a list.
  def repair({:error, valid, rest}), do: repair(valid) <> @replacement <> repair_rest(rest)
  def repair({:incomplete, valid, _rest}), do: repair(valid) <> @replacement

  defp repair_rest(<<_bad, rest::binary>>), do: repair(rest)
  # `characters_to_binary/1`'s `rest` for a list input still has the offending element at its
  # head (unlike the binary case above, where `_bad` is peeled off separately) — drop it, or
  # a `rest` that starts with another out-of-range codepoint never shrinks and this recurses
  # forever instead of terminating with one U+FFFD per bad element.
  defp repair_rest([_bad | rest]), do: repair(rest)
  defp repair_rest(_), do: ""
end
