defmodule Termelix.Utf8Test do
  use ExUnit.Case, async: true

  alias Termelix.Utf8

  describe "sanitize/1" do
    test "valid text passes through with an empty tail" do
      assert {"héllo", <<>>} = Utf8.sanitize("héllo")
    end

    test "an incomplete trailing codepoint is held, not replaced" do
      <<head::binary-size(1), _::binary>> = "é"
      assert {"a", ^head} = Utf8.sanitize("a" <> head)
    end

    test "invalid bytes become U+FFFD" do
      assert {"a\u{FFFD}b", <<>>} = Utf8.sanitize(<<?a, 0xFF, ?b>>)
    end
  end

  describe "repair/1" do
    test "a binary with an invalid byte" do
      assert Utf8.repair(<<?f, 0xFF, ?o>>) == "f\u{FFFD}o"
      assert String.valid?(Utf8.repair(<<0xFF, 0xFE>>))
    end

    test "a binary ending mid-codepoint is closed with U+FFFD" do
      <<head::binary-size(1), _::binary>> = "é"
      assert Utf8.repair("caf" <> head) == "caf\u{FFFD}"
    end

    test "a decoded charlist round-trips" do
      assert Utf8.repair(~c"süß") == "süß"
    end

    test "a charlist carrying an out-of-range codepoint is repaired, not looped forever" do
      # `:unicode.characters_to_binary/1` on a *list* leaves the offending element at the
      # head of its `{:error, valid, rest}` tail (unlike the binary case, where the bad byte
      # is peeled off separately) — `repair_rest/1` must drop it itself or `rest` never
      # shrinks and this recurses without bound.
      assert Utf8.repair(~c"la" ++ [0xFFFFFFFF] ++ ~c"tin") == "la\u{FFFD}tin"
      assert Utf8.repair([0xFFFFFFFF, 0xFFFFFFFF, ?t]) == "\u{FFFD}\u{FFFD}t"
    end

    test "the error tuple OTP returns for undecodable SFTP names" do
      assert Utf8.repair({:error, ~c"ab", <<0xFF, ?c>>}) == "ab\u{FFFD}c"
      assert Utf8.repair({:incomplete, ~c"ab", <<0xC3>>}) == "ab\u{FFFD}"
    end

    test "nil passes through" do
      assert Utf8.repair(nil) == nil
    end

    test "every result is valid UTF-8 and encodes" do
      for input <- [<<0xFF>>, <<0xC3>>, <<0xE2, 0x82>>, "ok", ~c"ok", {:error, [], <<0xFF>>}] do
        out = Utf8.repair(input)
        assert String.valid?(out)
        assert Jason.encode!(out)
      end
    end
  end
end
