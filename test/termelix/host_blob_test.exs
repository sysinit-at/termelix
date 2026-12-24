defmodule Termelix.HostBlobTest do
  use ExUnit.Case, async: true

  alias Termelix.HostBlob

  @json Jason.encode!(%{password: "LEAK"})

  test "keeps every ordinary value exactly" do
    blob = %{
      "theme" => "dracula",
      "size" => 14,
      "ratio" => 1.5,
      "blink" => false,
      "nothing" => nil,
      "empty" => "",
      "number as text" => "42",
      "boolean as text" => "true",
      "list as text" => "[1, 2]",
      "map as text" => ~s({ "theme" : "nord" }),
      "quoted" => ~s("mosh"),
      "command" => "mosh-server new -p 60010 # password: none",
      "env" => [%{"key" => "PASSWORD_STORE_DIR", "value" => "/srv/päss"}]
    }

    assert HostBlob.drop_secrets(blob) == blob
  end

  test "removes the keys at any depth, as strings and as atoms" do
    assert HostBlob.drop_secrets(%{"a" => [%{"password" => "x", "b" => 1}], sudoPassword: "x"}) ==
             %{"a" => [%{"b" => 1}]}

    assert HostBlob.drop_secrets(%{"c" => %{"keyPassword" => "x"}}) == %{"c" => %{}}
  end

  test "removes the keys from JSON text, however often it is encoded" do
    assert HostBlob.drop_secrets(@json) == "{}"
    assert HostBlob.drop_secrets(Jason.encode!(@json)) == ~s("{}")

    assert HostBlob.drop_secrets([Jason.encode!(%{a: Jason.encode!(@json)})]) == [
             ~S({"a":"\"{}\""})
           ]

    assert HostBlob.drop_secrets(~S({"p\u0061ssword":"LEAK","a":1})) == ~s({"a":1})
  end

  # Text that no decoder reads completely can still be read by a person.
  for {name, text} <- [
        {"a trailing comma", ~s({"password":"LEAK",})},
        {"a number that is too large", ~s({"sudoPassword": "LEAK","n":1e400})},
        {"half a surrogate pair", ~S({"password":"LEAK","n":"\ud83d"})},
        {"a byte order mark", "\uFEFF" <> ~s({"password":"LEAK"})},
        {"two lines of JSON", ~s({"a":1}\n{"keyPassword" :"LEAK"})},
        {"a key that is there twice", ~s({"x":1,"x":{"password":"LEAK"}})},
        {"broken JSON with JSON text in it", ~S({"a":"{\"password\":\"LEAK\"}",})}
      ] do
    test "drops a text with a secret and #{name}" do
      assert HostBlob.drop_secrets(%{"a" => unquote(text), "b" => "nord"}) ==
               %{"a" => nil, "b" => "nord"}
    end
  end
end
