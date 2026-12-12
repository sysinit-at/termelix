defmodule Termelix.Crypto.SecretFileTest do
  use ExUnit.Case, async: true

  alias Termelix.Crypto.SecretFile

  @moduletag :tmp_dir
  @names ~w(JWT_SECRET ENCRYPTION_KEY)
  @master String.duplicate("ab", 32)

  setup %{tmp_dir: dir}, do: %{path: Path.join(dir, ".env")}

  defp resolve(path, names, overrides \\ %{}) do
    SecretFile.resolve!(path, names, &Map.get(overrides, &1))
  end

  test "release config and app startup share one private, stable file", %{path: path} do
    endpoint = resolve(path, ["SECRET_KEY_BASE"])
    assert Bitwise.band(File.stat!(path).mode, 0o777) == 0o600
    keys = resolve(path, @names)
    assert byte_size(keys["JWT_SECRET"]) == 64
    assert byte_size(Base.decode16!(keys["ENCRYPTION_KEY"], case: :mixed)) == 32
    assert resolve(path, ["SECRET_KEY_BASE" | @names]) == Map.merge(endpoint, keys)
    assert Bitwise.band(File.stat!(path).mode, 0o777) == 0o600
    assert File.ls!(Path.dirname(path)) == [".env"]
  end

  test "preserves a final key without a newline and leaves comments intact", %{path: path} do
    original = "# legacy\nENCRYPTION_KEY = " <> @master
    File.write!(path, original)
    File.chmod!(path, 0o644)
    resolve(path, ["SECRET_KEY_BASE"])
    assert String.starts_with?(File.read!(path), original <> "\nSECRET_KEY_BASE=")
    assert resolve(path, @names)["ENCRYPTION_KEY"] == @master
    assert Bitwise.band(File.stat!(path).mode, 0o777) == 0o600
  end

  test "an environment override never gets persisted", %{path: path} do
    assert %{"ENCRYPTION_KEY" => @master} = resolve(path, @names, %{"ENCRYPTION_KEY" => @master})
    refute File.read!(path) =~ @master
    refute File.read!(path) =~ "ENCRYPTION_KEY="
  end

  test "does not replace a dangling link with newly generated secrets", %{path: path} do
    target = path <> ".mounted"
    File.ln_s!(target, path)
    assert_raise RuntimeError, ~r/non-regular/, fn -> resolve(path, @names) end
    assert File.read_link!(path) == target
    refute File.exists?(target)
  end

  test "refuses to rotate invalid secrets or expose their values", %{path: path} do
    for invalid <- ["truncated", String.duplicate("z", 64), @master <> "00"] do
      original = "ENCRYPTION_KEY=" <> invalid
      File.write!(path, original)

      error =
        assert_raise RuntimeError, ~r/Invalid ENCRYPTION_KEY/, fn -> resolve(path, @names) end

      refute Exception.message(error) =~ invalid
      assert File.read!(path) == original
    end
  end
end
