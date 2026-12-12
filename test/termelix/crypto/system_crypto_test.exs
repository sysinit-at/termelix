defmodule Termelix.Crypto.SystemCryptoTest do
  @moduledoc """
  Covers the `:persistent_term` fast path for the root key accessors and the
  0600 permission enforcement on `DATA_DIR/.env`.
  """
  use ExUnit.Case, async: false

  alias Termelix.Crypto.SystemCrypto

  @keys_term {SystemCrypto, :keys}

  test "accessors return the boot-time values published to :persistent_term" do
    keys = :persistent_term.get(@keys_term, nil)
    assert is_map(keys)

    assert SystemCrypto.jwt_secret() == keys.jwt_secret
    assert SystemCrypto.encryption_key() == keys.encryption_key
  end

  # `DATABASE_KEY` and `INTERNAL_AUTH_TOKEN` were removed: the first documented whole-database
  # encryption that never existed (nothing read it but its own accessor), the second was a relic
  # of the retired Node services. Pinning their absence is the actual contract — a reader who
  # sees them come back should have to delete this assertion deliberately.
  test "the two retired root secrets are no longer generated" do
    keys = :persistent_term.get(@keys_term, nil)

    refute Map.has_key?(keys, :database_key)
    refute Map.has_key?(keys, :internal_auth_token)
    refute function_exported?(SystemCrypto, :database_key, 0)
    refute function_exported?(SystemCrypto, :internal_auth_token, 0)
  end

  test "values match the GenServer state and have the expected shapes" do
    state = :sys.get_state(SystemCrypto)

    assert SystemCrypto.jwt_secret() == state.jwt_secret
    assert is_binary(state.jwt_secret) and byte_size(state.jwt_secret) >= 64
    assert byte_size(SystemCrypto.encryption_key()) == 32
  end

  test "accessors fall back to the GenServer when the persistent_term entry is absent" do
    saved = :persistent_term.get(@keys_term)
    :persistent_term.erase(@keys_term)

    try do
      assert :persistent_term.get(@keys_term, :absent) == :absent
      assert SystemCrypto.jwt_secret() == saved.jwt_secret
      assert SystemCrypto.encryption_key() == saved.encryption_key
    after
      :persistent_term.put(@keys_term, saved)
    end
  end

  # The failure this guards is silent and total: if an unreadable `.env` were treated as an
  # absent one, `init/1` would mint a fresh ENCRYPTION_KEY and every DEK already wrapped
  # under the old one becomes permanently `:locked` — every stored credential in the
  # instance, with nothing in the logs pointing at the cause. Only `:enoent` may mean
  # "generate".
  describe "read_env_file/1 — unreadable is not absent" do
    setup do
      dir = Path.join(System.tmp_dir!(), "termelix_env_#{System.unique_integer([:positive])}")
      File.mkdir_p!(dir)
      on_exit(fn -> File.rm_rf!(dir) end)
      {:ok, dir: dir}
    end

    test "a missing file is an empty environment (the legitimate first boot)", %{dir: dir} do
      assert SystemCrypto.read_env_file(Path.join(dir, ".env")) == %{}
    end

    test "a readable file is parsed, ignoring comments and malformed lines", %{dir: dir} do
      path = Path.join(dir, ".env")

      File.write!(path, """
      # a comment
      JWT_SECRET=abc123
      malformed-line
      ENCRYPTION_KEY = def456
      """)

      assert SystemCrypto.read_env_file(path) == %{
               "JWT_SECRET" => "abc123",
               "ENCRYPTION_KEY" => "def456"
             }
    end

    test "a file that cannot be read raises instead of reporting an empty environment", %{
      dir: dir
    } do
      # A directory where the file should be: :eisdir on every platform, no reliance on the
      # test user lacking permissions (root would read a 0000 file just fine).
      path = Path.join(dir, ".env")
      File.mkdir_p!(path)

      assert_raise File.Error, ~r/refusing to generate new ones over it/, fn ->
        SystemCrypto.read_env_file(path)
      end
    end

    test "an unreadable file raises rather than being clobbered by a permission error", %{
      dir: dir
    } do
      path = Path.join(dir, ".env")
      File.write!(path, "JWT_SECRET=keepme\n")
      File.chmod!(path, 0o000)

      # Running as root defeats mode bits entirely; skip rather than assert something false.
      case File.read(path) do
        {:error, :eacces} ->
          assert_raise File.Error, fn -> SystemCrypto.read_env_file(path) end

        _ ->
          :ok
      end
    end
  end

  test "DATA_DIR/.env is not readable by group/others (mode 0600)" do
    data_dir = Application.get_env(:termelix, :data_dir)
    path = Path.join(data_dir, ".env")
    assert File.exists?(path), "expected #{path} to exist after SystemCrypto boot"

    mode = File.stat!(path).mode

    assert Bitwise.band(mode, 0o777) == 0o600,
           "expected .env mode 0600, got #{Integer.to_string(mode, 8)}"
  end
end
