defmodule Termelix.SSH.ConnectOptsTwoFactorTest do
  @moduledoc """
  What each `ssh_auth_selection` mode hands OTP for a host whose sshd says
  `AuthenticationMethods publickey,password`, stored with BOTH a key and a password and
  `authType` key.

  No mode can authenticate such a host, and the reason is OTP's client, not the mode. OTP
  (`ssh` 6.0.7, `ssh_fsm_userauth_client.erl`) stores the method list from the FIRST
  `USERAUTH_FAILURE`, the reply to its `none` probe, and keeps it on every later failure,
  partial success included. For a `publickey,password` chain sshd answers `none` with
  `publickey` only, so after the key succeeds partially OTP still believes `publickey` is the
  only method and never sends the password, even when the password option is attached.
  Measured on 2026-11-06 against a test server that answers like OpenSSH: `explicit` and
  `strict` both sent `none`, then the key, and stopped there.

  So `:strict` keeps dropping the password. Keeping it would not make the chain work, and it
  would let OTP use the password as a FALLBACK after a refused key, which is exactly what
  `:strict` exists to prevent. These tests pin what each mode sends, so a change to either side
  of that trade is a visible decision.
  """
  use ExUnit.Case, async: false

  alias Termelix.SSH.ConnectOpts

  @source %{
    host: "127.0.0.1",
    port: 22,
    username: "tester",
    password: "pw-123",
    private_key:
      "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-parsed-here\n-----END OPENSSH PRIVATE KEY-----\n",
    auth: :key
  }

  setup do
    on_exit(fn -> Application.delete_env(:termelix, :ssh_auth_selection) end)
  end

  defp build(mode) do
    Application.put_env(:termelix, :ssh_auth_selection, mode)
    ConnectOpts.build(@source, :pooled)
  end

  test "explicit attaches both secrets, key first: the most a mode can offer, and still not enough" do
    opts = build("explicit")

    assert opts[:auth_methods] == ~c"publickey,password,keyboard-interactive"
    assert opts[:password] == ~c"pw-123"
    assert Keyword.has_key?(opts, :key_cb)
  end

  test "strict attaches only the key, so a password second factor has nothing to answer with" do
    opts = build("strict")

    assert opts[:auth_methods] == ~c"publickey,password,keyboard-interactive"
    refute Keyword.has_key?(opts, :password)
    assert Keyword.has_key?(opts, :key_cb)
  end

  test "legacy resolves both secrets to password and drops the key, so it cannot even start the chain" do
    opts = build("legacy")

    assert opts[:password] == ~c"pw-123"
    # Bug for bug: no `key_cb` off the key branch, so OTP falls back to its own `ssh_file`
    # callback and the stored key is never offered.
    refute Keyword.has_key?(opts, :key_cb)
  end

  test "the stored key reaches the key callback in explicit and strict" do
    for mode <- ["explicit", "strict"] do
      opts = build(mode)
      {_module, private} = Keyword.fetch!(opts, :key_cb)
      assert private[:key] == @source.private_key, mode
      assert private[:auth] == :key, mode
    end
  end
end
