defmodule TermelixWeb.FilterParametersTest do
  @moduledoc """
  Request params are logged at :debug through `Phoenix.Logger`, which filters by the configured
  `:filter_parameters`. A host or credential body must not put a secret in the log.
  """
  use ExUnit.Case, async: true

  @secret "s3cret-value"

  test "secrets in host, credential and auth bodies are filtered" do
    params = %{
      "password" => @secret,
      "keyPassword" => @secret,
      "sudoPassword" => @secret,
      "socks5Password" => @secret,
      "key" => @secret,
      "privateKey" => @secret,
      "autostartKey" => @secret,
      "passphrase" => @secret,
      "keyPassphrase" => @secret,
      "client_secret" => @secret,
      "token" => @secret,
      "ticket" => @secret,
      "verifier" => @secret,
      "state" => @secret,
      "command" => @secret,
      "content" => @secret,
      "config" => %{"url" => @secret},
      "text" => @secret,
      "refreshToken" => @secret,
      "temp_token" => @secret,
      "code" => @secret,
      "totp_code" => @secret,
      "sshCert" => @secret,
      "socks5ProxyChain" => [%{"host" => "p1", "password" => @secret}],
      "credentials" => [%{"name" => "c", "privateKey" => @secret}]
    }

    filtered = Phoenix.Logger.filter_values(params)

    refute inspect(filtered) =~ @secret
    assert filtered["socks5ProxyChain"] == [%{"host" => "p1", "password" => "[FILTERED]"}]
  end

  test "ordinary host fields stay readable" do
    params = %{"name" => "web-1", "ip" => "10.0.0.5", "port" => 22, "username" => "root"}

    assert Phoenix.Logger.filter_values(params) == params
  end
end
