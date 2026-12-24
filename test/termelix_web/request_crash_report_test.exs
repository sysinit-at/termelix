defmodule TermelixWeb.RequestCrashReportTest do
  @moduledoc """
  A crash in a request is one Sentry event.

  Two things see the crash: `Sentry.PlugCapture` in the endpoint, and Bandit, which logs it for
  the handler `Termelix.Application` adds. The handler skips Bandit's log. Sentry 14.3.0 stopped
  doing that by default, so this pins the setting.

  The crash needs a real listener, because the test adapter has no Bandit and logs nothing. The
  plug stands in for `TermelixWeb.Endpoint`, which has no route that crashes on demand.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  defmodule CrashingPlug do
    use Sentry.PlugCapture

    def init(opts), do: opts
    def call(_conn, _opts), do: raise("boom")
  end

  setup do
    parent = self()

    # Sentry runs the callback only with a DSN. It returns nil, so nothing is sent.
    Sentry.put_config(:dsn, "http://public@127.0.0.1:1/1")

    Sentry.put_config(:before_send, fn event ->
      send(parent, {:event, event})
      nil
    end)

    on_exit(fn ->
      Sentry.put_config(:dsn, nil)
      Sentry.put_config(:before_send, {Termelix.ErrorReporting, :before_send})
    end)

    server = start_supervised!({Bandit, plug: CrashingPlug, ip: {127, 0, 0, 1}, port: 0})
    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    %{port: port}
  end

  test "one crash, one event", %{port: port} do
    log =
      capture_log(fn ->
        # Bandit logs before it answers, so every event is here once the answer is.
        assert Req.get!("http://127.0.0.1:#{port}/", retry: false).status == 500
      end)

    assert log =~ "boom"
    assert_received {:event, %{source: :plug, exception: [%{value: "boom"}]}}
    refute_received {:event, _}
  end
end
