defmodule Termelix.ErrorReportingTest do
  @moduledoc """
  The Sentry opt-in gate: reporting is off (and undecided) until an admin opts in, the
  decision persists in Settings and flips in both directions, and `before_send/1` drops
  every event while reporting is not explicitly enabled. An event that passes has lost the
  function arguments and the values an exception or an exit reason quotes.
  """
  use Termelix.DataCase, async: false

  alias Termelix.ErrorReporting

  test "default state is disabled and undecided" do
    assert %{enabled: false, decided: false} = ErrorReporting.status()
    refute ErrorReporting.enabled?()
  end

  test "availability follows the configured DSN" do
    refute ErrorReporting.available?()
    assert %{available: false} = ErrorReporting.status()

    Application.put_env(:sentry, :dsn, "https://public@sentry.example/1")
    on_exit(fn -> Application.delete_env(:sentry, :dsn) end)

    assert ErrorReporting.available?()
    assert %{available: true} = ErrorReporting.status()

    Application.put_env(:sentry, :dsn, "   ")
    refute ErrorReporting.available?()
  end

  test "set_enabled persists and flips in both directions" do
    :ok = ErrorReporting.set_enabled(true)
    assert %{enabled: true, decided: true} = ErrorReporting.status()
    assert ErrorReporting.enabled?()

    :ok = ErrorReporting.set_enabled(false)
    assert %{enabled: false, decided: true} = ErrorReporting.status()
    refute ErrorReporting.enabled?()
  end

  test "before_send drops events until opted in, passes them through after" do
    event = %{fake: :event}

    assert ErrorReporting.before_send(event) == nil

    :ok = ErrorReporting.set_enabled(true)
    assert ErrorReporting.before_send(event) == event

    :ok = ErrorReporting.set_enabled(false)
    assert ErrorReporting.before_send(event) == nil
  end

  describe "values in an event" do
    @secret "hunter2-very-secret"

    setup do
      :ok = ErrorReporting.set_enabled(true)
    end

    defp login("alice", password) when is_integer(password), do: :ok

    # What Sentry sends. `original_exception` never leaves the node.
    defp sent(exception, stacktrace) do
      exception
      |> Sentry.Event.transform_exception(stacktrace: stacktrace)
      |> ErrorReporting.before_send()
      |> Map.delete(:original_exception)
    end

    defp crash(fun) do
      fun.()
      flunk("expected a crash")
    rescue
      error -> {error, __STACKTRACE__}
    end

    test "the arguments of the failed function are removed" do
      {error, stacktrace} = crash(fn -> login("alice", Process.get(:none, @secret)) end)
      assert %FunctionClauseError{} = error
      # The arguments are in the stack, so there is something to remove.
      assert inspect(stacktrace) =~ @secret

      event = sent(error, stacktrace)

      refute inspect(event) =~ @secret

      assert [%{type: "FunctionClauseError", value: value, stacktrace: %{frames: frames}}] =
               event.exception

      assert value =~ "login/2"
      assert Enum.any?(frames, &(&1.function =~ "login/2"))
    end

    test "the text of an exception that quotes the value is replaced by its type" do
      value = Process.get(:none, %{password: @secret})

      crashes = [
        crash(fn -> {:ok, _} = value end),
        crash(fn -> case value, do: (:none -> :ok) end),
        crash(fn -> Map.fetch!(value, :user) end),
        crash(fn -> Enum.fetch!([value], 1) end),
        crash(fn -> Repo.delete!(%Termelix.Schema.User{id: "gone", username: @secret}) end),
        crash(fn -> Repo.one!(from u in Termelix.Schema.User, where: u.username == ^@secret) end),
        crash(fn -> Plug.Conn.put_resp_header(%Plug.Conn{}, "x-name", @secret <> "\n") end),
        crash(fn ->
          raise Phoenix.ActionClauseError,
            module: __MODULE__,
            function: :create,
            arity: 2,
            args: [%{}, value],
            kind: nil,
            clauses: nil
        end)
      ]

      for {error, stacktrace} <- crashes do
        assert Exception.message(error) =~ @secret
        event = sent(error, stacktrace)
        refute inspect(event) =~ @secret
        assert [%{type: type, value: type}] = event.exception
        assert type == inspect(error.__struct__)
      end
    end

    # The first characters of a file that is not UTF-8 used to go out in this text.
    test "bytes that are not UTF-8 are not quoted" do
      {error, stacktrace} = crash(fn -> Jason.encode!(<<"gr", 0xFC, "n">>) end)
      assert Exception.message(error) =~ "0xFC"
      assert [%{value: "Jason.EncodeError"}] = sent(error, stacktrace).exception

      {error, stacktrace} = crash(fn -> String.to_charlist(<<"gr", 0xFC, "n">>) end)
      assert Exception.message(error) =~ "252"
      assert [%{value: "UnicodeConversionError"}] = sent(error, stacktrace).exception
    end

    test "other exceptions keep their text" do
      {error, stacktrace} = crash(fn -> raise "the pool is empty" end)
      assert [%{value: "the pool is empty"}] = sent(error, stacktrace).exception
    end

    test "a message with a stack trace loses the arguments, too" do
      event =
        Sentry.Event.create_event(
          message: "Uncaught throw",
          stacktrace: [{__MODULE__, :login, ["alice", @secret], [file: ~c"x.ex", line: 1]}]
        )

      assert inspect(event) =~ @secret
      refute inspect(ErrorReporting.before_send(event)) =~ @secret
    end

    test "a message the app sends itself stays as it is" do
      event =
        Sentry.Event.create_event(
          message: "host alarm SET: /data",
          fingerprint: ["host-alarm", "/data"],
          extra: %{mount: "/data"}
        )

      assert ErrorReporting.before_send(event) == event
    end
  end

  # Sentry builds these events itself, so the test sees the text, the `crash_reason` and the
  # fingerprint of the installed version.
  describe "values in the report of an exit or a throw" do
    @describetag :capture_log
    @everything [limit: :infinity, printable_limit: :infinity]

    defmodule CrashingPlug do
      use Sentry.PlugCapture

      def init(opts), do: opts
      def call(_conn, crash), do: crash.()
    end

    setup do
      :ok = ErrorReporting.set_enabled(true)
      test = self()

      # Sentry runs the callback only with a DSN. It returns nil, so nothing is sent.
      Sentry.put_config(:dsn, "http://public@127.0.0.1:1/1")

      Sentry.put_config(:before_send, fn event ->
        send(test, {:event, event, ErrorReporting.before_send(event)})
        nil
      end)

      on_exit(fn ->
        Sentry.put_config(:dsn, nil)
        Sentry.put_config(:before_send, {ErrorReporting, :before_send})
      end)
    end

    defp failing_call, do: GenServer.call(:nobody, {:enqueue, %{text: @secret}})

    defp crash_agent(crash, opts \\ []) do
      {:ok, agent} = Agent.start(fn -> nil end, opts)
      Agent.cast(agent, fn _state -> crash.() end)
    end

    defp reported do
      assert_receive {:event, event, sent}, 1_000
      # The value is in the event, so there is something to remove.
      assert inspect(event, @everything) =~ @secret
      refute inspect(sent, @everything) =~ @secret
      assert sent.fingerprint == ["{{ default }}"]
      assert [%{stacktrace: %{frames: [_ | _]}}] = sent.threads
      sent.message.formatted
    end

    test "a request that exits keeps the reason and the name of the call" do
      assert {:noproc, _} = catch_exit(CrashingPlug.call(nil, &failing_call/0))
      assert reported() == "Uncaught exit: :noproc in GenServer.call"
    end

    test "a request that throws keeps the first word" do
      assert {:found, _} = catch_throw(CrashingPlug.call(nil, fn -> throw({:found, @secret}) end))
      assert reported() == "Uncaught throw: :found"

      assert @secret = catch_throw(CrashingPlug.call(nil, fn -> throw(@secret) end))
      assert reported() == "Uncaught throw"
    end

    test "a process that exits out of a call loses the arguments" do
      crash_agent(&failing_call/0)
      assert reported() == "Uncaught exit: :noproc in GenServer.call"
    end

    # The key in `Termelix.SSH.ConnRegistry` is a digest over the password of the host.
    test "a process keeps the registry it is in and loses the key" do
      name = {:via, Registry, {Termelix.SSH.ConnRegistry, @secret, %{owner_id: "alice"}}}
      crash_agent(fn -> exit({:refused, "10.0.0.1"}) end, name: name)
      assert reported() == "GenServer Termelix.SSH.ConnRegistry terminating: :refused"
    end

    test "a task loses the value it threw" do
      Task.Supervisor.start_child(Termelix.TaskSupervisor, fn -> throw(@secret) end)
      assert reported() == "Task terminating: :nocatch"
    end
  end

  test "a download that the SSH host broke off is not reported" do
    :ok = ErrorReporting.set_enabled(true)
    event = Sentry.Event.transform_exception(TermelixWeb.DownloadAborted.exception(:closed), [])
    assert ErrorReporting.before_send(event) == nil
  end

  test "the sentry config routes events through the gate" do
    assert Application.get_env(:sentry, :before_send) == {ErrorReporting, :before_send}
  end

  describe "record_decision/3 (consent + audit, atomically)" do
    setup do
      {:ok, user, _admin?} = Termelix.Accounts.register_user("consent-admin", "a long passphrase")
      %{user: user}
    end

    test "persists the decision and its audit row together", %{user: user} do
      assert {:ok, %{enabled: true, decided: true}} =
               ErrorReporting.record_decision(user, true, %{ip_address: "127.0.0.1"})

      assert ErrorReporting.enabled?()

      %{logs: [row]} =
        Termelix.Audit.list_page(%{
          filters: %{action: "error_reporting_enable"},
          limit: 10,
          offset: 0
        })

      assert row.userId == user.id
      assert row.resourceType == "settings"
      assert row.ipAddress == "127.0.0.1"
      assert row.details =~ ~s("enabled":true)
      assert row.details =~ ~s("previous")
    end

    test "a failed audit write rolls the consent change back", %{user: _user} do
      # userId is NOT NULL, so an actor without an id makes the audit insert fail —
      # the transaction must roll back and leave the consent state untouched.
      assert {:error, _reason} =
               ErrorReporting.record_decision(%{id: nil, username: nil}, true)

      assert %{enabled: false, decided: false} = ErrorReporting.status()

      %{total: 0} =
        Termelix.Audit.list_page(%{
          filters: %{action: "error_reporting_enable"},
          limit: 1,
          offset: 0
        })
    end
  end
end
