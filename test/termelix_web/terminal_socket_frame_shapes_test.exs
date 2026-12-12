defmodule TermelixWeb.TerminalSocketFrameShapesTest do
  @moduledoc """
  A frame's `data` is client-controlled JSON. The dispatch clauses read it with `data["..."]`,
  which raises on a list, a string or a number, and a raise in `handle_in/2` kills the socket
  process. These tests send frames whose JSON is valid but whose shapes are not what the
  protocol expects, and require an answer instead of a crash.

  No frame here can make the socket dial out: the ad-hoc `hostConfig` shape (`ip` and
  `username` together) is never generated, and the user owns no hosts.
  """
  use Termelix.DataCase, async: false
  use ExUnitProperties

  alias Termelix.Accounts
  alias TermelixWeb.TerminalSocket

  setup do
    {:ok, user, _} =
      Accounts.register_user("shape-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, state} = TerminalSocket.init(%{user_id: user.id})
    %{state: state}
  end

  defp send_frame(frame, state) do
    TerminalSocket.handle_in({Jason.encode!(frame), [opcode: :text]}, state)
  end

  # A push carries one frame or a list of them.
  defp decoded(frames), do: for({:text, json} <- List.wrap(frames), do: Jason.decode!(json))

  defp error_messages(frames) do
    for %{"type" => "error", "message" => m} <- decoded(frames), do: m
  end

  test "only known capabilities accumulate across frames", %{state: state} do
    unknown = for i <- 1..100, do: "unknown-#{i}"

    for type <- ["bindingResumed", "stepUpRequired"], reduce: state do
      acc ->
        frame = %{type: "ping", data: %{supports: [type | unknown]}}
        assert {:push, _, next} = send_frame(frame, acc)
        assert next.supports == MapSet.put(acc.supports, type)
        next
    end
  end

  describe "shapes that crashed the socket" do
    test "an out-of-range host id gets the same answer as a missing host", %{state: state} do
      for id <- [9_223_372_036_854_775_808, String.duplicate("9", 100)] do
        frame = %{type: "connectToHost", data: %{hostConfig: %{id: id}}}
        assert {:push, frames, _} = send_frame(frame, state)
        assert error_messages(frames) == ["Host not found"]
      end
    end

    test "attachSession with a string as data", %{state: state} do
      assert {:push, frames, _} = send_frame(%{type: "attachSession", data: "x"}, state)
      assert [%{"type" => "sessionExpired"}] = decoded(frames)
    end

    test "connectToHost with a list as data", %{state: state} do
      assert {:push, frames, _} = send_frame(%{type: "connectToHost", data: [1]}, state)
      assert error_messages(frames) == ["Missing host configuration"]
    end

    test "resumeBinding with a number as data", %{state: state} do
      assert {:push, frames, _} = send_frame(%{type: "resumeBinding", data: 5}, state)
      assert error_messages(frames) == ["Missing host configuration"]
    end

    test "connectToHost with a host id that is not a number", %{state: state} do
      frame = %{type: "connectToHost", data: %{hostConfig: %{id: "abc"}}}
      assert {:push, frames, _} = send_frame(frame, state)
      assert error_messages(frames) == ["Host not found"]
    end

    test "connectToHost with a host id that is a list", %{state: state} do
      frame = %{type: "connectToHost", data: %{hostConfig: %{id: [1]}}}
      assert {:push, frames, _} = send_frame(frame, state)
      assert error_messages(frames) == ["Host not found"]
    end

    # The ad-hoc host shape (`ip` + `username`) is the one the properties never generate, because
    # it dials. A wrong-typed port must still end in an answer.
    test "connectToHost ad hoc with a port that is not a number", %{state: state} do
      Application.put_env(:termelix, :await_ready_timeout_ms, 2_000)
      on_exit(fn -> Application.delete_env(:termelix, :await_ready_timeout_ms) end)

      frame = %{
        type: "connectToHost",
        data: %{hostConfig: %{ip: "127.0.0.1", username: "nobody", port: "not-a-port"}}
      }

      assert {:push, frames, _} = send_frame(frame, state)
      assert [message] = error_messages(frames)
      assert message =~ "Failed to connect to host"
    end

    test "resize with a string as data on a bound socket", %{state: state} do
      session = spawn(fn -> Process.sleep(:infinity) end)
      on_exit(fn -> Process.exit(session, :kill) end)

      assert {:ok, _} = send_frame(%{type: "resize", data: "x"}, %{state | session: session})
    end
  end

  test "a bare string is still accepted as input data", %{state: state} do
    session = spawn(fn -> receive_input() end)
    on_exit(fn -> Process.exit(session, :kill) end)

    assert {:ok, _} = send_frame(%{type: "input", data: "ls\r"}, %{state | session: session})
    send(session, {:report, self()})
    assert_receive {:got, {:"$gen_cast", {:input, "ls\r"}}}
  end

  defp receive_input do
    receive do
      {:"$gen_cast", _} = msg ->
        receive do
          {:report, to} -> send(to, {:got, msg})
        end
    end
  end

  @types ~w(connectToHost resumeBinding attachSession listSessions input resize ping disconnect)

  property "no frame shape crashes an unbound socket", %{state: state} do
    check all(
            type <- one_of([member_of(@types), string(:alphanumeric, max_length: 6)]),
            data <- frame_data(),
            max_runs: 300
          ) do
      assert_answers(send_frame(%{type: type, data: data}, state))
    end
  end

  property "no frame shape crashes a socket bound to a session", %{state: state} do
    session = spawn(fn -> Process.sleep(:infinity) end)
    on_exit(fn -> Process.exit(session, :kill) end)
    bound = %{state | session: session}

    check all(
            type <- member_of(~w(input resize ping listSessions)),
            data <- frame_data(),
            max_runs: 200
          ) do
      assert_answers(send_frame(%{type: type, data: data}, bound))
    end
  end

  defp assert_answers(result) do
    assert match?({:ok, _}, result) or match?({:push, _, _}, result),
           "expected an answer, got #{inspect(result)}"
  end

  # --- generators ---------------------------------------------------------------

  defp json_scalar do
    one_of([constant(nil), boolean(), integer(), float(), string(:printable, max_length: 8)])
  end

  # `optional_map/1` over fixed keys, not `map_of/3`: `map_of` must draw unique keys and raises
  # `TooManyDuplicatesError` when the key space is small or the generation size is. The nested
  # keys never include `username`, so a nested map is never the ad-hoc host shape.
  defp json_value do
    tree(json_scalar(), fn child ->
      one_of([
        list_of(child, max_length: 3),
        optional_map(Map.new(~w(a id ip data type), &{&1, child}))
      ])
    end)
  end

  @protocol_keys ~w(sessionId cols rows lastSeq bindingId hostId tmuxSession supports hostConfig
                    data initialPath executeCommand tmuxAttachSession)

  defp frame_data do
    one_of([
      json_value(),
      optional_map(Map.new(@protocol_keys, &{&1, json_value()})),
      fixed_map(%{
        "hostConfig" => optional_map(Map.new(~w(id instanceId name port), &{&1, json_value()}))
      })
    ])
  end
end
