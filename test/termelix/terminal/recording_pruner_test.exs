defmodule Termelix.Terminal.RecordingPrunerTest do
  @moduledoc """
  `test/termelix/terminal/recorder_test.exs`'s "the pruner" block already proves the sweep
  itself (deletes rows and files past the window, refuses to unlink outside the recordings
  directory). This file is about the two ways that sweep used to threaten its OWN survival:
  a Repo failure that `rescue` cannot see, and a per-row DELETE that turns a backlog sweep
  into one round-trip per expired recording.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Hosts, SessionRecordings}
  alias Termelix.Terminal.RecordingPruner

  setup do
    {:ok, user, _} = Accounts.register_user("pruner-#{unique()}", "password-123-abc")

    {:ok, host} =
      Hosts.create_host(user.id, %{
        name: "pruner-host",
        ip: "127.0.0.1",
        port: 22,
        username: "t",
        authType: "password",
        password: "s"
      })

    dir = Path.join(System.tmp_dir!(), "termelix_pruner_#{unique()}")
    on_exit(fn -> File.rm_rf(dir) end)

    %{user: user, host: host, dir: dir}
  end

  defp unique, do: System.unique_integer([:positive])

  describe "surviving a Repo failure" do
    test "an EXIT from the query is caught, not just a raise" do
      # `rescue` alone is half a guard: a Repo pool checkout timeout or a connection that
      # went away mid-query signals by EXITING the caller, which no `rescue` clause sees.
      # `Application.put_env(:termelix, :recording_pruner_query_fun, fun)` stands in for that
      # exact failure without needing a real pool timeout.
      Application.put_env(:termelix, :recording_pruner_query_fun, fn _cutoff ->
        exit({:shutdown, :db_connection_lost})
      end)

      on_exit(fn -> Application.delete_env(:termelix, :recording_pruner_query_fun) end)

      # The real, already-supervised instance (start_link/1 registers under a fixed name) —
      # exercising the actual handle_info(:sweep, ...) → safely_sweep/0 path a scheduled tick
      # takes, not a fresh process built to order.
      pid = Process.whereis(RecordingPruner)
      assert is_pid(pid), "expected Termelix.Terminal.RecordingPruner to be running"

      send(pid, :sweep)
      # Round-trips through the process's own mailbox: by the time this returns, the :sweep
      # message — and whatever it raised or exited on — has already been handled.
      _ = :sys.get_state(pid)

      assert Process.alive?(pid)
    end
  end

  describe "batching the row delete" do
    test "a many-row sweep issues one DELETE statement, not one per row", ctx do
      recordings = Path.join(ctx.dir, "recordings")
      File.mkdir_p!(recordings)

      for i <- 1..25 do
        SessionRecordings.create(%{
          userId: ctx.user.id,
          hostId: ctx.host.id,
          startedAt: DateTime.utc_now() |> DateTime.add(-40 * 86_400) |> DateTime.to_iso8601(),
          recordingPath: Path.join(recordings, "old-#{i}.cast")
        })
      end

      test_pid = self()
      handler_id = "pruner-delete-count-#{unique()}"

      :telemetry.attach(
        handler_id,
        [:termelix, :repo, :query],
        fn _event, _measurements, %{query: query}, _config ->
          if query =~ ~r/DELETE/i and query =~ "session_recordings" do
            send(test_pid, :delete_query)
          end
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler_id) end)

      assert RecordingPruner.sweep(retention_days: 30, data_dir: ctx.dir) == 25
      assert count_messages(:delete_query) == 1

      # The batched statement did the same work a per-row one did: every row and every file
      # gone.
      assert SessionRecordings.list_for_user_with_host(ctx.user.id) == []
      assert Path.wildcard(Path.join(recordings, "*.cast")) == []
    end
  end

  defp count_messages(tag, acc \\ 0) do
    receive do
      ^tag -> count_messages(tag, acc + 1)
    after
      0 -> acc
    end
  end
end
