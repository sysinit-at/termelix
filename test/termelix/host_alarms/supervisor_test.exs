defmodule Termelix.HostAlarms.SupervisorTest do
  @moduledoc """
  `Termelix.HostAlarms` used to sit directly in `runtime_supervisor`'s `:one_for_one`
  children, sharing its restart budget with every other, unrelated service. This pins the
  boundary `Termelix.HostAlarms.Supervisor` exists to add: a flapping alarm manager exhausts
  ONLY this wrapper's own (tighter) budget, and a sibling under a shared parent supervisor is
  never touched by that.
  """
  use ExUnit.Case, async: false

  alias Termelix.HostAlarms

  setup do
    manager = :"alarm_manager_#{unique()}"

    start_supervised!(%{
      id: {:alarm_manager, manager},
      start: {:gen_event, :start_link, [{:local, manager}]}
    })

    %{manager: manager}
  end

  @tag :tmp_dir
  test "a flapping alarm manager exhausts only HostAlarms.Supervisor's own budget", ctx do
    sup_name = :"halarms_sup_#{unique()}"
    host_alarms_name = :"host_alarms_#{unique()}"
    sibling_name = :"sibling_#{unique()}"

    # A minimal stand-in for runtime_supervisor: one HostAlarms.Supervisor plus one unrelated
    # sibling, both `:permanent` under a generous `:one_for_one` budget of its own — generous
    # so THIS outer supervisor's intensity is never the thing under test, only the wrapper's.
    parent_children = [
      {HostAlarms.Supervisor,
       supervisor_name: sup_name,
       name: host_alarms_name,
       manager: ctx.manager,
       data_dir: ctx.tmp_dir,
       configure_os_mon?: false},
      Supervisor.child_spec({Agent, fn -> :sibling end}, id: sibling_name)
    ]

    parent =
      start_supervised!(%{
        id: {:parent, unique()},
        start:
          {Supervisor, :start_link,
           [parent_children, [strategy: :one_for_one, max_restarts: 100, max_seconds: 60]]}
      })

    [sibling_pid] =
      for {id, pid, _type, _mods} <- Supervisor.which_children(parent),
          id == sibling_name,
          do: pid

    sup_pid = Process.whereis(sup_name)
    sup_ref = Process.monitor(sup_pid)

    # Deliver more `:gen_event_EXIT`s than the wrapper's own `max_restarts` (5) tolerates
    # within its `max_seconds` (30) window — each one restarts `HostAlarms` (a `:permanent`
    # child stopping with reason `:normal` still counts toward a `:one_for_one` supervisor's
    # intensity), until the wrapper itself gives up.
    wrapper_down? = flap_until_wrapper_dies(sup_name, sup_ref, _max_attempts = 8)

    assert wrapper_down?, "expected HostAlarms.Supervisor to exhaust its own restart budget"

    # The sibling was never restarted, let alone stopped: same pid, still alive.
    assert Process.alive?(sibling_pid)

    # `parent`'s own generous budget absorbed the wrapper's single exhaustion-report and
    # restarted it — a NEW pid under the same (module-derived) child id — while the sibling
    # is untouched: same id, same pid, exactly as it was before the burst.
    by_id =
      Map.new(Supervisor.which_children(parent), fn {id, pid, _type, _mods} -> {id, pid} end)

    assert by_id[sibling_name] == sibling_pid
    assert is_pid(by_id[Termelix.HostAlarms.Supervisor])
    assert map_size(by_id) == 2
  end

  # Sends one `:gen_event_EXIT` to the CURRENT `HostAlarms` child and waits for either it to
  # restart or the wrapper supervisor to die trying, then repeats. Every wait is a
  # `Process.monitor` + `receive`, never a sleep: the child's own `:DOWN` proves the
  # supervisor has already reacted to that EXIT (restarted it or begun exiting itself) by the
  # time the next iteration reads `which_children/1`, and the wrapper's `:DOWN` (checked in
  # the SAME receive, so it can never be missed regardless of which fires first) ends the loop.
  defp flap_until_wrapper_dies(_sup_name, _sup_ref, 0), do: false

  defp flap_until_wrapper_dies(sup_name, sup_ref, attempts_left) do
    case Process.whereis(sup_name) do
      nil ->
        # Already gone from a previous iteration's restart — give its own :DOWN a moment to
        # land if it hasn't already been consumed.
        receive do
          {:DOWN, ^sup_ref, :process, _pid, _reason} -> true
        after
          0 -> true
        end

      sup_pid when is_pid(sup_pid) ->
        # `sup_name` can die between the `whereis/1` above and here (its own budget just
        # exhausted from a prior iteration's restart) — a `GenServer.call` to a supervisor
        # that's mid-exit raises `:noproc`, which reads the same as "already gone" here.
        case safe_which_children(sup_name) do
          [{Termelix.HostAlarms, child_pid, _, _}] when is_pid(child_pid) ->
            child_ref = Process.monitor(child_pid)
            send(child_pid, {:gen_event_EXIT, {HostAlarms.Handler, child_pid}, :test_flap})

            receive do
              {:DOWN, ^sup_ref, :process, _pid, _reason} ->
                true

              {:DOWN, ^child_ref, :process, ^child_pid, _reason} ->
                flap_until_wrapper_dies(sup_name, sup_ref, attempts_left - 1)
            after
              1_000 -> false
            end

          _ ->
            receive do
              {:DOWN, ^sup_ref, :process, _pid, _reason} -> true
            after
              1_000 -> false
            end
        end
    end
  end

  defp safe_which_children(sup_name) do
    Supervisor.which_children(sup_name)
  catch
    :exit, _ -> []
  end

  defp unique, do: System.unique_integer([:positive])
end
