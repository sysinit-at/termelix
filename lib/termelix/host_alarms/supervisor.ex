defmodule Termelix.HostAlarms.Supervisor do
  @moduledoc """
  A dedicated, one-child restart boundary for `Termelix.HostAlarms`.

  `HostAlarms` used to sit directly in `Termelix.Application`'s `runtime_supervisor`
  `:one_for_one` children list, sharing its restart budget (10 restarts / 60 s) with roughly
  25 other, otherwise unrelated services. It stops with `{:stop, :normal, state}` whenever it
  loses its alarm handler (`handle_info({:gen_event_EXIT, ...}, ...)`  in `Termelix.HostAlarms`),
  and a `:one_for_one` supervisor still counts a `:permanent` child's `:normal` exit toward its
  restart intensity — so a flapping shared `:alarm_handler` manager could exhaust that SHARED
  budget and, once exceeded, take every terminal session, tunnel, and the Endpoint down with
  it, none of which have anything to do with disk-space monitoring.

  Wrapping `HostAlarms` here gives it its own, tighter budget instead: a flapping manager
  exhausts THIS supervisor first. Once its own `max_restarts` is exceeded it terminates and
  reports exactly once to its parent — one restart charged against the shared budget, not
  N — leaving every sibling untouched.
  """
  use Supervisor

  # Deliberately tighter than the shared runtime_supervisor's 10/60: this boundary exists
  # precisely so a flapping alarm manager burns ITS OWN budget fast and stops, rather than
  # slowly eating the shared one alongside everything else.
  @max_restarts 5
  @max_seconds 30

  @doc """
  Starts the boundary. `opts` are `Termelix.HostAlarms`'s own start options
  (`:manager`, `:data_dir`, `:name`, `:configure_os_mon?`) plus this supervisor's own
  `:supervisor_name` (default `#{inspect(__MODULE__)}`) — kept separate from `:name` so a
  caller naming its `HostAlarms` instance (every test in `host_alarms_test.exs` does) never
  collides with naming this wrapper.
  """
  def start_link(opts \\ []) do
    {supervisor_name, host_alarms_opts} = Keyword.pop(opts, :supervisor_name, __MODULE__)
    Supervisor.start_link(__MODULE__, host_alarms_opts, name: supervisor_name)
  end

  @impl true
  def init(host_alarms_opts) do
    Supervisor.init([{Termelix.HostAlarms, host_alarms_opts}],
      strategy: :one_for_one,
      max_restarts: @max_restarts,
      max_seconds: @max_seconds
    )
  end
end
