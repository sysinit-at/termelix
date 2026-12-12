defmodule Termelix.ConnectPolicy do
  @moduledoc """
  Decides whether a HUMAN may open a terminal, SFTP or tunnel session on a host right now.

  Modelled on upstream Termix `67b70f8a`: a list of providers answers, and the strictest answer
  wins (`{:error, _}` beats `{:step_up_required, _}` beats `:ok`). A provider that raises, throws,
  exits or answers something unknown DENIES, with a logged reason: a policy that cannot decide
  must never read as "allowed". See `docs/notes/HUMAN_CONNECT_POLICY.md`.

  Called at session OPEN only (`TermelixWeb.TerminalSocket` `connectToHost`/`resumeBinding`,
  the file-manager `connect`, the tunnel `connect`). Never from `Termelix.SSH.ConnectOpts`,
  which also serves pooled agent I/O: agents have `Termelix.AccessTickets.Approval.gate/2`.

  An ad-hoc connection (no saved host row, `host` is `nil`) has no protection flag to read and
  is allowed.
  """

  require Logger

  alias Termelix.Schema.User

  @type door :: :terminal | :sftp | :tunnel
  @type info :: %{hostId: integer(), method: String.t()}
  @type result :: :ok | {:step_up_required, info()} | {:error, term()}

  @doc """
  A policy provider. `ctx` carries `:auth_session_id`, the `sessions` row of the caller.
  """
  @callback check(User.t() | String.t(), map(), door(), map()) :: result()

  @default_providers [Termelix.ConnectPolicy.StepUp]

  @doc """
  Ask every provider about `user` opening `host` through `door`. `user` is a `%User{}` or a user
  id. Options: `:auth_session_id`.
  """
  @spec check(User.t() | String.t(), map() | nil, door(), keyword()) :: result()
  def check(user, host, door, opts \\ [])

  def check(_user, nil, _door, _opts), do: :ok

  def check(user, host, door, opts) when door in [:terminal, :sftp, :tunnel] do
    ctx = %{auth_session_id: Keyword.get(opts, :auth_session_id)}

    providers()
    |> Enum.map(&ask(&1, user, host, door, ctx))
    |> Enum.reduce(:ok, &strictest/2)
  end

  @doc """
  The HTTP status for a non-`:ok` answer: 423 for a sealed vault (the status the other doors use
  for "Encrypted data is locked"), 403 for everything else.
  """
  @spec status({:step_up_required, info()} | {:error, term()}) :: 403 | 423
  def status({:error, :data_locked}), do: 423
  def status(_answer), do: 403

  @doc "The body every HTTP door sends for a non-`:ok` answer (status from `status/1`)."
  @spec error_body({:step_up_required, info()} | {:error, term()}) :: map()
  def error_body({:step_up_required, %{hostId: host_id, method: method}}),
    do: %{error: "step_up_required", hostId: host_id, method: method}

  def error_body({:error, :data_locked}),
    do: %{error: "Encrypted data is locked", code: "DATA_LOCKED"}

  def error_body({:error, :no_step_up_method}),
    do: %{
      error:
        "This host requires a second check before it opens, and your account has no method " <>
          "for it. Turn on TOTP in your profile, then retry.",
      code: "no_step_up_method"
    }

  def error_body({:error, _reason}),
    do: %{
      error: "Connection blocked by the connect policy. Ask an admin to check the server log."
    }

  @doc "A one-line human message for the same answers, for the terminal socket's `error` frame."
  @spec message({:step_up_required, info()} | {:error, term()}) :: String.t()
  def message({:step_up_required, _info}),
    do: "This host requires a second check before it opens. Update the app, then retry."

  def message({:error, _} = error), do: error_body(error).error

  defp providers,
    do: Application.get_env(:termelix, :connect_policy_providers, @default_providers)

  defp ask(provider, user, host, door, ctx) do
    case provider.check(user, host, door, ctx) do
      :ok ->
        :ok

      {:step_up_required, %{hostId: _, method: _}} = step_up ->
        step_up

      {:error, _reason} = error ->
        error

      other ->
        deny(provider, door, host, "unknown answer #{inspect(other)}")
    end
  rescue
    exception -> deny(provider, door, host, Exception.message(exception))
  catch
    kind, reason -> deny(provider, door, host, inspect({kind, reason}))
  end

  defp deny(provider, door, host, why) do
    Logger.error(
      "connect policy provider #{inspect(provider)} failed for #{door} on host " <>
        "#{inspect(Map.get(host, :id))}, denying: #{why}"
    )

    {:error, {:provider_failed, provider}}
  end

  defp strictest(answer, acc), do: if(rank(answer) > rank(acc), do: answer, else: acc)

  defp rank({:error, _}), do: 3
  defp rank({:step_up_required, _}), do: 2
  defp rank(:ok), do: 1
end
