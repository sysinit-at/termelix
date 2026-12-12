defmodule TermelixWeb.SftpPolicy do
  @moduledoc """
  The human connect policy for the file manager's data calls (`listFiles`, `uploadFileStream`,
  ...), as a plug function.

  With the kill switch off this is one cached settings read and nothing else, so the macOS
  client, which skips `connect`, behaves exactly as before. With it on, a live open marker for
  (user, auth session, host) passes and is renewed. Without one the call runs the policy itself:
  a live grace writes the marker (a client may skip `connect`), anything else answers the same
  403 `connect` gives. This is not a step-up on reads: a session that opened through `connect`
  keeps browsing for as long as it stays active.

  Two callers: `TermelixWeb.FileManagerController`'s plug for every data call, and
  `TermelixWeb.Plugs.UploadMultipart`, which runs it on the fields before the upload's file part
  so a refused upload is not read.
  """
  import Phoenix.Controller, only: [json: 2]
  import Plug.Conn
  import TermelixWeb.ControllerHelpers, only: [auth_session_id: 1]

  alias Termelix.ConnectPolicy
  alias Termelix.ConnectPolicy.StepUp, as: StepUpPolicy
  alias Termelix.Hosts
  alias Termelix.Settings
  alias Termelix.StepUp

  @doc "The conn unchanged when the call may proceed, or a halted conn with the policy's answer."
  @spec check(Plug.Conn.t()) :: Plug.Conn.t()
  def check(conn) do
    if Settings.human_step_up_enabled?(), do: enforce(conn), else: conn
  end

  defp enforce(conn) do
    user_id = conn.assigns.current_user_id
    sid = auth_session_id(conn)

    with {:ok, host_id} <- parse_int(session_id(conn.params["sessionId"])),
         %{} = host <- Hosts.get_for_user(host_id, user_id),
         true <- StepUpPolicy.applies?(host),
         false <- StepUp.touch_open(user_id, sid, host.id) do
      case ConnectPolicy.check(conn.assigns.current_user, host, :sftp, auth_session_id: sid) do
        :ok ->
          StepUp.mark_open(user_id, sid, host.id)
          conn

        answer ->
          conn
          |> put_status(ConnectPolicy.status(answer))
          |> json(ConnectPolicy.error_body(answer))
          |> halt()
      end
    else
      _ -> conn
    end
  end

  # `sessionId[a]=1` arrives as a map. Such a value is no host id: the call goes on to the
  # controller, which answers 400.
  defp session_id(id) when is_binary(id), do: id
  defp session_id(id) when is_integer(id), do: Integer.to_string(id)
  defp session_id(_id), do: ""

  defp parse_int(s) do
    case Integer.parse(s) do
      {n, ""} -> {:ok, n}
      _ -> {:error, :missing}
    end
  end
end
