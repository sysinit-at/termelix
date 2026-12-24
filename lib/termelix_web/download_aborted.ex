defmodule TermelixWeb.DownloadAborted do
  @moduledoc """
  Raised when the SSH host stops delivering a file whose response headers are already sent.

  The status can no longer change, so the only way to tell the client is to end the connection
  without the chunk that marks a complete body. Bandit does that when the request process
  raises, and logs the message.

  It is an operational failure and not a defect, so `Termelix.ErrorReporting` does not report it.
  """
  defexception [:message]

  @impl true
  def exception(reason) do
    %__MODULE__{message: "the SSH host stopped sending the file: #{inspect(reason)}"}
  end
end
