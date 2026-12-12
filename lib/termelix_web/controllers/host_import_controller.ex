defmodule TermelixWeb.HostImportController do
  @moduledoc """
  The host import routes the SPA's import menu calls: `POST /host/bulk-import` (a Termix JSON host
  file) and `POST /host/ssh-config-import` (an OpenSSH client config). The work is in
  `TermelixWeb.HostImport`. Also the export its export menu calls, `GET /host/db/hosts/export`
  (`TermelixWeb.HostExport`), whose output the bulk import reads back.

  Both answer 200 with `{message, success, updated, skipped, failed, errors}` even when some hosts
  fail, because the rest were written. A body that cannot be imported at all is a 400 (a 413 for an
  SSH config over 1 MB) with the usual `{error}` envelope.
  """
  use Phoenix.Controller, formats: [:json]

  import TermelixWeb.ControllerHelpers

  alias TermelixWeb.{HostExport, HostImport}

  # GET /host/db/hosts/export[?share=1]
  #
  # Never contains a secret, in either mode. See `TermelixWeb.HostExport`.
  def export(conn, params) do
    json(conn, HostExport.export(conn.assigns.current_user_id, share?(params["share"])))
  end

  defp share?(value), do: value in ["1", "true"]

  # POST /host/bulk-import
  def bulk_import(conn, params) do
    conn.assigns.current_user_id |> HostImport.bulk(params) |> respond(conn)
  end

  # POST /host/ssh-config-import
  def ssh_config_import(conn, params) do
    conn.assigns.current_user_id |> HostImport.ssh_config(params) |> respond(conn)
  end

  defp respond({:ok, results}, conn), do: json(conn, results)
  defp respond({:error, status, message}, conn), do: error(conn, status, message)
end
