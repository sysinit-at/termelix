defmodule TermelixWeb.AgentScriptControllerTest do
  @moduledoc """
  `GET /agent/tmx` and `GET /agent/tmx.sha256`: an agent host installs the CLI from the server
  and checks it with `sha256sum -c`, so the checksum must be of exactly the bytes served.
  """
  use TermelixWeb.ConnCase, async: true

  alias TermelixWeb.AgentScriptController

  @source Path.expand("../../../priv/agent/tmx", __DIR__)

  test "serves the script without a key, typed, with its checksum as the ETag" do
    conn = get(build_conn(), "/agent/tmx")

    assert conn.status == 200
    assert [type] = get_resp_header(conn, "content-type")
    assert type =~ "text/x-shellscript"

    sha = :sha256 |> :crypto.hash(conn.resp_body) |> Base.encode16(case: :lower)
    assert get_resp_header(conn, "x-checksum-sha256") == [sha]
    assert get_resp_header(conn, "etag") == [~s("#{sha}")]
    assert String.starts_with?(conn.resp_body, "#!/usr/bin/env bash\n")
  end

  test "the served copy names the server version, the repo copy says dev" do
    body = build_conn() |> get("/agent/tmx") |> response(200)
    version = AgentScriptController.version()

    assert body =~ ~s(TMX_VERSION="#{version}")
    refute body =~ ~s(TMX_VERSION="dev")
    assert File.read!(@source) =~ ~s(TMX_VERSION="dev")
  end

  test "a matching If-None-Match is a 304 with no body" do
    etag = build_conn() |> get("/agent/tmx") |> get_resp_header("etag") |> hd()

    conn = build_conn() |> put_req_header("if-none-match", etag) |> get("/agent/tmx")

    assert conn.status == 304
    assert conn.resp_body == ""
  end

  test "tmx.sha256 is the line sha256sum -c reads, for the bytes /agent/tmx serves" do
    body = build_conn() |> get("/agent/tmx") |> response(200)
    sums = build_conn() |> get("/agent/tmx.sha256") |> response(200)

    sha = :sha256 |> :crypto.hash(body) |> Base.encode16(case: :lower)
    assert sums == "#{sha}  tmx\n"
  end

  @tag :tmp_dir
  test "the downloaded pair verifies with the system checksum tool, and the script runs",
       %{tmp_dir: dir} do
    File.write!(Path.join(dir, "tmx"), build_conn() |> get("/agent/tmx") |> response(200))

    File.write!(
      Path.join(dir, "tmx.sha256"),
      build_conn() |> get("/agent/tmx.sha256") |> response(200)
    )

    {tool, args} =
      if System.find_executable("sha256sum"),
        do: {"sha256sum", ["-c", "tmx.sha256"]},
        else: {"shasum", ["-a", "256", "-c", "tmx.sha256"]}

    assert {out, 0} = System.cmd(tool, args, cd: dir, stderr_to_stdout: true)
    assert out =~ "tmx: OK"

    {version, 0} = System.cmd("bash", [Path.join(dir, "tmx"), "version"])
    assert version == "tmx #{AgentScriptController.version()}\n"
  end

  test "the script carries no credential" do
    script = File.read!(@source)

    # An API key or a ticket-derived key, as `Termelix.ApiKeys` mints them.
    refute script =~ ~r/tmxk?_[A-Za-z0-9_-]{20,}/
    refute script =~ ~r/(password|secret)\s*=/i
  end

  test "bin/tmx points at the canonical copy" do
    link = Path.expand("../../../bin/tmx", __DIR__)
    assert File.read_link!(link) == "../priv/agent/tmx"
  end
end
