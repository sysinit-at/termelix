defmodule Termelix.Repo.Migrations.ClearStoredSessionTokensTest do
  @moduledoc """
  The migration removes the tokens that older releases stored, and the sessions stay signed in.
  """
  use Termelix.DataCase, async: false

  alias Termelix.{Accounts, Repo}
  alias Termelix.Repo.Migrations.ClearStoredSessionTokens
  alias Termelix.Schema.Session

  # Migrations live outside the compile path, so load the module here.
  @compile {:no_warn_undefined, ClearStoredSessionTokens}
  @version 20_261_222_160_000
  @file_name "priv/repo/migrations/#{@version}_clear_stored_session_tokens.exs"

  setup_all do
    unless Code.ensure_loaded?(ClearStoredSessionTokens),
      do: Code.require_file(Path.join(File.cwd!(), @file_name))

    :ok
  end

  test "a session of an older release loses its stored token and stays valid" do
    {:ok, user, _} = Accounts.register_user("alice", "correct horse battery staple")
    {:ok, token, session} = Accounts.create_session(user, "web", "test", 3600)
    session |> Ecto.Changeset.change(jwtToken: token) |> Repo.update!()

    Ecto.Migration.Runner.run(
      Repo,
      Repo.config(),
      @version,
      ClearStoredSessionTokens,
      :forward,
      :up,
      :up,
      log: false
    )

    assert Repo.get(Session, session.id).jwtToken == ""
    assert {:ok, %{user: %{id: id}}} = Accounts.verify_token(token)
    assert id == user.id
  end
end
