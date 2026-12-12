defmodule Termelix.DataCase do
  @moduledoc """
  This module defines the setup for tests requiring
  access to the application's data layer.

  You may define functions here to be used as helpers in
  your tests.

  Finally, if the test case interacts with the database,
  we enable the SQL sandbox, so changes done to the database
  are reverted at the end of every test. If you are using
  PostgreSQL, you can even run database tests asynchronously
  by setting `use Termelix.DataCase, async: true`, although
  this option is not recommended for other databases.
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      alias Termelix.Repo

      import Ecto
      import Ecto.Changeset
      import Ecto.Query
      import Termelix.DataCase
    end
  end

  setup tags do
    Termelix.DataCase.setup_sandbox(tags)
    :ok
  end

  @doc """
  Sets up the sandbox based on the test tags.
  """
  def setup_sandbox(tags) do
    # The rate limiter is a VM-global named ETS table owned for the node's lifetime by
    # `Termelix.EtsOwner`, so its buckets (login/registration/TOTP) now persist across the
    # whole test run instead of churning per-connection. Clear it before each test so the
    # per-IP registration/login budgets don't leak between tests and trip spurious 429s.
    Termelix.RateLimiter.reset_all()

    # The DB-backed login-protection cache is likewise a VM-global named ETS table; its DB rows
    # are rolled back by the sandbox, but the cache entries would leak between tests. Reset it
    # for the same reason.
    Termelix.LoginProtection.Cache.reset_all()

    pid = Ecto.Adapters.SQL.Sandbox.start_owner!(Termelix.Repo, shared: not tags[:async])
    on_exit(fn -> Ecto.Adapters.SQL.Sandbox.stop_owner(pid) end)
  end

  @doc """
  A helper that transforms changeset errors into a map of messages.

      assert {:error, changeset} = Accounts.create_user(%{password: "short"})
      assert "password is too short" in errors_on(changeset).password
      assert %{password: ["password is too short"]} = errors_on(changeset)

  """
  def errors_on(changeset) do
    Ecto.Changeset.traverse_errors(changeset, fn {message, opts} ->
      Regex.replace(~r"%{(\w+)}", message, fn _, key ->
        opts |> Keyword.get(String.to_existing_atom(key), key) |> to_string()
      end)
    end)
  end
end
