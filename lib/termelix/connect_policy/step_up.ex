defmodule Termelix.ConnectPolicy.StepUp do
  @moduledoc """
  The step-up provider of `Termelix.ConnectPolicy`.

  Applies when the kill switch `human_step_up_enabled` is on and the host is protected by the
  web-approval tri-state (`requireWebApproval`, `nil` defers to `web_approval_default_on`). Then
  the caller's auth session needs a live grace for the host (`Termelix.StepUp`), written by
  `POST /users/step-up`. Without one the answer names the method the user can prove presence
  with: `"totp"` when TOTP is on, else `"password"`. A user with neither (an OIDC account without
  TOTP) gets `{:error, :no_step_up_method}`, so the door stays closed.

  A user whose vault is sealed (no DEK) gets `{:error, :data_locked}` before any method is named:
  the TOTP secret and the password hash are both sealed under that DEK, so a step-up could not
  succeed, and every try would only spend an attempt. The terminal and tunnel doors answer the
  same "Encrypted data is locked" for a sealed host.
  """
  @behaviour Termelix.ConnectPolicy

  alias Termelix.Accounts
  alias Termelix.Crypto.UserKeyManager
  alias Termelix.Schema.User
  alias Termelix.Settings
  alias Termelix.StepUp

  @impl true
  def check(user, host, _door, ctx) do
    if applies?(host) do
      require_grace(user, host, ctx)
    else
      :ok
    end
  end

  @doc "Whether step-up guards `host` right now (kill switch on and host protected)."
  @spec applies?(map() | nil) :: boolean()
  def applies?(nil), do: false
  def applies?(host), do: Settings.human_step_up_enabled?() and protected?(host)

  @doc "The method `user` steps up with: `{:ok, \"totp\" | \"password\"}` or `{:error, :no_step_up_method}`."
  @spec method(User.t()) :: {:ok, String.t()} | {:error, :no_step_up_method}
  def method(%User{totpEnabled: true}), do: {:ok, "totp"}

  def method(%User{passwordHash: hash}) when is_binary(hash) do
    if String.trim(hash) != "", do: {:ok, "password"}, else: {:error, :no_step_up_method}
  end

  def method(%User{}), do: {:error, :no_step_up_method}

  defp require_grace(user, host, ctx) do
    user = resolve_user(user)

    cond do
      is_nil(user) ->
        {:error, :user_not_found}

      StepUp.has_grace?(user.id, ctx[:auth_session_id], host.id) ->
        :ok

      not vault_open?(user.id) ->
        {:error, :data_locked}

      true ->
        case method(user) do
          {:ok, method} -> {:step_up_required, %{hostId: host.id, method: method}}
          {:error, _} = error -> error
        end
    end
  end

  @doc "Whether the user's DEK can be unsealed right now (the vault is open)."
  @spec vault_open?(String.t()) :: boolean()
  def vault_open?(user_id), do: UserKeyManager.try_get_user_dek(user_id) != nil

  defp resolve_user(%User{} = user), do: user
  defp resolve_user(user_id) when is_binary(user_id), do: Accounts.get_user(user_id)

  # Same tri-state as `Termelix.AccessTickets.Approval`: an explicit flag wins, `nil` defers to
  # the global default.
  defp protected?(host) do
    case Map.get(host, :requireWebApproval) do
      true -> true
      false -> false
      _nil -> Settings.web_approval_default_on?()
    end
  end
end
