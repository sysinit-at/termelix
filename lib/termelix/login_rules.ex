defmodule Termelix.LoginRules do
  @moduledoc """
  The admin view of the five login rules: read them as one map and update them with
  validation. The rules themselves are enforced where sessions are made and checked
  (`Termelix.Accounts`, `TermelixWeb.Plugs.Authenticate`), and read live from
  `Termelix.Settings`.

  | API field            | Setting key            | Default | Range      |
  | -------------------- | ---------------------- | ------- | ---------- |
  | `rememberMeEnabled`  | `remember_me_enabled`  | true    | boolean    |
  | `rememberMeDays`     | `remember_me_days`     | 30      | 1..365     |
  | `sessionMaxHours`    | `session_max_hours`    | 0 (off) | 0..8760    |
  | `sessionIdleMinutes` | `session_idle_minutes` | 0 (off) | 0..10080   |
  | `totpRequired`       | `totp_required`        | false   | boolean    |

  Turning `totpRequired` on is refused unless the acting admin has TOTP. Without that, the
  admin would leave the page in a state where their own next login needs an enrolment, and an
  enrolment can fail (for example while password login is off), which locks them out.
  """
  alias Termelix.Schema.User
  alias Termelix.Settings

  @rules [
    {"rememberMeEnabled", "remember_me_enabled", :boolean},
    {"rememberMeDays", "remember_me_days", {:integer, 1, 365}},
    {"sessionMaxHours", "session_max_hours", {:integer, 0, 8760}},
    {"sessionIdleMinutes", "session_idle_minutes", {:integer, 0, 10_080}},
    {"totpRequired", "totp_required", :boolean}
  ]

  @doc "The current rules, keyed by their API field names."
  @spec get() :: map()
  def get do
    %{
      "rememberMeEnabled" => Settings.remember_me_enabled?(),
      "rememberMeDays" => Settings.remember_me_days(),
      "sessionMaxHours" => Settings.session_max_hours(),
      "sessionIdleMinutes" => Settings.session_idle_minutes(),
      "totpRequired" => Settings.totp_required?()
    }
  end

  @doc """
  Validate and store the rules present in `params` (absent fields keep their value), acting as
  `admin`. Nothing is written unless every given field is valid. Returns the updated rules,
  `{:error, {:invalid, message}}`, or `{:error, :admin_without_totp}`.
  """
  @spec update(map(), User.t()) ::
          {:ok, map()} | {:error, {:invalid, String.t()} | :admin_without_totp}
  def update(params, %User{} = admin) when is_map(params) do
    with {:ok, changes} <- validate(params),
         :ok <- guard_lockout(changes, admin) do
      Enum.each(changes, fn {key, value} -> Settings.put_value(key, to_string(value)) end)
      {:ok, get()}
    end
  end

  defp validate(params) do
    Enum.reduce_while(@rules, {:ok, []}, fn {field, key, type}, {:ok, acc} ->
      case Map.fetch(params, field) do
        :error ->
          {:cont, {:ok, acc}}

        {:ok, value} ->
          case check(type, value) do
            :ok -> {:cont, {:ok, [{key, value} | acc]}}
            {:error, message} -> {:halt, {:error, {:invalid, "#{field} #{message}"}}}
          end
      end
    end)
  end

  defp check(:boolean, value) when is_boolean(value), do: :ok
  defp check(:boolean, _value), do: {:error, "must be true or false"}

  defp check({:integer, min, max}, value) when is_integer(value) and value in min..max//1,
    do: :ok

  defp check({:integer, min, max}, _value),
    do: {:error, "must be a whole number from #{min} to #{max}"}

  defp guard_lockout(changes, %User{totpEnabled: admin_totp}) do
    turning_on? = {"totp_required", true} in changes and not Settings.totp_required?()

    if turning_on? and admin_totp != true,
      do: {:error, :admin_without_totp},
      else: :ok
  end
end
