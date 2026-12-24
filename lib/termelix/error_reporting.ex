defmodule Termelix.ErrorReporting do
  @moduledoc """
  Opt-in gate for Sentry error reporting.

  Reporting is **off by default**: even with a `SENTRY_DSN` configured, every event is
  dropped by `before_send/1` (wired via `config :sentry, :before_send`) until an admin has
  opted in. The choice is one persisted setting (`#{inspect("sentry_error_reporting")}` in
  `Termelix.Settings`) with three states: absent — nobody has decided yet (the SPA prompts
  the first admin who logs in), `"true"` — opted in, `"false"` — explicitly opted out. The
  admin settings panel can flip it in both directions at runtime; no restart is needed
  because the gate is evaluated per event.

  `before_send/1` runs inside Sentry's capture path — including during early boot or a
  crashing supervision tree — so the setting read must never raise: any failure (Repo not
  started, table missing) counts as "not enabled" and the event is dropped.

  It also removes the values an event picks up from the crash itself. The request scrubbers in
  `TermelixWeb.Endpoint` cover the request, not the arguments of the function that failed, the
  text of the exception or the reason of an exit, and all three can hold a password or the
  content of a file.
  """

  @setting_key "sentry_error_reporting"

  # The text of these exceptions quotes the value that did not fit. The event keeps the type and
  # the stack, which is enough to find the line. Types are compared by name because that is what
  # a Sentry event holds.
  @value_in_text MapSet.new([
                   "BadArityError",
                   "BadBooleanError",
                   "BadFunctionError",
                   "BadMapError",
                   "BadStructError",
                   "CaseClauseError",
                   "Ecto.CastError",
                   "Ecto.ChangeError",
                   "Ecto.InvalidChangesetError",
                   "Ecto.MultipleResultsError",
                   "Ecto.NoResultsError",
                   "Ecto.Query.CastError",
                   "Ecto.StaleEntryError",
                   "Enum.OutOfBoundsError",
                   "ErlangError",
                   "Jason.DecodeError",
                   "Jason.EncodeError",
                   "KeyError",
                   "MatchError",
                   "Phoenix.ActionClauseError",
                   "Plug.Conn.InvalidHeaderError",
                   "Protocol.UndefinedError",
                   "TryClauseError",
                   "UnicodeConversionError",
                   "WithClauseError"
                 ])

  # What may stay of a message about a crash: names that are written in the code. The process is
  # `GenServer Termelix.Name` or `GenServer {Termelix.Registry, key, value}`, the reason is
  # `:word`, `{:word, value}` or `{:word, {Module, :function, [arguments]}}`.
  @process ~r/\A(GenServer|Task|:gen_statem)(?: \{?([A-Z][\w.]*))?/
  @exit_reason ~r/\A\{?:(\w+)(?:, \{(:?[\w.]+), :(\w+), \[)?/

  @doc """
  The current opt-in state: `%{enabled, decided, available}`. `available` is whether a
  Sentry DSN is configured at all — without one there is nothing to opt in to, so the SPA
  neither prompts nor offers the toggle (the stored decision is kept for when a DSN
  appears).
  """
  @spec status() :: %{enabled: boolean(), decided: boolean(), available: boolean()}
  def status do
    base =
      case safe_get() do
        "true" -> %{enabled: true, decided: true}
        "false" -> %{enabled: false, decided: true}
        _ -> %{enabled: false, decided: false}
      end

    Map.put(base, :available, available?())
  end

  @doc "Whether a Sentry DSN is configured (reporting can actually go somewhere)."
  @spec available?() :: boolean()
  def available? do
    case Application.get_env(:sentry, :dsn) do
      dsn when is_binary(dsn) -> String.trim(dsn) != ""
      _ -> false
    end
  end

  @doc "Whether events may currently be sent."
  @spec enabled?() :: boolean()
  def enabled?, do: safe_get() == "true"

  @doc """
  Persist an explicit opt-in/opt-out decision **atomically with its audit record**: the
  previous state is read, the setting written, and the consent audit row inserted in one
  transaction. A failed audit write rolls the whole change back — no applied consent
  change can go unaudited — and reading the previous state inside the same transaction
  makes each row's previous/new pair race-free (SQLite serializes writers).

  `user` is the acting admin (`id`/`username`); `request_meta` may carry `:ip_address` and
  `:user_agent`. Returns `{:ok, status()}` or `{:error, reason}` with nothing changed.
  """
  @spec record_decision(map(), boolean(), map()) ::
          {:ok, %{enabled: boolean(), decided: boolean(), available: boolean()}}
          | {:error, term()}
  def record_decision(user, enabled, request_meta \\ %{}) when is_boolean(enabled) do
    action = if enabled, do: "error_reporting_enable", else: "error_reporting_disable"

    result =
      Termelix.Repo.transaction(fn ->
        previous = status()
        set_enabled(enabled)

        Termelix.Audit.record_strict!(%{
          userId: user.id,
          username: user.username || user.id,
          action: action,
          resourceType: "settings",
          resourceId: @setting_key,
          resourceName: "Sentry error reporting",
          details:
            Jason.encode!(%{
              enabled: enabled,
              previous: Map.take(previous, [:enabled, :decided])
            }),
          ipAddress: request_meta[:ip_address],
          userAgent: request_meta[:user_agent],
          success: true
        })

        status()
      end)

    with {:ok, _status} <- result do
      # The in-transaction invalidation leaves a window where a concurrent reader
      # re-caches the pre-commit value; invalidating again AFTER the commit closes it —
      # otherwise the gate could keep honoring the old consent state indefinitely.
      Termelix.Settings.invalidate_cache(@setting_key)
      result
    end
  rescue
    # Repo.transaction re-raises after rolling back; the change did not happen.
    error -> {:error, error}
  end

  @doc """
  Low-level setter used by `record_decision/3` (and unit tests). Product code must go
  through `record_decision/3` so the change is audited.
  """
  @spec set_enabled(boolean()) :: :ok
  def set_enabled(enabled) when is_boolean(enabled) do
    Termelix.Settings.put_value(@setting_key, to_string(enabled))
    :ok
  end

  @doc """
  Sentry `before_send` callback: when reporting is enabled, pass the event on without the
  function arguments and quoted values it picked up. Drop it (return nil) otherwise.
  """
  @spec before_send(Sentry.Event.t()) :: Sentry.Event.t() | nil
  # The SSH host went away during a download. That is in the log and is not a defect here.
  def before_send(%{original_exception: %TermelixWeb.DownloadAborted{}}), do: nil

  def before_send(event) do
    if enabled?(), do: remove_values(event), else: nil
  end

  # An exception carries its stack itself, a plain message carries it in `threads`.
  defp remove_values(event) do
    event
    |> map_items(:exception, &(&1 |> remove_vars() |> remove_text()))
    |> map_items(:threads, &remove_vars/1)
    |> remove_exit_reason()
  end

  defp map_items(event, key, fun) do
    case event do
      %{^key => [_ | _] = items} -> %{event | key => Enum.map(items, fun)}
      _ -> event
    end
  end

  defp remove_vars(%{stacktrace: %{frames: [_ | _] = frames} = stacktrace} = item) do
    frames =
      Enum.map(frames, fn
        %{vars: _} = frame -> %{frame | vars: %{}}
        frame -> frame
      end)

    %{item | stacktrace: %{stacktrace | frames: frames}}
  end

  defp remove_vars(item), do: item

  defp remove_text(%{type: type, value: _} = exception) do
    if MapSet.member?(@value_in_text, type), do: %{exception | value: type}, else: exception
  end

  defp remove_text(exception), do: exception

  # Sentry writes the message of these two sources from the reason of an exit, and a failed
  # `GenServer.call/3` has its arguments in there. The logger repeats them in `crash_reason` and
  # in the fingerprint. Without one, Sentry groups by the stack. The messages the app sends
  # itself have no source and a fixed text.
  defp remove_exit_reason(%{source: source, message: %{formatted: text}} = event)
       when source in [:plug, :logger] do
    {reason, extra} = Map.pop(event.extra, :crash_reason, "")
    message = %Sentry.Interfaces.Message{formatted: crash_text(text, reason)}
    %{event | message: message, extra: extra, fingerprint: ["{{ default }}"]}
  end

  defp remove_exit_reason(event), do: event

  defp crash_text("Uncaught exit - " <> reason, _), do: "Uncaught exit" <> reason_text(reason)
  defp crash_text("Uncaught throw - " <> reason, _), do: "Uncaught throw" <> reason_text(reason)

  defp crash_text(text, reason) do
    case Regex.run(@process, text, capture: :all_but_first) do
      nil -> "Uncaught exit" <> reason_text(reason)
      process -> Enum.join(process, " ") <> " terminating" <> reason_text(reason)
    end
  end

  defp reason_text(reason) do
    case Regex.run(@exit_reason, reason, capture: :all_but_first) do
      nil -> ""
      [word] -> ": :#{word}"
      [word, module, function] -> ": :#{word} in #{module}.#{function}"
    end
  end

  # A gate failure must never take down (or recurse into) the capture path.
  defp safe_get do
    Termelix.Settings.get_value(@setting_key)
  rescue
    _ -> nil
  catch
    _, _ -> nil
  end
end
