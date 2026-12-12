defmodule Termelix.Alerts do
  @moduledoc """
  The alerts data layer — the port of Node's `AlertRepository` (`database/repositories/
  alert-repository.ts`). Covers three user-scoped CRUD surfaces (notification channels, alert
  rules with their linked channels, and alert firings) plus the read paths the background
  `Termelix.Alerts.Engine` uses to evaluate rules and fan out notifications.

  Ownership is always enforced by a `user_id` filter (a body `userId` is never trusted upstream).
  Wire rendering (`*_json/1,2`) reproduces the snake_case + `0/1` boolean shape the Node
  repository mappers emit, which the frontend `alerts-api.ts` mappers read.

  FKs are enforced by SQLite: `alert_rules.user_id`/`host_id`, `notification_channels.user_id`,
  `alert_rule_channels.rule_id`/`channel_id`, and `alert_firings.user_id`/`rule_id` all
  reference real rows (`alert_firings.host_id` is a plain integer, not an FK).
  """
  import Ecto.Query, only: [from: 2]

  alias Termelix.Repo
  alias Termelix.Schema.{AlertRule, AlertRuleChannel, AlertFiring, NotificationChannel, Host}

  # --- notification channels --------------------------------------------------

  @doc "A user's notification channels, oldest id first."
  @spec list_notification_channels(String.t()) :: [NotificationChannel.t()]
  def list_notification_channels(user_id) do
    Repo.all(from c in NotificationChannel, where: c.userId == ^user_id, order_by: [asc: c.id])
  end

  @doc "A single channel owned by the user, or nil."
  @spec find_notification_channel_for_user(integer(), String.t()) :: NotificationChannel.t() | nil
  def find_notification_channel_for_user(id, user_id) do
    Repo.get_by(NotificationChannel, id: id, userId: user_id)
  end

  @doc "Create a channel for the user. Returns `{:ok, channel}` with the DB-generated `createdAt`."
  @spec create_notification_channel(map()) :: {:ok, NotificationChannel.t()}
  def create_notification_channel(attrs) do
    {:ok, created} =
      %NotificationChannel{}
      |> Ecto.Changeset.change(%{
        userId: attrs.userId,
        name: attrs.name,
        type: attrs.type,
        config: attrs.config,
        enabled: attrs.enabled
      })
      |> Repo.insert()

    {:ok, Repo.get!(NotificationChannel, created.id)}
  end

  @doc """
  Update an owned channel with the present keys of `changes` (`:name`/`:type`/`:config`/
  `:enabled`). Returns `{:ok, channel}`, or `nil` when the channel is not owned by the user.
  """
  @spec update_notification_channel(integer(), String.t(), map()) ::
          {:ok, NotificationChannel.t()} | nil
  def update_notification_channel(id, user_id, changes) do
    case find_notification_channel_for_user(id, user_id) do
      nil ->
        nil

      channel ->
        {:ok, updated} =
          channel
          |> Ecto.Changeset.change(Map.take(changes, [:name, :type, :config, :enabled]))
          |> Repo.update()

        {:ok, updated}
    end
  end

  @doc "Delete an owned channel. Returns `true` when a row was removed, else `false`."
  @spec delete_notification_channel(integer(), String.t()) :: boolean()
  def delete_notification_channel(id, user_id) do
    {count, _} =
      Repo.delete_all(from c in NotificationChannel, where: c.id == ^id and c.userId == ^user_id)

    count > 0
  end

  # --- alert rules ------------------------------------------------------------

  @doc """
  A user's alert rules (oldest id first), each with its linked channel ids.

  Two queries regardless of rule count — the rules, then every linked channel id for this
  user's rules in one pass, grouped in memory — rather than one `channel_ids_for_rule/1`
  query per rule.
  """
  @spec list_alert_rules(String.t()) :: [{AlertRule.t(), [integer()]}]
  def list_alert_rules(user_id) do
    rules = Repo.all(from r in AlertRule, where: r.userId == ^user_id, order_by: [asc: r.id])

    channel_ids_by_rule =
      Repo.all(
        from rc in AlertRuleChannel,
          join: r in AlertRule,
          on: r.id == rc.ruleId,
          where: r.userId == ^user_id,
          select: {rc.ruleId, rc.channelId}
      )
      |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))

    Enum.map(rules, fn rule -> {rule, Map.get(channel_ids_by_rule, rule.id, [])} end)
  end

  @doc "A single rule owned by the user, or nil."
  @spec find_alert_rule_for_user(integer(), String.t()) :: AlertRule.t() | nil
  def find_alert_rule_for_user(id, user_id) do
    Repo.get_by(AlertRule, id: id, userId: user_id)
  end

  @doc """
  Create a rule and link its channels (only the user's own channels are linked). `attrs` carries
  `:userId`, `:hostId`, `:name`, `:enabled`, `:triggerType`, `:thresholdValue`,
  `:thresholdDurationSeconds`, `:cooldownMinutes`, `:channels`, `:now`. Returns
  `{:ok, rule, linked_channel_ids}`.
  """
  @spec create_alert_rule(map()) :: {:ok, AlertRule.t(), [integer()]}
  def create_alert_rule(attrs) do
    {:ok, created} =
      %AlertRule{}
      |> Ecto.Changeset.change(%{
        userId: attrs.userId,
        hostId: attrs.hostId,
        name: attrs.name,
        enabled: attrs.enabled,
        triggerType: attrs.triggerType,
        thresholdValue: to_float(attrs.thresholdValue),
        thresholdDurationSeconds: attrs.thresholdDurationSeconds,
        cooldownMinutes: attrs.cooldownMinutes,
        createdAt: attrs.now,
        updatedAt: attrs.now
      })
      |> Repo.insert()

    linked = replace_rule_channels(created.id, attrs.userId, attrs.channels)
    {:ok, created, linked}
  end

  @doc """
  Update an owned rule with the present keys of `changes` (same field set as create, plus
  `:now`; `:channels` when present replaces the links, otherwise the existing links are kept).
  Returns `{:ok, rule, channel_ids}`, or `nil` when the rule is not owned by the user.
  """
  @spec update_alert_rule(integer(), String.t(), map()) :: {:ok, AlertRule.t(), [integer()]} | nil
  def update_alert_rule(id, user_id, changes) do
    case find_alert_rule_for_user(id, user_id) do
      nil ->
        nil

      rule ->
        set =
          changes
          |> Map.take([
            :name,
            :hostId,
            :enabled,
            :triggerType,
            :thresholdValue,
            :thresholdDurationSeconds,
            :cooldownMinutes
          ])
          |> maybe_float(:thresholdValue)
          |> Map.put(:updatedAt, changes.now)

        {:ok, updated} = rule |> Ecto.Changeset.change(set) |> Repo.update()

        if was_active_status_rule?(rule) and not was_active_status_rule?(updated) do
          release_durable_interest_if_unneeded(user_id)
        end

        channels =
          case Map.fetch(changes, :channels) do
            {:ok, channel_ids} -> replace_rule_channels(id, user_id, channel_ids)
            :error -> channel_ids_for_rule(id)
          end

        {:ok, updated, channels}
    end
  end

  @doc """
  Delete an owned rule (its channel links + firings cascade via FK). Returns a boolean.

  When the deleted rule was this user's last enabled status rule, its durable reachability
  claim is released synchronously — see `release_durable_interest_if_unneeded/1`.
  """
  @spec delete_alert_rule(integer(), String.t()) :: boolean()
  def delete_alert_rule(id, user_id) do
    {count, deleted_triggers} =
      Repo.delete_all(
        from r in AlertRule,
          where: r.id == ^id and r.userId == ^user_id,
          select: r.triggerType
      )

    if count > 0 and Enum.any?(deleted_triggers, &(&1 in status_triggers())) do
      release_durable_interest_if_unneeded(user_id)
    end

    count > 0
  end

  @doc "The channel ids linked to a rule."
  @spec channel_ids_for_rule(integer()) :: [integer()]
  def channel_ids_for_rule(rule_id) do
    Repo.all(from rc in AlertRuleChannel, where: rc.ruleId == ^rule_id, select: rc.channelId)
  end

  # The controller already caps and type-checks `channels` before this is reached; this cap
  # is the defense-in-depth backstop for any other caller (e.g. a future internal one) that
  # skips the controller — without it, a single unbounded id list turned into one
  # `Repo.get_by` per id, cheap enough to starve the 5-connection pool for everyone.
  @max_channels 50

  # Replace a rule's channel links with `channel_ids`, keeping only ids the user owns. Returns
  # the linked ids, in the caller's order (Node's `replaceRuleChannels`). Ownership is resolved
  # in ONE query over all the ids rather than one `Repo.get_by` per id.
  defp replace_rule_channels(rule_id, user_id, channel_ids) do
    ids = channel_ids |> List.wrap() |> Enum.take(@max_channels) |> Enum.uniq()

    owned_ids =
      Repo.all(
        from c in NotificationChannel,
          where: c.id in ^ids and c.userId == ^user_id,
          select: c.id
      )
      |> MapSet.new()

    linked = Enum.filter(ids, &MapSet.member?(owned_ids, &1))

    Repo.delete_all(from rc in AlertRuleChannel, where: rc.ruleId == ^rule_id)

    Enum.each(linked, fn channel_id ->
      Repo.insert!(
        Ecto.Changeset.change(%AlertRuleChannel{}, %{ruleId: rule_id, channelId: channel_id})
      )
    end)

    linked
  end

  # --- alert firings ----------------------------------------------------------

  @doc """
  A page of a user's firings, newest first, with each firing's rule name joined in. `opts` has
  `:userId`, `:limit`, `:offset`, and optional `:acknowledged` (true/false to filter). Returns
  `{[{firing, rule_name}], total}`.
  """
  @spec list_alert_firings(map()) :: {[{AlertFiring.t(), String.t() | nil}], non_neg_integer()}
  def list_alert_firings(%{userId: user_id, limit: limit, offset: offset} = opts) do
    query = from f in AlertFiring, where: f.userId == ^user_id

    query =
      case Map.get(opts, :acknowledged) do
        nil -> query
        ack -> from f in query, where: f.acknowledged == ^ack
      end

    total = Repo.aggregate(query, :count, :id)

    rows =
      Repo.all(
        from f in query,
          left_join: r in AlertRule,
          on: r.id == f.ruleId,
          order_by: [desc: f.firedAt],
          limit: ^limit,
          offset: ^offset,
          select: {f, r.name}
      )

    {rows, total}
  end

  @doc """
  Record a firing. `attrs` carries `:userId`, `:ruleId`, `:hostId`, `:hostName`, `:value`,
  `:message`, `:severity`. `firedAt` and `acknowledged` fall to their SQLite defaults.
  """
  @spec create_firing(map()) :: :ok
  def create_firing(attrs) do
    %AlertFiring{}
    |> Ecto.Changeset.change(%{
      userId: attrs.userId,
      ruleId: attrs.ruleId,
      hostId: attrs.hostId,
      hostName: attrs.hostName,
      value: to_float(Map.get(attrs, :value)),
      message: attrs.message,
      severity: attrs.severity
    })
    |> Repo.insert()

    :ok
  end

  @doc "Acknowledge one owned firing (idempotent — a missing/foreign firing is a no-op)."
  @spec acknowledge_firing(integer(), String.t()) :: :ok
  def acknowledge_firing(id, user_id) do
    Repo.update_all(
      from(f in AlertFiring, where: f.id == ^id and f.userId == ^user_id),
      set: [acknowledged: true]
    )

    :ok
  end

  @doc "Acknowledge all of a user's firings."
  @spec acknowledge_all_firings(String.t()) :: :ok
  def acknowledge_all_firings(user_id) do
    Repo.update_all(
      from(f in AlertFiring, where: f.userId == ^user_id),
      set: [acknowledged: true]
    )

    :ok
  end

  @doc "Delete a user's firings older than `days` (uses SQLite `datetime('now', ...)`)."
  @spec prune_firings_older_than(String.t(), pos_integer()) :: :ok
  def prune_firings_older_than(user_id, days) do
    cutoff = "-#{days} days"

    Repo.delete_all(
      from f in AlertFiring,
        where: f.userId == ^user_id and f.firedAt < fragment("datetime('now', ?)", ^cutoff)
    )

    :ok
  end

  # --- engine read paths ------------------------------------------------------

  @doc """
  Enabled rules that apply to a host (host-specific, or the owner's global `host_id IS NULL`).

  Scoped to the HOST'S OWNER, via the join. A rule with no `hostId` means "all of my hosts",
  and the missing owner condition made it mean "all hosts on this installation": one user's
  global rule matched every other user's hosts, so a stranger's host NAME was written into
  their firing row and pushed to their notification channels. It went unnoticed because the
  engine had no caller at all when the query was written — `Termelix.Alerts.StatusEvaluator`
  is what turned a latent query bug into a live cross-user disclosure.
  """
  @spec list_enabled_rules_for_host(integer()) :: [AlertRule.t()]
  def list_enabled_rules_for_host(host_id) do
    Repo.all(
      from r in AlertRule,
        join: h in Host,
        on: h.id == ^host_id,
        where:
          r.enabled == true and r.userId == h.userId and
            (r.hostId == ^host_id or is_nil(r.hostId))
    )
  end

  @doc """
  Every user with at least one enabled `host_offline` / `host_online` rule.

  A saved rule is durable interest in a host being observed: it is a standing request to be
  told when that host goes down, and the whole point is that it holds when nobody is looking.
  `Termelix.Alerts.StatusEvaluator` turns this list into durable reachability probers, which
  is what makes such a rule mean anything at all.
  """
  @spec list_status_rule_user_ids() :: [String.t()]
  def list_status_rule_user_ids do
    Repo.all(
      from r in AlertRule,
        where: r.enabled == true and r.triggerType in ^status_triggers(),
        distinct: true,
        select: r.userId
    )
  end

  @doc "The trigger types driven by reachability transitions rather than a metrics tick."
  @spec status_triggers() :: [String.t()]
  def status_triggers, do: ["host_offline", "host_online"]

  # Whether `rule` currently counts toward its owner's durable reachability claim.
  defp was_active_status_rule?(rule), do: rule.enabled and rule.triggerType in status_triggers()

  # Called the moment a status rule is deleted or disabled — the rule that stopped counting is
  # already gone from the DB by the time this runs, so a plain re-check of
  # `list_status_rule_user_ids/1` scoped to this user answers "does anything else of theirs
  # still need the prober?" correctly. If not, release now rather than waiting for
  # `Termelix.Alerts.StatusEvaluator`'s next rescan (up to 60s in production) — the evaluator's
  # diff-on-rescan remains the backstop for cases this can't see (e.g. a host deleted out from
  # under a rule via FK cascade).
  #
  # This runs on the CALLER's process and DB connection (no message to another process, no
  # query against a connection this process doesn't own), so it is safe under the test
  # sandbox's per-test connection ownership exactly like every other query in this module.
  # `Reachability.release_durable/1` itself does not touch the database at all.
  defp release_durable_interest_if_unneeded(user_id) do
    still_needed? =
      Repo.exists?(
        from r in AlertRule,
          where:
            r.userId == ^user_id and r.enabled == true and r.triggerType in ^status_triggers()
      )

    unless still_needed?, do: Termelix.Metrics.Reachability.release_durable(user_id)
    :ok
  end

  @doc "A rule by id (any owner), or nil."
  @spec find_rule_by_id(integer()) :: AlertRule.t() | nil
  def find_rule_by_id(id), do: Repo.get(AlertRule, id)

  @doc "Enabled notification channels linked to a rule."
  @spec list_enabled_channels_for_rule(integer()) :: [NotificationChannel.t()]
  def list_enabled_channels_for_rule(rule_id) do
    Repo.all(
      from c in NotificationChannel,
        join: rc in AlertRuleChannel,
        on: rc.channelId == c.id,
        where: rc.ruleId == ^rule_id and c.enabled == true
    )
  end

  @doc "A host display name: `name` when set, otherwise `ip`, or nil when the host is gone."
  @spec host_display_name(integer()) :: String.t() | nil
  def host_display_name(host_id) do
    case Repo.one(from h in Host, where: h.id == ^host_id, select: {h.name, h.ip}) do
      {name, _ip} when is_binary(name) and name != "" -> name
      {_name, ip} -> ip
      nil -> nil
    end
  end

  # --- wire rendering (Node repository mapper shapes) --------------------------

  @doc "Render a channel to the snake_case + `0/1` shape (`mapChannelRow`)."
  @spec channel_json(NotificationChannel.t()) :: map()
  def channel_json(%NotificationChannel{} = c) do
    %{
      id: c.id,
      user_id: c.userId,
      name: c.name,
      type: c.type,
      config: c.config,
      enabled: bool_int(c.enabled),
      created_at: c.createdAt
    }
  end

  @doc "Render a rule + its channel ids (`mapRuleRow` + `channels`)."
  @spec rule_json(AlertRule.t(), [integer()]) :: map()
  def rule_json(%AlertRule{} = r, channel_ids) do
    %{
      id: r.id,
      user_id: r.userId,
      host_id: r.hostId,
      name: r.name,
      enabled: bool_int(r.enabled),
      trigger_type: r.triggerType,
      threshold_value: r.thresholdValue,
      threshold_duration_seconds: r.thresholdDurationSeconds,
      cooldown_minutes: r.cooldownMinutes,
      created_at: r.createdAt,
      updated_at: r.updatedAt,
      channels: channel_ids
    }
  end

  @doc "Render a firing + its rule name (`mapFiringRow`)."
  @spec firing_json(AlertFiring.t(), String.t() | nil) :: map()
  def firing_json(%AlertFiring{} = f, rule_name) do
    %{
      id: f.id,
      user_id: f.userId,
      rule_id: f.ruleId,
      host_id: f.hostId,
      host_name: f.hostName,
      fired_at: f.firedAt,
      resolved_at: f.resolvedAt,
      value: f.value,
      message: f.message,
      severity: f.severity,
      acknowledged: bool_int(f.acknowledged),
      rule_name: rule_name
    }
  end

  # --- helpers ----------------------------------------------------------------

  defp bool_int(true), do: 1
  defp bool_int(_), do: 0

  defp maybe_float(map, key) do
    case Map.fetch(map, key) do
      {:ok, value} -> Map.put(map, key, to_float(value))
      :error -> map
    end
  end

  defp to_float(nil), do: nil
  defp to_float(n) when is_integer(n), do: n * 1.0
  defp to_float(n) when is_float(n), do: n
  defp to_float(_), do: nil
end
