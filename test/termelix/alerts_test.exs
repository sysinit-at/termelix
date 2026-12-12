defmodule Termelix.AlertsTest do
  @moduledoc """
  `Termelix.Alerts` data-layer properties that a controller test cannot pin: the query shape
  of `list_alert_rules/1` in particular, where a regression is invisible in a response body
  and only shows up as connection-pool pressure at scale.
  """
  use Termelix.DataCase, async: true

  alias Termelix.Alerts
  alias Termelix.Schema.User

  describe "list_alert_rules/1" do
    test "query count does not grow with the number of rules" do
      user = make_user()

      rule_with_channel(user)
      count_for_one = count_queries(fn -> Alerts.list_alert_rules(user.id) end)

      for _ <- 1..20, do: rule_with_channel(user)
      count_for_many = count_queries(fn -> Alerts.list_alert_rules(user.id) end)

      assert length(Alerts.list_alert_rules(user.id)) == 21
      assert count_for_many == count_for_one
    end

    test "each rule carries its own linked channel ids", %{} do
      user = make_user()
      {rule_a, channel_a} = rule_with_channel(user)
      {rule_b, channel_b} = rule_with_channel(user)

      rows = Alerts.list_alert_rules(user.id) |> Map.new(fn {r, ids} -> {r.id, ids} end)

      assert rows[rule_a.id] == [channel_a]
      assert rows[rule_b.id] == [channel_b]
    end
  end

  # --- helpers ----------------------------------------------------------------

  # Counts `[:termelix, :repo, :query]` telemetry events emitted while `fun` runs — the query
  # count `list_alert_rules/1` makes, independent of how many rows come back.
  defp count_queries(fun) do
    handler_id = {:count_queries, System.unique_integer([:positive])}
    test_pid = self()

    :telemetry.attach(
      handler_id,
      [:termelix, :repo, :query],
      fn _event, _measurements, _metadata, _config -> send(test_pid, :query) end,
      nil
    )

    fun.()
    :telemetry.detach(handler_id)

    count_mailbox_queries()
  end

  defp count_mailbox_queries(acc \\ 0) do
    receive do
      :query -> count_mailbox_queries(acc + 1)
    after
      0 -> acc
    end
  end

  defp rule_with_channel(user) do
    {:ok, channel} =
      Alerts.create_notification_channel(%{
        userId: user.id,
        name: "ch-#{System.unique_integer([:positive])}",
        type: "webhook",
        config: ~s({"url":"https://x"}),
        enabled: true
      })

    {:ok, rule, _linked} =
      Alerts.create_alert_rule(%{
        userId: user.id,
        hostId: nil,
        name: "rule-#{System.unique_integer([:positive])}",
        enabled: true,
        triggerType: "cpu_threshold",
        thresholdValue: 80,
        thresholdDurationSeconds: 0,
        cooldownMinutes: 15,
        channels: [channel.id],
        now: iso_now()
      })

    {rule, channel.id}
  end

  defp make_user do
    Repo.insert!(%User{
      id: Termelix.Id.generate(),
      username: "alerts-#{System.unique_integer([:positive])}",
      passwordHash: "x",
      isAdmin: false,
      isOidc: false,
      totpEnabled: false,
      donationModalDismissed: false,
      registeredAt: DateTime.utc_now() |> DateTime.to_iso8601()
    })
  end

  defp iso_now, do: DateTime.utc_now() |> DateTime.truncate(:millisecond) |> DateTime.to_iso8601()
end
