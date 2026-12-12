defmodule Termelix.ConnectPolicyTest do
  @moduledoc """
  `Termelix.ConnectPolicy` with its step-up provider and the `Termelix.StepUp` store: off by
  default, the web-approval tri-state decides protection, a grace is per auth session, the
  strictest provider answer wins, and a provider that crashes or answers nonsense denies.
  """
  use Termelix.DataCase, async: false

  import ExUnit.CaptureLog

  alias Termelix.{Accounts, ConnectPolicy, Hosts, Settings, StepUp}
  alias Termelix.ConnectPolicy.StepUp, as: Policy

  defmodule Raising do
    @moduledoc false
    def check(_user, _host, _door, _ctx), do: raise("boom")
  end

  defmodule Nonsense do
    @moduledoc false
    def check(_user, _host, _door, _ctx), do: :maybe
  end

  defmodule Throwing do
    @moduledoc false
    def check(_user, _host, _door, _ctx), do: throw(:nope)
  end

  defmodule Allow do
    @moduledoc false
    def check(_user, _host, _door, _ctx), do: :ok
  end

  defmodule Deny do
    @moduledoc false
    def check(_user, _host, _door, _ctx), do: {:error, :denied}
  end

  setup do
    StepUp.reset_all()
    on_exit(fn -> Application.delete_env(:termelix, :connect_policy_providers) end)

    {:ok, user, _} =
      Accounts.register_user("cp-#{System.unique_integer([:positive])}", "password-123-abc")

    {:ok, protected} = host(user.id, "on", true)
    {:ok, open} = host(user.id, "off", false)
    {:ok, undecided} = host(user.id, "nil", nil)

    %{user: user, protected: protected, open: open, undecided: undecided}
  end

  defp host(user_id, name, flag) do
    Hosts.create_host(user_id, %{
      name: name,
      ip: "127.0.0.1",
      port: 22,
      username: "tester",
      authType: "password",
      password: "s3cret",
      connectionType: "ssh",
      requireWebApproval: flag
    })
  end

  defp enable! do
    Settings.put_value("human_step_up_enabled", "true")
  end

  describe "step-up provider" do
    test "off by default: a protected host opens", ctx do
      assert :ok = ConnectPolicy.check(ctx.user, ctx.protected, :terminal, auth_session_id: "s1")
    end

    test "on: a protected host without a grace needs a step-up", ctx do
      enable!()

      assert {:step_up_required, %{hostId: id, method: "password"}} =
               ConnectPolicy.check(ctx.user, ctx.protected, :sftp, auth_session_id: "s1")

      assert id == ctx.protected.id
    end

    test "a user id works as well as a user struct", ctx do
      enable!()

      assert {:step_up_required, _} =
               ConnectPolicy.check(ctx.user.id, ctx.protected, :terminal, auth_session_id: "s1")
    end

    test "the method is totp when the user has TOTP on", ctx do
      enable!()

      assert {:step_up_required, %{method: "totp"}} =
               ConnectPolicy.check(%{ctx.user | totpEnabled: true}, ctx.protected, :tunnel,
                 auth_session_id: "s1"
               )
    end

    test "a user with neither TOTP nor a password is denied, not waved through", ctx do
      enable!()

      assert {:error, :no_step_up_method} =
               ConnectPolicy.check(%{ctx.user | passwordHash: nil}, ctx.protected, :terminal,
                 auth_session_id: "s1"
               )
    end

    test "a sealed vault is locked, not a step-up the user cannot pass", ctx do
      enable!()
      Settings.put_value("user_dek_v3_#{ctx.user.id}", "sealed")
      Termelix.Crypto.UserKeyManager.invalidate(ctx.user.id)

      assert {:error, :data_locked} =
               ConnectPolicy.check(ctx.user, ctx.protected, :terminal, auth_session_id: "s1")

      assert ConnectPolicy.status({:error, :data_locked}) == 423
      assert ConnectPolicy.message({:error, :data_locked}) == "Encrypted data is locked"
    end

    test "a live grace for this auth session opens the host", ctx do
      enable!()
      StepUp.grant(ctx.user.id, "s1", ctx.protected.id, 60_000)

      assert :ok = ConnectPolicy.check(ctx.user, ctx.protected, :terminal, auth_session_id: "s1")
    end

    test "a grace earned by another auth session does not count", ctx do
      enable!()
      StepUp.grant(ctx.user.id, "laptop", ctx.protected.id, 60_000)

      assert {:step_up_required, _} =
               ConnectPolicy.check(ctx.user, ctx.protected, :terminal, auth_session_id: "stolen")
    end

    test "an expired grace does not count", ctx do
      enable!()
      past = StepUp.now_ms() - 120_000
      StepUp.grant(ctx.user.id, "s1", ctx.protected.id, 60_000, past)

      assert {:step_up_required, _} =
               ConnectPolicy.check(ctx.user, ctx.protected, :terminal, auth_session_id: "s1")
    end

    test "the tri-state decides protection", ctx do
      enable!()
      assert :ok = ConnectPolicy.check(ctx.user, ctx.open, :terminal, auth_session_id: "s1")
      assert :ok = ConnectPolicy.check(ctx.user, ctx.undecided, :terminal, auth_session_id: "s1")

      Settings.put_value("web_approval_default_on", "true")

      assert {:step_up_required, _} =
               ConnectPolicy.check(ctx.user, ctx.undecided, :terminal, auth_session_id: "s1")

      assert :ok = ConnectPolicy.check(ctx.user, ctx.open, :terminal, auth_session_id: "s1")
    end

    test "an ad-hoc connection (no host row) is allowed", ctx do
      enable!()
      assert :ok = ConnectPolicy.check(ctx.user, nil, :terminal, auth_session_id: "s1")
    end

    test "applies?/1 follows the kill switch", ctx do
      refute Policy.applies?(ctx.protected)
      enable!()
      assert Policy.applies?(ctx.protected)
      refute Policy.applies?(ctx.open)
    end
  end

  describe "providers" do
    test "a provider that raises denies, with a logged reason", ctx do
      Application.put_env(:termelix, :connect_policy_providers, [Allow, Raising])

      log =
        capture_log(fn ->
          assert {:error, {:provider_failed, Raising}} =
                   ConnectPolicy.check(ctx.user, ctx.open, :terminal, [])
        end)

      assert log =~ "boom"
      assert log =~ "denying"
    end

    test "a provider that throws or answers nonsense denies", ctx do
      for provider <- [Throwing, Nonsense] do
        Application.put_env(:termelix, :connect_policy_providers, [provider])

        capture_log(fn ->
          assert {:error, {:provider_failed, ^provider}} =
                   ConnectPolicy.check(ctx.user, ctx.open, :terminal, [])
        end)
      end
    end

    test "the strictest answer wins", ctx do
      enable!()

      Application.put_env(:termelix, :connect_policy_providers, [Allow, Policy])
      assert {:step_up_required, _} = ConnectPolicy.check(ctx.user, ctx.protected, :terminal, [])

      Application.put_env(:termelix, :connect_policy_providers, [Deny, Policy, Allow])
      assert {:error, :denied} = ConnectPolicy.check(ctx.user, ctx.protected, :terminal, [])
    end
  end

  describe "StepUp store" do
    test "revoke_user drops every row of the user only", ctx do
      StepUp.grant(ctx.user.id, "a", 1, 60_000)
      StepUp.mark_open(ctx.user.id, "b", 2)
      StepUp.grant("someone-else", "a", 1, 60_000)

      assert StepUp.revoke_user(ctx.user.id) == 2
      refute StepUp.has_grace?(ctx.user.id, "a", 1)
      assert StepUp.has_grace?("someone-else", "a", 1)
    end

    test "revoke_session drops only that session's rows", ctx do
      StepUp.grant(ctx.user.id, "a", 1, 60_000)
      StepUp.grant(ctx.user.id, "b", 1, 60_000)

      assert StepUp.revoke_session(ctx.user.id, "a") == 1
      assert StepUp.revoke_session(ctx.user.id, nil) == 0
      refute StepUp.has_grace?(ctx.user.id, "a", 1)
      assert StepUp.has_grace?(ctx.user.id, "b", 1)
    end

    test "touch_open renews a live marker and refuses an expired one", ctx do
      now = StepUp.now_ms()
      StepUp.mark_open(ctx.user.id, "a", 1, now)

      assert StepUp.touch_open(ctx.user.id, "a", 1, now + 29 * 60_000)
      # Renewed at +29 min, so still live at +58 min.
      assert StepUp.touch_open(ctx.user.id, "a", 1, now + 58 * 60_000)
      refute StepUp.touch_open(ctx.user.id, "a", 1, now + 200 * 60_000)
    end

    test "sweep_expired removes lapsed rows", ctx do
      now = StepUp.now_ms()
      StepUp.grant(ctx.user.id, "a", 1, 1_000, now)
      StepUp.grant(ctx.user.id, "a", 2, 600_000, now)

      assert StepUp.sweep_expired(now + 5_000) == 1
      assert StepUp.has_grace?(ctx.user.id, "a", 2, now + 5_000)
    end

    test "Revocation.revoke_user and revoke_session clear graces", ctx do
      StepUp.grant(ctx.user.id, "a", 1, 60_000)
      StepUp.grant(ctx.user.id, "b", 1, 60_000)

      assert %{step_ups: 1} = Termelix.Revocation.revoke_session(ctx.user.id, "a")
      assert %{step_ups: 1} = Termelix.Revocation.revoke_user(ctx.user.id, :test)
      refute StepUp.has_grace?(ctx.user.id, "b", 1)
    end
  end

  describe "settings" do
    test "grace minutes default to 15 and clamp to 1..480" do
      assert Settings.human_step_up_grace_minutes() == 15
      Settings.put_value("human_step_up_grace_minutes", "100000")
      assert Settings.human_step_up_grace_minutes() == 480
      Settings.put_value("human_step_up_grace_minutes", "30")
      assert Settings.human_step_up_grace_minutes() == 30
    end
  end
end
