package transport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/sandbox-provider/local"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestAdminSystem_StatusMachinesSettingsOperationsAndAudit(t *testing.T) {
	ctx := context.Background()
	authn := tenant.NewAuthenticator(strings.Repeat("a", 32))
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New(strings.Repeat("v", 32)))
	cp.SingleOrgID = "org_ops"
	cp.AdminUsers = []string{"boss_ops"}
	cp.SandboxDriver = "local"
	cp.ProviderKind = "openai"
	cp.TokenLimits.PerOrg = 2500000
	cp.TokenLimits.PerUser = 250000

	drv := local.NewDriver("", t.TempDir())
	t.Cleanup(drv.Close)
	sbMgr := sandboxprovider.NewManager(drv, authn, hub, sandboxprovider.ManagerConfig{
		ControlPlaneWSURL:   "ws://127.0.0.1:8787/ws/runner",
		WaitForRunnerOnline: false,
	})
	sbMgr.AttachSQLStore(cp.DB, false)
	cp.Sandboxes = sbMgr

	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_ops", UserID: "boss_ops", ExpUnix: exp})
	userTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_ops", UserID: "member_ops", ExpUnix: exp})
	handler := cp.Handler()

	// 1. Non-admin rejected from every new admin RPC
	for _, m := range []string{
		"admin.system.status", "admin.machines.list",
		"admin.settings.get", "admin.settings.save",
		"admin.operations.list", "admin.audit.list",
	} {
		resp := callRPC(t, handler, userTok, m, map[string]any{})
		if resp.Error == nil || resp.Error.Code != CodeForbidden {
			t.Fatalf("expected CodeForbidden for non-admin on %s, got %+v", m, resp.Error)
		}
	}

	mustAdmin := func(method string, params any) json.RawMessage {
		t.Helper()
		resp := callRPC(t, handler, adminTok, method, params)
		if resp.Error != nil {
			t.Fatalf("%s failed: %+v", method, resp.Error)
		}
		return resp.Result
	}

	// Seed a user, bot, schedule, pending action, and persistent machine
	mustAdmin("admin.users.create", map[string]any{"username": "member_ops", "password": "password123", "is_admin": false})
	member := tenant.Principal{OrgID: "org_ops", UserID: "member_ops"}
	inst, err := sbMgr.EnsureUserMachine(ctx, member)
	if err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}
	b, err := cp.ensureBotStore().CreateBot(ctx, member, "sess-ops-1", bot.CreateBotInput{
		Name: "运维助理", Role: "chief", RunnerID: inst.SandboxID, IsPrimary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Agent.Store().CreateSession(ctx, agent.Session{
		SessionID: b.SessionID, OrgID: member.OrgID, UserID: member.UserID, BotID: b.BotID, RunnerID: b.RunnerID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.ensureBotStore().SaveSchedule(ctx, member, bot.SaveScheduleInput{
		BotID: b.BotID, Name: "每日巡检", IntervalMinutes: 15, Prompt: "检查服务",
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: b.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_1", ToolName: "Bash", Reason: "检查磁盘",
	}); err != nil {
		t.Fatal(err)
	}

	// 2. admin.system.status
	var statusRes struct {
		Runtime struct {
			DBDriver      string `json:"db_driver"`
			SandboxDriver string `json:"sandbox_driver"`
			ProviderKind  string `json:"provider_kind"`
		} `json:"runtime"`
		Metrics struct {
			TotalUsers       int `json:"total_users"`
			TotalBots        int `json:"total_bots"`
			PendingActions   int `json:"pending_actions"`
			EnabledSchedules int `json:"enabled_schedules"`
		} `json:"metrics"`
	}
	_ = json.Unmarshal(mustAdmin("admin.system.status", map[string]any{}), &statusRes)
	if statusRes.Runtime.DBDriver != "sqlite" || statusRes.Runtime.SandboxDriver != "local" || statusRes.Runtime.ProviderKind != "openai" {
		t.Fatalf("unexpected runtime status: %+v", statusRes.Runtime)
	}
	if statusRes.Metrics.TotalBots < 1 || statusRes.Metrics.PendingActions != 1 || statusRes.Metrics.EnabledSchedules != 1 {
		t.Fatalf("unexpected metrics: %+v", statusRes.Metrics)
	}

	// 3. admin.machines.list & destroy
	var machRes struct {
		Driver   string `json:"driver"`
		Machines []struct {
			SandboxID   string `json:"sandbox_id"`
			OwnerUserID string `json:"owner_user_id"`
			Status      string `json:"status"`
		} `json:"machines"`
	}
	_ = json.Unmarshal(mustAdmin("admin.machines.list", map[string]any{}), &machRes)
	if len(machRes.Machines) != 1 || machRes.Machines[0].SandboxID != inst.SandboxID {
		t.Fatalf("unexpected machines list: %+v", machRes)
	}
	mustAdmin("admin.machines.control", map[string]any{"machine_id": inst.SandboxID, "user_id": member.UserID, "action": "stop"})
	mustAdmin("admin.machines.control", map[string]any{"machine_id": inst.SandboxID, "action": "destroy"})

	// 4. admin.settings.save persists & applies at runtime
	badResp := callRPC(t, handler, adminTok, "admin.settings.save", map[string]any{"max_turns_per_user": 0})
	if badResp.Error == nil {
		t.Fatal("expected validation error for max_turns_per_user=0")
	}
	allowPriv := true
	mustAdmin("admin.settings.save", map[string]any{
		"max_tpm_per_org":    5000000,
		"max_tpm_per_user":   500000,
		"max_turns_per_user": 9,
		"allow_private_mcp":  allowPriv,
	})
	if got := cp.effectiveTokenLimits(); got.PerOrg != 5000000 || got.PerUser != 500000 {
		t.Fatalf("live TokenLimits not updated: %+v", got)
	}
	if cp.Agent.MaxTurnsPerUser() != 9 || !cp.effectiveAllowPrivate() {
		t.Fatalf("live runtime settings not updated: turns=%d allowPriv=%v", cp.Agent.MaxTurnsPerUser(), cp.effectiveAllowPrivate())
	}
	// Reset in-memory and reload via LoadPlatformSettings to verify SQL persistence
	cp.TokenLimits.PerOrg = 100
	cp.TokenLimits.PerUser = 100
	cp.Agent.SetMaxTurnsPerUser(2)
	cp.AllowPrivateEndpoints = false
	cp.LoadPlatformSettings(ctx)
	if got := cp.effectiveTokenLimits(); got.PerOrg != 5000000 || got.PerUser != 500000 || cp.Agent.MaxTurnsPerUser() != 9 || !cp.effectiveAllowPrivate() {
		t.Fatalf("LoadPlatformSettings did not restore persisted overrides: limits=%+v turns=%d allowPriv=%v", got, cp.Agent.MaxTurnsPerUser(), cp.effectiveAllowPrivate())
	}

	// 5. admin.operations.list
	var opsRes struct {
		Schedules      []any `json:"schedules"`
		PendingActions []any `json:"pending_actions"`
	}
	_ = json.Unmarshal(mustAdmin("admin.operations.list", map[string]any{}), &opsRes)
	if len(opsRes.Schedules) != 1 || len(opsRes.PendingActions) != 1 {
		t.Fatalf("unexpected operations list: %+v", opsRes)
	}

	// 6. admin.audit.list contains our admin actions
	var auditRes struct {
		Logs []struct {
			ActorUserID string `json:"actor_user_id"`
			Action      string `json:"action"`
		} `json:"logs"`
	}
	_ = json.Unmarshal(mustAdmin("admin.audit.list", map[string]any{"limit": 20}), &auditRes)
	actionsSeen := map[string]bool{}
	for _, l := range auditRes.Logs {
		if l.ActorUserID != "boss_ops" {
			t.Fatalf("unexpected audit actor: %+v", l)
		}
		actionsSeen[l.Action] = true
	}
	for _, want := range []string{"users.create", "machines.stop", "machines.destroy", "settings.save"} {
		if !actionsSeen[want] {
			t.Fatalf("missing expected audit log %q; got %+v", want, auditRes.Logs)
		}
	}
}
