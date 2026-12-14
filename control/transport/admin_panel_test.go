package transport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestAdminPanel_UserLifecycle_Apps_Bots_AndSkills(t *testing.T) {
	authn := tenant.NewAuthenticator("admin-panel-secret")
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New("admin-panel-vault-key"))
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(context.Background(), true); err != nil {
		t.Fatalf("SyncHub failed: %v", err)
	}
	handler := cp.Handler()

	// Alice bootstraps a Bot; non-admin must be rejected from admin.overview.
	_ = callRPC(t, handler, aliceTok, "bot.list", map[string]any{"auto_bootstrap": true})
	nonAdminResp := callRPC(t, handler, aliceTok, "admin.overview", map[string]any{})
	if nonAdminResp.Error == nil {
		t.Fatalf("expected non-admin to be forbidden from admin.overview")
	}

	// 1. Self-protection guards: admin cannot disable or demote self.
	selfDemote := callRPC(t, handler, adminTok, "admin.users.update", map[string]any{
		"org_id":   "org_acme",
		"user_id":  "admin_root",
		"is_admin": false,
	})
	if selfDemote.Error == nil {
		t.Fatalf("expected self-demotion to be rejected")
	}

	// Cannot delete active (non-disabled) user.
	prematureDel := callRPC(t, handler, adminTok, "admin.users.delete", map[string]any{
		"org_id":  "org_acme",
		"user_id": "user_alice",
	})
	if prematureDel.Error == nil {
		t.Fatalf("expected deleting non-disabled user to be rejected")
	}

	// Alice and the admin each have an employee session.
	ctx := context.Background()
	st := cp.Agent.Store()
	aliceSess, err := st.CreateSession(ctx, agent.Session{OrgID: "org_acme", UserID: "user_alice", BotID: "bot_alice"})
	if err != nil {
		t.Fatal(err)
	}
	adminSess, err := st.CreateSession(ctx, agent.Session{OrgID: "org_acme", UserID: "admin_root", BotID: "bot_admin"})
	if err != nil {
		t.Fatal(err)
	}

	// Disable Alice, then permanently delete Alice -> all Alice's Bots and sessions are cleaned up.
	disResp := callRPC(t, handler, adminTok, "admin.users.update", map[string]any{
		"org_id":   "org_acme",
		"user_id":  "user_alice",
		"disabled": true,
	})
	if disResp.Error != nil {
		t.Fatalf("disable user failed: %+v", disResp.Error)
	}
	delResp := callRPC(t, handler, adminTok, "admin.users.delete", map[string]any{
		"org_id":  "org_acme",
		"user_id": "user_alice",
	})
	if delResp.Error != nil {
		t.Fatalf("delete disabled user failed: %+v", delResp.Error)
	}
	if left, err := st.ListSessions(ctx, "org_acme", "user_alice", 500); err != nil || len(left) != 0 {
		t.Fatalf("expected all of user_alice's sessions deleted, got %+v err=%v", left, err)
	}
	if _, err := st.GetSession(ctx, aliceSess.SessionID); err == nil {
		t.Fatalf("expected alice session %s to be gone", aliceSess.SessionID)
	}
	if _, err := st.GetSession(ctx, adminSess.SessionID); err != nil {
		t.Fatalf("admin session must survive deleting another user: %v", err)
	}
	ovResp := callRPC(t, handler, adminTok, "admin.overview", map[string]any{})
	if ovResp.Error != nil {
		t.Fatalf("admin.overview failed: %+v", ovResp.Error)
	}
	var ov struct {
		SelfUserID string                       `json:"self_user_id"`
		Users      []localauth.AdminUserSummary `json:"users"`
	}
	_ = json.Unmarshal(ovResp.Result, &ov)
	if ov.SelfUserID != "admin_root" {
		t.Fatalf("expected self_user_id=admin_root, got %q", ov.SelfUserID)
	}
	var adminSessions int
	for _, u := range ov.Users {
		if u.UserID == "admin_root" {
			adminSessions = u.SessionCount
		}
		if u.UserID == "user_alice" {
			t.Fatalf("expected deleted user_alice to be removed from overview")
		}
	}

	if adminSessions != 1 {
		t.Fatalf("expected one resident admin session, got %+v", ov.Users)
	}

	// 2. Toggle Hub-seeded app, skill, and market template without clobbering `hub:*` source!
	togApp := callRPC(t, handler, adminTok, "admin.mcp.catalog.toggle", map[string]any{
		"app_id":  "plane",
		"enabled": false,
	})
	if togApp.Error != nil {
		t.Fatalf("admin.mcp.catalog.toggle failed: %+v", togApp.Error)
	}
	var appOut ecosystem.CatalogApp
	_ = json.Unmarshal(togApp.Result, &appOut)
	if appOut.Enabled || !strings.HasPrefix(appOut.Source, "hub") {
		t.Fatalf("expected disabled app preserving hub source, got enabled=%v source=%q", appOut.Enabled, appOut.Source)
	}

	togSkill := callRPC(t, handler, adminTok, "admin.skills.toggle", map[string]any{
		"skill_id": "write-skill",
		"enabled":  false,
	})
	if togSkill.Error != nil {
		t.Fatalf("admin.skills.toggle failed: %+v", togSkill.Error)
	}
	var skOut bot.Skill
	_ = json.Unmarshal(togSkill.Result, &skOut)
	if skOut.Enabled || !strings.HasPrefix(skOut.Source, "hub:") {
		t.Fatalf("expected disabled skill preserving hub:* source, got enabled=%v source=%q", skOut.Enabled, skOut.Source)
	}

	// 3. Batch-import Bot packages (`admin.market.import_batch`) & verify it appears in `bot.templates`.
	batchResp := callRPC(t, handler, adminTok, "admin.market.import_batch", map[string]any{
		"files": []map[string]any{
			{
				"file":     "ops-helper.json",
				"raw_json": `{"format":"vcoderbot.grok/1","name":"运维值守助手","avatar":"🛡️","role":"ops","description":"协助排查告警","instructions":"你是运维助手","skills":[],"routines":[],"plugins":[],"memories":[]}`,
			},
			{
				"file":     "broken.json",
				"raw_json": `{not-valid-json`,
			},
		},
	})
	if batchResp.Error != nil {
		t.Fatalf("admin.market.import_batch failed: %+v", batchResp.Error)
	}
	var batchOut struct {
		Imported int `json:"imported"`
		Results  []struct {
			File       string `json:"file"`
			OK         bool   `json:"ok"`
			TemplateID string `json:"template_id"`
		} `json:"results"`
	}
	_ = json.Unmarshal(batchResp.Result, &batchOut)
	if batchOut.Imported != 1 || len(batchOut.Results) != 2 || !batchOut.Results[0].OK || batchOut.Results[1].OK {
		t.Fatalf("unexpected batch import result: %+v", batchOut)
	}

	tplsResp := callRPC(t, handler, adminTok, "bot.templates", map[string]any{})
	var tplsOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	_ = json.Unmarshal(tplsResp.Result, &tplsOut)
	foundOps := false
	for _, tpl := range tplsOut.Templates {
		if tpl.Name == "运维值守助手" {
			foundOps = true
			break
		}
	}
	if !foundOps {
		t.Fatalf("expected newly published Bot template '运维值守助手' in bot.templates")
	}

	// Toggle off the imported template -> must disappear from user-visible `bot.templates`.
	togMkt := callRPC(t, handler, adminTok, "admin.market.toggle", map[string]any{
		"template_id": batchOut.Results[0].TemplateID,
		"enabled":     false,
	})
	if togMkt.Error != nil {
		t.Fatalf("admin.market.toggle failed: %+v", togMkt.Error)
	}
	tplsAfterOff := callRPC(t, handler, adminTok, "bot.templates", map[string]any{})
	var tplsAfterOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	_ = json.Unmarshal(tplsAfterOff.Result, &tplsAfterOut)
	for _, tpl := range tplsAfterOut.Templates {
		if tpl.Name == "运维值守助手" {
			t.Fatalf("expected disabled template '运维值守助手' to be hidden from bot.templates")
		}
	}
}

// Dev SSO only lets anyone log in as anyone; it must not make them admin.
func TestDevSSODoesNotGrantAdmin(t *testing.T) {
	authn := tenant.NewAuthenticator("dev-sso-admin-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.DevSSO = true
	ctx := context.Background()
	if cp.isAdminPrincipal(ctx, tenant.Principal{OrgID: "local", UserID: "dev@localhost", Email: "dev@localhost"}) {
		t.Fatal("dev SSO made an ordinary user admin")
	}
	cp.AdminUsers = []string{"dev@localhost"}
	if !cp.isAdminPrincipal(ctx, tenant.Principal{OrgID: "local", UserID: "dev@localhost", Email: "dev@localhost"}) {
		t.Fatal("a listed admin user lost admin under dev SSO")
	}
}
