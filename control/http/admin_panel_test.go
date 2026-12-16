package controlhttp

import (
	"context"
	"net/http"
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

	// Alice bootstraps a Bot; non-admin must be rejected from GET /api/v1/admin/overview.
	_ = doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil)
	if nonAdminResp := doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/admin/overview", nil); nonAdminResp.OK() {
		t.Fatalf("expected non-admin to be forbidden from GET /api/v1/admin/overview")
	}

	// 1. Self-protection guards: admin cannot disable or demote self.
	if selfDemote := doAPI(t, handler, adminTok, http.MethodPatch, "/api/v1/admin/users/admin_root", map[string]any{
		"org_id":   "org_acme",
		"is_admin": false,
	}); selfDemote.OK() {
		t.Fatalf("expected self-demotion to be rejected")
	}

	// Cannot delete active (non-disabled) user.
	if prematureDel := doAPI(t, handler, adminTok, http.MethodDelete, "/api/v1/admin/users/user_alice?org_id=org_acme", nil); prematureDel.OK() {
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
	if disResp := doAPI(t, handler, adminTok, http.MethodPatch, "/api/v1/admin/users/user_alice", map[string]any{
		"org_id":   "org_acme",
		"disabled": true,
	}); !disResp.OK() {
		t.Fatalf("disable user failed: status=%d body=%s", disResp.Status, string(disResp.Body))
	}
	if delResp := doAPI(t, handler, adminTok, http.MethodDelete, "/api/v1/admin/users/user_alice?org_id=org_acme", nil); !delResp.OK() {
		t.Fatalf("delete disabled user failed: status=%d body=%s", delResp.Status, string(delResp.Body))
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
	var ov struct {
		SelfUserID string                       `json:"self_user_id"`
		Users      []localauth.AdminUserSummary `json:"users"`
	}
	doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/admin/overview", nil).Decode(t, &ov)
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
	var appOut ecosystem.CatalogApp
	doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/mcp-catalog/plane/toggle", map[string]any{
		"enabled": false,
	}).Decode(t, &appOut)
	if appOut.Enabled || !strings.HasPrefix(appOut.Source, "hub") {
		t.Fatalf("expected disabled app preserving hub source, got enabled=%v source=%q", appOut.Enabled, appOut.Source)
	}

	var skOut bot.Skill
	doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/skills/write-skill/toggle", map[string]any{
		"enabled": false,
	}).Decode(t, &skOut)
	if skOut.Enabled || !strings.HasPrefix(skOut.Source, "hub:") {
		t.Fatalf("expected disabled skill preserving hub:* source, got enabled=%v source=%q", skOut.Enabled, skOut.Source)
	}

	// 3. Batch-import Bot packages (`POST /api/v1/admin/market/import-batch`) & verify it appears in `GET /api/v1/bots/templates`.
	var batchOut struct {
		Imported int `json:"imported"`
		Results  []struct {
			File       string `json:"file"`
			OK         bool   `json:"ok"`
			TemplateID string `json:"template_id"`
		} `json:"results"`
	}
	doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/market/import-batch", map[string]any{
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
	}).Decode(t, &batchOut)
	if batchOut.Imported != 1 || len(batchOut.Results) != 2 || !batchOut.Results[0].OK || batchOut.Results[1].OK {
		t.Fatalf("unexpected batch import result: %+v", batchOut)
	}

	var tplsOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/bots/templates", nil).Decode(t, &tplsOut)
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

	// Toggle off the imported template -> must disappear from user-visible `GET /api/v1/bots/templates`.
	if togMkt := doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/market/"+batchOut.Results[0].TemplateID+"/toggle", map[string]any{
		"enabled": false,
	}); !togMkt.OK() {
		t.Fatalf("POST /api/v1/admin/market/:id/toggle failed: status=%d body=%s", togMkt.Status, string(togMkt.Body))
	}
	var tplsAfterOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	doAPI(t, handler, adminTok, http.MethodGet, "/api/v1/bots/templates", nil).Decode(t, &tplsAfterOut)
	for _, tpl := range tplsAfterOut.Templates {
		if tpl.Name == "运维值守助手" {
			t.Fatalf("expected disabled template '运维值守助手' to be hidden from bot.templates")
		}
	}
}

func TestOrdinaryUserNotGrantedAdminWithoutExplicitListing(t *testing.T) {
	authn := tenant.NewAuthenticator("sso-admin-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	ctx := context.Background()
	if cp.IsAdminPrincipal(ctx, tenant.Principal{OrgID: "local", UserID: "dev@localhost", Email: "dev@localhost"}) {
		t.Fatal("ordinary user must not be admin")
	}
	cp.AdminUsers = []string{"dev@localhost"}
	if !cp.IsAdminPrincipal(ctx, tenant.Principal{OrgID: "local", UserID: "dev@localhost", Email: "dev@localhost"}) {
		t.Fatal("explicitly listed admin user must be admin")
	}
}
