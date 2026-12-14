package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

// resolveTestHubDir returns the external sibling `vbot-hub` directory when present (local workspace & CI),
// or synthesizes a temporary standalone hub fixture directory in `t.TempDir()` so `vbot-controld` binaries
// remain 100% free of embedded/compiled-in templates, skills, or MCP catalogs.
func resolveTestHubDir(t *testing.T) string {
	t.Helper()
	sibling := filepath.Join("..", "..", "..", "vbot-hub")
	if info, err := os.Stat(filepath.Join(sibling, "bots")); err == nil && info.IsDir() {
		return sibling
	}

	root := filepath.Join(t.TempDir(), "hub")
	for _, sub := range []string{"bots", "skills", "mcp"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	botSlugs := []struct {
		slug           string
		name           string
		role           string
		primary        bool
		gettingStarted string
	}{
		{"chief-assistant", "首席助理", "chief", true, "assistant-getting-started"},
		{"swe-engineer", "SWE 工程师", "swe", false, "swe-onboarding"},
		{"pr-reviewer", "代码评审员", "pr_review", false, "codereview-onboarding"},
		{"oncall-sentinel", "巡检值班员", "oncall", false, ""},
		{"plane-pm", "Plane 项目助理", "plane", false, "plane-onboarding"},
		{"playtest-qa", "体验走查测试员", "playtest", false, "playtest-onboarding"},
		{"committer-guard", "代码提审把关员", "committer", false, "committer-onboarding"},
		{"feishu-concierge", "飞书外勤管家", "feishu", false, "feishu-onboarding"},
	}
	for _, b := range botSlugs {
		raw := fmt.Sprintf(`{"format":"vcoderbot.grok/1","name":%q,"avatar":"🤖","role":%q,"default_primary":%t,"getting_started":%q,"description":"desc","instructions":"prompt for %s","skills":[],"routines":[],"plugins":[],"memories":[]}`,
			b.name, b.role, b.primary, b.gettingStarted, b.slug)
		_ = os.WriteFile(filepath.Join(root, "bots", b.slug+".json"), []byte(raw), 0o644)
	}
	for _, sk := range []string{
		"assistant-getting-started", "swe-onboarding", "codereview-onboarding",
		"plane-onboarding", "feishu-onboarding", "playtest-onboarding",
		"committer-onboarding", "write-skill", "export-bot-template",
	} {
		md := fmt.Sprintf("---\nname: %s\ndescription: %s Guide\n---\n\nSteps for %s.\n", sk, sk, sk)
		_ = os.WriteFile(filepath.Join(root, "skills", sk+".md"), []byte(md), 0o644)
	}
	mcpApps := []string{
		`{"app_id":"builtin-github","slug":"github","title":"GitHub","description":"GitHub","kind":"github","auth_type":"token","endpoint_url":"https://api.github.com"}`,
		`{"app_id":"builtin-gitea","slug":"gitea","title":"Gitea","description":"Gitea","kind":"gitea","auth_type":"token","endpoint_url":"https://gitea.cn/api/v1","token_prefix":""}`,
		`{"app_id":"builtin-coder","slug":"coder","title":"K8s Coder","description":"Coder","kind":"coder","auth_type":"token","endpoint_url":"https://coder.example.com","token_header":"Coder-Session-Token","token_prefix":""}`,
		`{"app_id":"builtin-plane","slug":"plane","title":"Plane","description":"Plane","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mcp.plane.so/http/mcp"}`,
		`{"app_id":"builtin-jira","slug":"jira","title":"Jira","description":"Jira","kind":"mcp_http","auth_type":"token","endpoint_url":"http://jira-mcp/mcp","token_prefix":"Token "}`,
		`{"app_id":"builtin-confluence","slug":"confluence","title":"Confluence","description":"Confluence","kind":"mcp_http","auth_type":"token","endpoint_url":"http://confluence-mcp/mcp","token_prefix":"Token "}`,
		`{"app_id":"builtin-feishu","slug":"feishu","title":"飞书云文档","description":"Feishu","kind":"mcp_http","auth_type":"oauth","endpoint_url":"https://mcp.feishu.cn/mcp","token_header":"X-Lark-MCP-UAT","token_prefix":"","oauth_authorize_url":"https://accounts.feishu.cn/open-apis/authen/v1/authorize","oauth_token_url":"https://open.feishu.cn/open-apis/authen/v2/oauth/token","oauth_token_body":"json","oauth_scopes":"docx:document:readonly offline_access"}`,
		`{"app_id":"builtin-rancher","slug":"rancher","title":"Rancher","description":"Rancher","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mock.rancher.mcp","token_header":"R_token","token_prefix":""}`,
		`{"app_id":"builtin-postman","slug":"postman","title":"Postman","description":"Postman","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mcp.postman.com/mcp"}`,
	}
	for i, raw := range mcpApps {
		_ = os.WriteFile(filepath.Join(root, "mcp", fmt.Sprintf("app-%d.json", i)), []byte(raw), 0o644)
	}
	return root
}

func TestHubSync_UnconfiguredEmptyStartupAndBootstrapFallback(t *testing.T) {
	authn := tenant.NewAuthenticator("no-hub-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New("no-hub-vault-key"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Starting without `-hub-dir` / `VBOT_HUB_DIR` must succeed cleanly without errors.
	cp.StartHubSync(ctx, 20*time.Millisecond)
	handler := cp.Handler()

	// 1. Verify zero compiled-in templates, public skills, or MCP catalog apps
	tplResp := callRPC(t, handler, aliceTok, "bot.templates", map[string]any{})
	if tplResp.Error != nil {
		t.Fatalf("bot.templates failed: %+v", tplResp.Error)
	}
	var tplOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	_ = json.Unmarshal(tplResp.Result, &tplOut)
	if len(tplOut.Templates) != 0 {
		t.Fatalf("expected 0 templates when hub is unconfigured, got %d", len(tplOut.Templates))
	}

	skResp := callRPC(t, handler, aliceTok, "skills.list", map[string]any{})
	var skOut struct {
		Skills []bot.Skill `json:"skills"`
	}
	_ = json.Unmarshal(skResp.Result, &skOut)
	if len(skOut.Skills) != 0 {
		t.Fatalf("expected 0 public skills when hub is unconfigured, got %d", len(skOut.Skills))
	}

	catResp := callRPC(t, handler, aliceTok, "apps.catalog.list", map[string]any{})
	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	_ = json.Unmarshal(catResp.Result, &catOut)
	if len(catOut.Apps) != 0 {
		t.Fatalf("expected 0 catalog apps when hub is unconfigured, got %d", len(catOut.Apps))
	}

	// 2. First-login `auto_bootstrap` still works cleanly using minimal assistant fallback (`bot-lite` `bootstrap.go` parity)
	listResp := callRPC(t, handler, aliceTok, "bot.list", map[string]any{"auto_bootstrap": true})
	if listResp.Error != nil {
		t.Fatalf("bot.list(auto_bootstrap) without hub failed: %+v", listResp.Error)
	}
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(listResp.Result, &listOut)
	if len(listOut.Bots) != 1 || !listOut.Bots[0].IsPrimary || listOut.Bots[0].Name != "首席助理" {
		t.Fatalf("expected minimal primary assistant on unconfigured hub bootstrap, got %+v", listOut.Bots)
	}
}

func TestHubSync_LiveHotReloadAndAdminOverrideProtection(t *testing.T) {
	tmpHub := filepath.Join(t.TempDir(), "vbot-hub")
	for _, sub := range []string{"bots", "skills", "mcp"} {
		if err := os.MkdirAll(filepath.Join(tmpHub, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	writeHubFiles := func(promptVer, skillVer, planeURL, jiraURL string) {
		_ = os.WriteFile(filepath.Join(tmpHub, "bots", "chief-assistant.json"), []byte(fmt.Sprintf(`{
			"format": "vcoderbot.grok/1",
			"name": "首席助理",
			"avatar": "👑",
			"role": "chief",
			"default_primary": true,
			"description": "简介-%s",
			"instructions": "系统提示词-%s",
			"getting_started": "assistant-getting-started",
			"require_rules": ["git\\s+push"],
			"skills": [],
			"routines": [],
			"plugins": [],
			"memories": []
		}`, promptVer, promptVer)), 0o644)

		_ = os.WriteFile(filepath.Join(tmpHub, "skills", "assistant-getting-started.md"), []byte(fmt.Sprintf(
			"---\nname: assistant-getting-started\ndescription: 引导-%s\n---\n\n引导步骤-%s\n", skillVer, skillVer,
		)), 0o644)

		_ = os.WriteFile(filepath.Join(tmpHub, "mcp", "plane.json"), []byte(fmt.Sprintf(`{
			"app_id": "builtin-plane",
			"slug": "plane",
			"title": "Plane",
			"description": "Plane MCP",
			"kind": "mcp_http",
			"auth_type": "token",
			"endpoint_url": %q
		}`, planeURL)), 0o644)

		_ = os.WriteFile(filepath.Join(tmpHub, "mcp", "jira.json"), []byte(fmt.Sprintf(`{
			"app_id": "builtin-jira",
			"slug": "jira",
			"title": "Jira",
			"description": "Jira MCP",
			"kind": "mcp_http",
			"auth_type": "token",
			"endpoint_url": %q
		}`, jiraURL)), 0o644)
	}

	writeHubFiles("v1", "v1", "https://mcp.plane.so/v1/mcp", "http://jira-placeholder/mcp")

	authn := tenant.NewAuthenticator("hot-hub-secret")
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("hot-hub-vault-key"))
	cp.HubDir = tmpHub

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp.StartHubSync(ctx, 25*time.Millisecond)

	handler := cp.Handler()

	// 1. Admin customizes Jira URL to real intranet endpoint (`source = 'admin'`)
	saveJira := callRPC(t, handler, adminTok, "admin.mcp.catalog.save", map[string]any{
		"slug":         "jira",
		"title":        "内网 Jira",
		"kind":         "mcp_http",
		"auth_type":    "token",
		"endpoint_url": "http://10.88.0.12:8080/mcp",
	})
	if saveJira.Error != nil {
		t.Fatalf("admin.mcp.catalog.save failed: %+v", saveJira.Error)
	}

	// 2. Edit Hub files on disk while `controld` is running (NO restart, NO rebuild!)
	writeHubFiles("v2-hot-updated", "v2-hot-skill", "https://mcp.plane.so/v2-hot/mcp", "http://jira-placeholder-v2/mcp")

	// Wait for background hot-reload ticker to pick up SHA-256 changes automatically
	deadline := time.Now().Add(2 * time.Second)
	hotLoaded := false
	for time.Now().Before(deadline) {
		tplResp := callRPC(t, handler, aliceTok, "bot.templates", map[string]any{})
		var tplOut struct {
			Templates []bot.BotTemplate `json:"templates"`
		}
		_ = json.Unmarshal(tplResp.Result, &tplOut)
		if len(tplOut.Templates) == 1 && tplOut.Templates[0].Tagline == "简介-v2-hot-updated" {
			hotLoaded = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !hotLoaded {
		t.Fatalf("expected background hub hot-reload to update bot.templates automatically without restart")
	}

	// 3. Desktop user creates a new Bot from `chief-assistant` -> sees the hot-updated prompt!
	createResp := callRPC(t, handler, aliceTok, "bot.create", map[string]any{
		"template_id": "chief-assistant",
	})
	if createResp.Error != nil {
		t.Fatalf("bot.create failed: %+v", createResp.Error)
	}
	var createdBot bot.Bot
	_ = json.Unmarshal(createResp.Result, &createdBot)
	if createdBot.Instructions != "系统提示词-v2-hot-updated" {
		t.Fatalf("expected newly created Bot to have hot-updated instructions, got %q", createdBot.Instructions)
	}

	// 4. Public skill & Plane MCP endpoint hot-updated, while admin-customized Jira intranet URL was preserved!
	skGet := callRPC(t, handler, aliceTok, "skills.get", map[string]any{"name": "assistant-getting-started"})
	var gotSkill bot.Skill
	_ = json.Unmarshal(skGet.Result, &gotSkill)
	if !strings.Contains(gotSkill.Body, "引导步骤-v2-hot-skill") {
		t.Fatalf("expected hot-updated skill body, got %q", gotSkill.Body)
	}

	catList := callRPC(t, handler, aliceTok, "apps.catalog.list", map[string]any{})
	var gotCat struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	_ = json.Unmarshal(catList.Result, &gotCat)
	urlsBySlug := map[string]string{}
	for _, a := range gotCat.Apps {
		urlsBySlug[a.Slug] = a.EndpointURL
	}
	if urlsBySlug["plane"] != "https://mcp.plane.so/v2-hot/mcp" {
		t.Fatalf("expected Plane MCP endpoint to hot-update, got %q", urlsBySlug["plane"])
	}
	if urlsBySlug["jira"] != "http://10.88.0.12:8080/mcp" {
		t.Fatalf("expected admin intranet Jira URL to resist hub overwrite, got %q", urlsBySlug["jira"])
	}
}

func TestHubSync_TombstonesRemoveHubEntriesAndPreserveAdminOverrides(t *testing.T) {
	tmpHub := filepath.Join(t.TempDir(), "vbot-hub")
	for _, sub := range []string{"bots", "skills", "mcp"} {
		if err := os.MkdirAll(filepath.Join(tmpHub, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	_ = os.WriteFile(filepath.Join(tmpHub, "bots", "chief-assistant.json"), []byte(`{
		"format": "vcoderbot.grok/1",
		"name": "首席助理",
		"avatar": "👑",
		"role": "chief",
		"default_primary": true,
		"description": "保留岗位",
		"instructions": "chief prompt",
		"skills": [],
		"routines": [],
		"plugins": [],
		"memories": []
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(tmpHub, "bots", "retired-bot.json"), []byte(`{
		"format": "vcoderbot.grok/1",
		"name": "待下架岗位",
		"avatar": "🧪",
		"role": "retired",
		"description": "将被墓碑清理",
		"instructions": "retired prompt",
		"skills": [],
		"routines": [],
		"plugins": [],
		"memories": []
	}`), 0o644)

	_ = os.WriteFile(filepath.Join(tmpHub, "skills", "keep-skill.md"), []byte(
		"---\nname: keep-skill\ndescription: 保留技能\n---\n\nKeep steps.\n",
	), 0o644)
	_ = os.WriteFile(filepath.Join(tmpHub, "skills", "retired-skill.md"), []byte(
		"---\nname: retired-skill\ndescription: 待下架技能\n---\n\nRetired steps.\n",
	), 0o644)

	_ = os.WriteFile(filepath.Join(tmpHub, "mcp", "retired-mcp.json"), []byte(`{
		"app_id": "builtin-retired-mcp",
		"slug": "retired-mcp",
		"title": "Retired MCP",
		"description": "Will be removed via tombstone",
		"kind": "mcp_http",
		"auth_type": "token",
		"endpoint_url": "https://retired.example.com/mcp"
	}`), 0o644)
	_ = os.WriteFile(filepath.Join(tmpHub, "mcp", "admin-kept-mcp.json"), []byte(`{
		"app_id": "builtin-admin-kept",
		"slug": "admin-kept-mcp",
		"title": "Admin Kept MCP",
		"description": "Will be overridden by admin",
		"kind": "mcp_http",
		"auth_type": "token",
		"endpoint_url": "https://placeholder.example.com/mcp"
	}`), 0o644)

	authn := tenant.NewAuthenticator(strings.Repeat("t", 32))
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New(strings.Repeat("v", 32)))
	cp.HubDir = tmpHub

	ctx := context.Background()
	if _, err := cp.SyncHub(ctx, false); err != nil {
		t.Fatalf("initial SyncHub: %v", err)
	}
	handler := cp.Handler()

	// Admin overrides `admin-kept-mcp` (`source = 'admin'`), so hub tombstones must preserve it.
	saveAdmin := callRPC(t, handler, adminTok, "admin.mcp.catalog.save", map[string]any{
		"slug":         "admin-kept-mcp",
		"title":        "内网保留 MCP",
		"kind":         "mcp_http",
		"auth_type":    "token",
		"endpoint_url": "http://10.99.0.10:8080/mcp",
	})
	if saveAdmin.Error != nil {
		t.Fatalf("admin.mcp.catalog.save failed: %+v", saveAdmin.Error)
	}

	// Remove retired files from disk and publish catalog.json with tombstones.
	_ = os.Remove(filepath.Join(tmpHub, "bots", "retired-bot.json"))
	_ = os.Remove(filepath.Join(tmpHub, "skills", "retired-skill.md"))
	_ = os.Remove(filepath.Join(tmpHub, "mcp", "retired-mcp.json"))
	_ = os.Remove(filepath.Join(tmpHub, "mcp", "admin-kept-mcp.json"))
	_ = os.WriteFile(filepath.Join(tmpHub, "catalog.json"), []byte(`{
		"version": 1,
		"bots": [],
		"skills": [],
		"mcp": [],
		"removed": {
			"bots": ["retired-bot", "chief-assistant"],
			"skills": ["retired-skill"],
			"mcp": ["retired-mcp", "admin-kept-mcp"]
		}
	}`), 0o644)

	st, err := cp.SyncHub(ctx, false)
	if err != nil {
		t.Fatalf("tombstone SyncHub: %v", err)
	}
	if st.TemplatesRemoved != 1 || st.SkillsRemoved != 1 || st.AppsRemoved != 1 {
		t.Fatalf("expected 1 template, 1 skill, 1 app removed, got %+v", st)
	}

	// `chief-assistant` is still active on disk -> survives even if listed in removed; `retired-bot` is gone.
	tplResp := callRPC(t, handler, aliceTok, "bot.templates", map[string]any{})
	var tplOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	_ = json.Unmarshal(tplResp.Result, &tplOut)
	if len(tplOut.Templates) != 1 || tplOut.Templates[0].TemplateID != "chief-assistant" {
		t.Fatalf("expected only chief-assistant template remaining, got %+v", tplOut.Templates)
	}

	skResp := callRPC(t, handler, aliceTok, "skills.list", map[string]any{})
	var skOut struct {
		Skills []bot.Skill `json:"skills"`
	}
	_ = json.Unmarshal(skResp.Result, &skOut)
	if len(skOut.Skills) != 1 || skOut.Skills[0].Name != "keep-skill" {
		t.Fatalf("expected only keep-skill remaining, got %+v", skOut.Skills)
	}

	catResp := callRPC(t, handler, aliceTok, "apps.catalog.list", map[string]any{})
	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	_ = json.Unmarshal(catResp.Result, &catOut)
	if len(catOut.Apps) != 1 || catOut.Apps[0].Slug != "admin-kept-mcp" || catOut.Apps[0].EndpointURL != "http://10.99.0.10:8080/mcp" {
		t.Fatalf("expected admin-overridden MCP to survive tombstone and retired-mcp to be deleted, got %+v", catOut.Apps)
	}
}
