package controlhttp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const testHubCommit = "3e01202355c866b0aef85d17c6965613e1866076"

// resolveTestHubDir synthesizes a standalone hub fixture directory in `t.TempDir()`
// so unit tests stay 100% self-contained inside `vbot-controld` without probing sibling repositories,
// while binaries remain free of embedded/compiled-in templates, skills, or MCP catalogs.
func resolveTestHubDir(t *testing.T) string {
	t.Helper()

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
		`{"app_id":"builtin-github","slug":"github","title":"GitHub · 代码评审","description":"GitHub","kind":"github","auth_type":"token","endpoint_url":"https://api.github.com","provider":"vbot","family":"github","provides":["code_host"],` +
			`"connection":{"probe_path":"/user","device_flow":{"device_code_url":"https://github.com/login/device/code","token_url":"https://github.com/login/oauth/access_token","scope":"repo read:org"}},` +
			`"plugin":{"version":1,"tool_service_url":"http://forge-mcp/mcp","tool_aliases":` + testForgeAliases + `,"always_confirm":["pr_comment","pr_resolve_thread"]}}`,
		`{"app_id":"builtin-gitea","slug":"gitea","title":"Gitea · 代码评审","description":"Gitea","kind":"gitea","auth_type":"token","endpoint_url":"https://gitea.cn","token_prefix":"token ","provider":"vbot","family":"gitea","provides":["code_host"],` +
			`"connection":{"api_path":"/api/v1","probe_path":"/user"},` +
			`"plugin":{"version":1,"tool_service_url":"http://forge-mcp/mcp","tool_aliases":` + testForgeAliases + `,"always_confirm":["pr_comment","pr_resolve_thread"]}}`,
		`{"app_id":"builtin-coder","slug":"coder","title":"K8s Coder","description":"Coder","kind":"coder","auth_type":"token","endpoint_url":"https://coder.example.com","token_header":"Coder-Session-Token","token_prefix":""}`,
		`{"app_id":"builtin-plane","slug":"plane","title":"Plane","description":"Plane","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mcp.plane.so/http/mcp"}`,
		`{"app_id":"builtin-jira","slug":"jira","title":"Jira","description":"Jira","kind":"mcp_http","auth_type":"token","endpoint_url":"http://jira-mcp/mcp","token_prefix":"Token "}`,
		`{"app_id":"builtin-confluence","slug":"confluence","title":"Confluence","description":"Confluence","kind":"mcp_http","auth_type":"token","endpoint_url":"http://confluence-mcp/mcp","token_prefix":"Token "}`,
		`{"app_id":"builtin-feishu","slug":"feishu","title":"飞书云文档","description":"Feishu","kind":"mcp_http","auth_type":"oauth","endpoint_url":"https://mcp.feishu.cn/mcp","token_header":"X-Lark-MCP-UAT","token_prefix":"","oauth_authorize_url":"https://accounts.feishu.cn/open-apis/authen/v1/authorize","oauth_token_url":"https://open.feishu.cn/open-apis/authen/v2/oauth/token","oauth_token_body":"json","oauth_scopes":"docx:document:readonly offline_access"}`,
		`{"app_id":"builtin-rancher","slug":"rancher","title":"Rancher","description":"Rancher","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mock.rancher.mcp","token_header":"R_token","token_prefix":""}`,
		`{"app_id":"builtin-postman","slug":"postman","title":"Postman","description":"Postman","kind":"mcp_http","auth_type":"token","endpoint_url":"https://mcp.postman.com/mcp"}`,
	}
	for _, raw := range mcpApps {
		var app struct{ Slug string }
		_ = json.Unmarshal([]byte(raw), &app)
		_ = os.WriteFile(filepath.Join(root, "mcp", app.Slug+".json"), []byte(raw), 0o644)
	}
	return root
}

// hubDirTransport is a fake GitHub: every request returns `dir` packed like a GitHub tarball
// (top-level folder plus a pax header carrying the commit). When `dir` has no catalog.json,
// one is generated from the files the way vbot-hub's validate.mjs does (tombstones from removed.json).
type hubDirTransport struct {
	dir      string
	commit   string
	status   int                                 // non-zero: answer with this HTTP status instead
	extra    func(tw *tar.Writer, prefix string) // extra raw tar entries
	onFetch  func()                              // called when a download starts (to simulate things happening meanwhile)
	requests []string
}

func (h *hubDirTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h.requests = append(h.requests, req.URL.String())
	if h.onFetch != nil {
		h.onFetch()
	}
	if h.status != 0 {
		return &http.Response{StatusCode: h.status, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}, Request: req}, nil
	}
	body, err := h.archive()
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: req}, nil
}

func (h *hubDirTransport) archive() ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": h.commit}}); err != nil {
		return nil, err
	}
	prefix := "curu-labs-vbot-hub-" + h.commit[:7] + "/"
	add := func(name string, raw []byte) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: prefix + name, Mode: 0o644, Size: int64(len(raw))}); err != nil {
			return err
		}
		_, err := tw.Write(raw)
		return err
	}
	hasCatalog := false
	err := filepath.WalkDir(h.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(h.dir, p)
		hasCatalog = hasCatalog || rel == "catalog.json"
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return add(filepath.ToSlash(rel), raw)
	})
	if err != nil {
		return nil, err
	}
	if !hasCatalog {
		if err := add("catalog.json", buildTestHubCatalog(h.dir)); err != nil {
			return nil, err
		}
	}
	if h.extra != nil {
		h.extra(tw, prefix)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildTestHubCatalog mirrors vbot-hub scripts/validate.mjs: paths and fingerprints of every file plus tombstones.
func buildTestHubCatalog(dir string) []byte {
	sum := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	files := func(sub, ext string) []string {
		ents, _ := os.ReadDir(filepath.Join(dir, sub))
		var out []string
		for _, e := range ents {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ext) {
				out = append(out, e.Name())
			}
		}
		return out
	}
	cat := map[string]any{"version": 1}
	var bots, skills, mcp []map[string]any
	for _, name := range files("bots", ".json") {
		raw, _ := os.ReadFile(filepath.Join(dir, "bots", name))
		bots = append(bots, map[string]any{"path": "bots/" + name, "sha256": sum(raw)})
	}
	for _, name := range files("skills", ".md") {
		raw, _ := os.ReadFile(filepath.Join(dir, "skills", name))
		n, d, b, err := bot.ParseSkillMarkdown(string(raw))
		if err != nil {
			continue
		}
		skills = append(skills, map[string]any{"path": "skills/" + name, "sha256": bot.SkillSHA256(n, d, b)})
	}
	for _, name := range files("mcp", ".json") {
		raw, _ := os.ReadFile(filepath.Join(dir, "mcp", name))
		entry := map[string]any{"path": "mcp/" + name, "sha256": sum(raw)}
		var app struct{ Icon string }
		_ = json.Unmarshal(raw, &app)
		if app.Icon != "" {
			svg, _ := os.ReadFile(filepath.Join(dir, "mcp", app.Icon))
			entry["icon"] = app.Icon
			entry["icon_sha256"] = sum([]byte(strings.ReplaceAll(string(svg), "\r\n", "\n")))
		}
		mcp = append(mcp, entry)
	}
	cat["bots"], cat["skills"], cat["mcp"] = bots, skills, mcp
	removed := map[string][]string{"bots": {}, "skills": {}, "mcp": {}}
	if raw, err := os.ReadFile(filepath.Join(dir, "removed.json")); err == nil {
		_ = json.Unmarshal(raw, &removed)
	}
	cat["removed"] = removed
	out, _ := json.MarshalIndent(cat, "", "  ")
	return out
}

// useTestHub points the control plane at a fake GitHub serving `dir` and runs one manual sync.
func useTestHub(t *testing.T, cp *ControlPlane, dir string) *hubDirTransport {
	t.Helper()
	tr := &hubDirTransport{dir: dir, commit: testHubCommit}
	cp.HubTransport = tr
	ctx := context.Background()
	if _, err := cp.SaveHubSettings(ctx, "test", service.SaveHubSettingsInput{Repo: "curu-labs/vbot-hub", Ref: "main"}); err != nil {
		t.Fatalf("SaveHubSettings: %v", err)
	}
	if st, err := cp.SyncHub(ctx, true); err != nil {
		t.Fatalf("SyncHub: %v (%+v)", err, st)
	}
	return tr
}

func TestHubSync_UnconfiguredEmptyStartupAndBootstrapFallback(t *testing.T) {
	authn := auth.NewAuthenticator("no-hub-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(auth.Principal{UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New("no-hub-vault-key"))
	tr := &hubDirTransport{dir: resolveTestHubDir(t), commit: testHubCommit}
	cp.HubTransport = tr

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Starting without a configured hub repo must succeed cleanly and never download anything.
	cp.StartHubSync(ctx)
	handler := cp.Handler()

	// 1. Verify zero compiled-in templates, public skills, or MCP catalog apps
	var tplOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots/templates", nil).Decode(t, &tplOut)
	if len(tplOut.Templates) != 0 {
		t.Fatalf("expected 0 templates when hub is unconfigured, got %d", len(tplOut.Templates))
	}

	var skOut struct {
		Skills []bot.Skill `json:"skills"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/skills", nil).Decode(t, &skOut)
	if len(skOut.Skills) != 0 {
		t.Fatalf("expected 0 public skills when hub is unconfigured, got %d", len(skOut.Skills))
	}

	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/apps/catalog", nil).Decode(t, &catOut)
	if len(catOut.Apps) != 0 {
		t.Fatalf("expected 0 catalog apps when hub is unconfigured, got %d", len(catOut.Apps))
	}

	// 2. First-login `auto_bootstrap` still works cleanly using minimal assistant fallback (`bot-lite` `bootstrap.go` parity)
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &listOut)
	if len(listOut.Bots) != 1 || !listOut.Bots[0].IsPrimary || listOut.Bots[0].Name != "首席助理" {
		t.Fatalf("expected minimal primary assistant on unconfigured hub bootstrap, got %+v", listOut.Bots)
	}
	if len(tr.requests) != 0 {
		t.Fatalf("unconfigured hub must not download, got %v", tr.requests)
	}
}

func TestHubSync_AutoPullAndAdminOverrideProtection(t *testing.T) {
	tmpHub := filepath.Join(t.TempDir(), "vbot-hub")
	for _, sub := range []string{"bots", "skills", "mcp/icons"} {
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
			"icon": "icons/plane.svg",
			"description": "Plane MCP",
			"kind": "mcp_http",
			"auth_type": "token",
			"endpoint_url": %q
		}`, planeURL)), 0o644)
		_ = os.WriteFile(filepath.Join(tmpHub, "mcp", "icons", "plane.svg"), []byte("<svg viewBox=\"0 0 1 1\">\r\n</svg>\r\n"), 0o644)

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

	authn := auth.NewAuthenticator("hot-hub-secret")
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(auth.Principal{UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(auth.Principal{UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New("hot-hub-vault-key"))
	handler := cp.Handler()

	// Auto pull stays off until an admin has synced this repo manually once.
	tr := &hubDirTransport{dir: tmpHub, commit: testHubCommit}
	cp.HubTransport = tr
	if res := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/hub/settings", map[string]any{
		"repo": "curu-labs/vbot-hub", "ref": "main", "poll_interval_sec": 60,
	}); !res.OK() {
		t.Fatalf("PUT hub settings: %d %s", res.Status, res.Body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cp.StartHubSync(ctx)
	time.Sleep(200 * time.Millisecond)
	cancel()
	if len(tr.requests) != 0 {
		t.Fatalf("auto pull must wait for a manual sync of the new repo, got %v", tr.requests)
	}
	var st service.HubSyncStatus
	doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/hub/sync", nil).Decode(t, &st)
	if st.SyncedCommit != testHubCommit || st.Commit != testHubCommit || st.TemplatesUpdated != 1 || st.SkillsUpdated != 1 || st.AppsUpdated != 2 {
		t.Fatalf("unexpected manual sync result %+v", st)
	}
	if want := "https://codeload.github.com/curu-labs/vbot-hub/tar.gz/main"; tr.requests[0] != want {
		t.Fatalf("download url = %q, want %q", tr.requests[0], want)
	}

	// 1. Admin customizes Jira URL to real intranet endpoint (`source = 'admin'`)
	if saveJira := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":         "jira",
		"title":        "内网 Jira",
		"kind":         "mcp_http",
		"auth_type":    "token",
		"endpoint_url": "http://10.88.0.12:8080/mcp",
	}); !saveJira.OK() {
		t.Fatalf("PUT /api/v1/admin/mcp-catalog failed: status=%d body=%s", saveJira.Status, string(saveJira.Body))
	}

	// 2. A new commit lands in the hub repo; the background loop picks it up without a restart.
	writeHubFiles("v2-hot-updated", "v2-hot-skill", "https://mcp.plane.so/v2-hot/mcp", "http://jira-placeholder-v2/mcp")
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	cp.StartHubSync(ctx)

	deadline := time.Now().Add(2 * time.Second)
	hotLoaded := false
	for time.Now().Before(deadline) {
		var tplOut struct {
			Templates []bot.BotTemplate `json:"templates"`
		}
		doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots/templates", nil).Decode(t, &tplOut)
		if len(tplOut.Templates) == 1 && tplOut.Templates[0].Tagline == "简介-v2-hot-updated" {
			hotLoaded = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !hotLoaded {
		t.Fatalf("expected background hub pull to update templates automatically without restart")
	}

	// 3. Desktop user creates a new Bot from `chief-assistant` -> sees the hot-updated prompt!
	var createdBot bot.Bot
	doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"template_id": "chief-assistant",
	}).Decode(t, &createdBot)
	if createdBot.Instructions != "系统提示词-v2-hot-updated" {
		t.Fatalf("expected newly created Bot to have hot-updated instructions, got %q", createdBot.Instructions)
	}

	// 4. Public skill & Plane MCP endpoint hot-updated, while admin-customized Jira intranet URL was preserved!
	var gotSkill bot.Skill
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/skills/by-name/assistant-getting-started", nil).Decode(t, &gotSkill)
	if !strings.Contains(gotSkill.Body, "引导步骤-v2-hot-skill") {
		t.Fatalf("expected hot-updated skill body, got %q", gotSkill.Body)
	}

	var gotCat struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/apps/catalog", nil).Decode(t, &gotCat)
	apps := map[string]ecosystem.CatalogApp{}
	for _, a := range gotCat.Apps {
		apps[a.Slug] = a
	}
	if apps["plane"].EndpointURL != "https://mcp.plane.so/v2-hot/mcp" || !strings.HasPrefix(apps["plane"].Icon, "data:image/svg+xml;base64,") {
		t.Fatalf("expected Plane MCP endpoint and icon to hot-update, got %+v", apps["plane"])
	}
	if apps["jira"].EndpointURL != "http://10.88.0.12:8080/mcp" {
		t.Fatalf("expected admin intranet Jira URL to resist hub overwrite, got %q", apps["jira"].EndpointURL)
	}

	// 5. Unchanged content: an automatic pass writes nothing, a manual sync still runs.
	before := cp.GetHubSyncStatus()
	if st, err := cp.SyncHub(context.Background(), false); err != nil || st.LastSyncedAtMs != before.LastSyncedAtMs {
		t.Fatalf("automatic sync of unchanged content must be a no-op: %+v %v", st, err)
	}
	time.Sleep(2 * time.Millisecond)
	if st, err := cp.SyncHub(context.Background(), true); err != nil || st.LastSyncedAtMs == before.LastSyncedAtMs || st.TemplatesUpdated != 0 {
		t.Fatalf("manual sync of unchanged content must run without changes: %+v %v", st, err)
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

	authn := auth.NewAuthenticator(strings.Repeat("t", 32))
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(auth.Principal{UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(auth.Principal{UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.AllowPrivateEndpoints = true
	cp.SetVault(vault.New(strings.Repeat("v", 32)))
	useTestHub(t, cp, tmpHub)
	ctx := context.Background()
	handler := cp.Handler()

	// Admin overrides `admin-kept-mcp` (`source = 'admin'`), so hub tombstones must preserve it.
	if saveAdmin := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":         "admin-kept-mcp",
		"title":        "内网保留 MCP",
		"kind":         "mcp_http",
		"auth_type":    "token",
		"endpoint_url": "http://10.99.0.10:8080/mcp",
	}); !saveAdmin.OK() {
		t.Fatalf("PUT /api/v1/admin/mcp-catalog failed: status=%d body=%s", saveAdmin.Status, string(saveAdmin.Body))
	}

	// Remove retired files and list them in removed.json (catalog.json's `removed` is generated from it).
	_ = os.Remove(filepath.Join(tmpHub, "bots", "retired-bot.json"))
	_ = os.Remove(filepath.Join(tmpHub, "skills", "retired-skill.md"))
	_ = os.Remove(filepath.Join(tmpHub, "mcp", "retired-mcp.json"))
	_ = os.Remove(filepath.Join(tmpHub, "mcp", "admin-kept-mcp.json"))
	_ = os.WriteFile(filepath.Join(tmpHub, "removed.json"), []byte(`{
		"bots": ["retired-bot"],
		"skills": ["retired-skill"],
		"mcp": ["admin-kept-mcp", "retired-mcp"]
	}`), 0o644)

	st, err := cp.SyncHub(ctx, false)
	if err != nil {
		t.Fatalf("tombstone SyncHub: %v", err)
	}
	if st.TemplatesRemoved != 1 || st.SkillsRemoved != 1 || st.AppsRemoved != 1 {
		t.Fatalf("expected 1 template, 1 skill, 1 app removed, got %+v", st)
	}

	var tplOut struct {
		Templates []bot.BotTemplate `json:"templates"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots/templates", nil).Decode(t, &tplOut)
	if len(tplOut.Templates) != 1 || tplOut.Templates[0].TemplateID != "chief-assistant" {
		t.Fatalf("expected only chief-assistant template remaining, got %+v", tplOut.Templates)
	}

	var skOut struct {
		Skills []bot.Skill `json:"skills"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/skills", nil).Decode(t, &skOut)
	if len(skOut.Skills) != 1 || skOut.Skills[0].Name != "keep-skill" {
		t.Fatalf("expected only keep-skill remaining, got %+v", skOut.Skills)
	}

	var catOut struct {
		Apps []ecosystem.CatalogApp `json:"apps"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/apps/catalog", nil).Decode(t, &catOut)
	if len(catOut.Apps) != 1 || catOut.Apps[0].Slug != "admin-kept-mcp" || catOut.Apps[0].EndpointURL != "http://10.99.0.10:8080/mcp" {
		t.Fatalf("expected admin-overridden MCP to survive tombstone and retired-mcp to be deleted, got %+v", catOut.Apps)
	}

	// A tombstone that is still active is rejected as a whole batch.
	_ = os.WriteFile(filepath.Join(tmpHub, "removed.json"), []byte(`{"bots":["chief-assistant"],"skills":[],"mcp":[]}`), 0o644)
	if _, err := cp.SyncHub(ctx, false); err == nil || !strings.Contains(err.Error(), "仍在架") {
		t.Fatalf("expected active tombstone to be rejected, got %v", err)
	}
}

func TestHubSync_RejectedBatchKeepsLiveVersion(t *testing.T) {
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, nil)
	dir := resolveTestHubDir(t)
	tr := useTestHub(t, cp, dir)
	ctx := context.Background()
	live := cp.GetHubSyncStatus()
	tpl, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant")

	// 1. A file changed without regenerating catalog.json: nothing is written, the live version stays.
	if err := os.WriteFile(filepath.Join(dir, "catalog.json"), buildTestHubCatalog(dir), 0o644); err != nil {
		t.Fatal(err)
	}
	raw := `{"format":"vcoderbot.grok/1","name":"首席助理","role":"chief","default_primary":true,"description":"tampered","instructions":"tampered","skills":[],"routines":[],"plugins":[],"memories":[]}`
	_ = os.WriteFile(filepath.Join(dir, "bots", "chief-assistant.json"), []byte(raw), 0o644)
	tr.commit = "badbadbadbadbadbadbadbadbadbadbadbadbadb"
	st, err := cp.SyncHub(ctx, false)
	if err == nil || !strings.Contains(err.Error(), "指纹") {
		t.Fatalf("expected fingerprint mismatch, got %v", err)
	}
	if st.SyncedCommit != live.SyncedCommit || st.Commit != tr.commit || !strings.Contains(st.LastError, "指纹") {
		t.Fatalf("failed sync must keep the live version: %+v", st)
	}
	if got, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant"); got.Instructions != tpl.Instructions {
		t.Fatalf("rejected batch must not be written, got %q", got.Instructions)
	}
	if got := cp.GetHubSyncStatus(); got.SyncedCommit != testHubCommit || got.LastError == "" {
		t.Fatalf("stored status lost the live version: %+v", got)
	}

	// 2. Unsafe archive entries: a symlink on a whitelisted path rejects the batch; other paths are ignored.
	_ = os.Remove(filepath.Join(dir, "catalog.json"))
	tr.extra = func(tw *tar.Writer, prefix string) {
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: prefix + "skills/evil.md", Linkname: "/etc/passwd"})
	}
	if _, err := cp.SyncHub(ctx, true); err == nil || !strings.Contains(err.Error(), "不是普通文件") {
		t.Fatalf("expected symlink to be rejected, got %v", err)
	}
	tr.extra = func(tw *tar.Writer, prefix string) {
		for _, name := range []string{"README.md", "../escape.json", "bots/nested/x.json"} {
			_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: prefix + name, Mode: 0o644, Size: 2})
			_, _ = tw.Write([]byte("{}"))
		}
	}
	if st, err := cp.SyncHub(ctx, true); err != nil || st.SyncedCommit != tr.commit {
		t.Fatalf("expected ignored extras and a successful sync, got %+v %v", st, err)
	}

	// 3. Download failure: recorded as the last check, content untouched.
	tr.status = http.StatusNotFound
	st, err = cp.SyncHub(ctx, true)
	if err == nil || !strings.Contains(st.LastCheckError, "不存在") || st.SyncedCommit != tr.commit {
		t.Fatalf("expected a download error and an unchanged live version, got %+v %v", st, err)
	}
}

func TestHubSync_SettingsAPI(t *testing.T) {
	authn := auth.NewAuthenticator(strings.Repeat("s", 32))
	exp := time.Now().Add(time.Hour).Unix()
	adminTok, _ := authn.SignToken(auth.Principal{UserID: "admin_root", ExpUnix: exp})
	aliceTok, _ := authn.SignToken(auth.Principal{UserID: "user_alice", ExpUnix: exp})
	cp := newTestCP(t, noopProvider{}, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.SetVault(vault.New(strings.Repeat("k", 32)))
	h := cp.Handler()
	ctx := context.Background()
	limits := cp.EffectiveTokenLimits()

	var got service.HubSettingsView
	doAPI(t, h, adminTok, http.MethodGet, "/api/v1/admin/hub/settings", nil).Decode(t, &got)
	if got != (service.HubSettingsView{Ref: "main", PollIntervalSec: 300}) {
		t.Fatalf("unexpected defaults %+v", got)
	}
	if res := doAPI(t, h, aliceTok, http.MethodGet, "/api/v1/admin/hub/settings", nil); res.Status != http.StatusForbidden {
		t.Fatalf("non-admin must be rejected, got %d", res.Status)
	}
	for _, bad := range []map[string]any{
		{"repo": "not a repo"},
		{"repo": "a/b", "ref": "../x"},
		{"repo": "a/b", "poll_interval_sec": 10},
		{"repo": "a/b", "token": "x", "clear_token": true},
	} {
		if res := doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/hub/settings", bad); res.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d %s", bad, res.Status, res.Body)
		}
	}

	const secret = "github_pat_supersecretvalue"
	res := doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/hub/settings", map[string]any{
		"repo": "curu-labs/vbot-hub", "ref": "main", "poll_interval_sec": 600, "token": secret,
	})
	res.Decode(t, &got)
	if !got.TokenConfigured || got.PollIntervalSec != 600 || strings.Contains(string(res.Body), secret) {
		t.Fatalf("unexpected save result %s", res.Body)
	}
	// Saving hub settings first must not freeze quotas: they keep coming from flags.
	if err := cp.LoadPlatformSettings(ctx); err != nil || cp.EffectiveTokenLimits() != limits {
		t.Fatalf("hub-only row must not override quotas: %+v %v", cp.EffectiveTokenLimits(), err)
	}

	// With a token the download goes through the GitHub API and carries the token.
	tr := &hubDirTransport{dir: resolveTestHubDir(t), commit: testHubCommit}
	var authHeader string
	cp.HubTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		authHeader = req.Header.Get("Authorization")
		return tr.RoundTrip(req)
	})
	if _, err := cp.SyncHub(ctx, true); err != nil {
		t.Fatal(err)
	}
	if want := "https://api.github.com/repos/curu-labs/vbot-hub/tarball/main"; tr.requests[0] != want || authHeader != "Bearer "+secret {
		t.Fatalf("token download went to %q with %q", tr.requests[0], authHeader)
	}

	// Saving quotas and hub settings never overwrite each other.
	if res := doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/settings", map[string]any{
		"max_tpm_global": 5000, "max_tpm_per_user": 2000, "max_turns_per_user": 3,
	}); !res.OK() {
		t.Fatalf("save quotas: %d %s", res.Status, res.Body)
	}
	doAPI(t, h, adminTok, http.MethodGet, "/api/v1/admin/hub/settings", nil).Decode(t, &got)
	if got.Repo != "curu-labs/vbot-hub" || !got.TokenConfigured {
		t.Fatalf("quota save clobbered hub settings: %+v", got)
	}

	// Changing the repo drops the old token.
	doAPI(t, h, adminTok, http.MethodPut, "/api/v1/admin/hub/settings", map[string]any{
		"repo": "other-org/vbot-hub", "ref": "v1.2.0", "poll_interval_sec": 0,
	}).Decode(t, &got)
	if got.TokenConfigured || got.Ref != "v1.2.0" {
		t.Fatalf("repo change must clear the token: %+v", got)
	}
	if q := cp.GetAdminQuotas(ctx); q.MaxTPMGlobal != 5000 || q.MaxTurnsPerUser != 3 {
		t.Fatalf("hub save clobbered quotas: %+v", q)
	}
}

// 技能文件头部是空的（`---\n---\n`）曾让解析器越界 panic：现在整批被拒绝，线上版本不变，同步任务的租约也被释放。
func TestHubSync_EmptySkillHeaderIsRejectedAndLeaseReleased(t *testing.T) {
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, nil)
	dir := resolveTestHubDir(t)
	tr := useTestHub(t, cp, dir)
	ctx := context.Background()
	live := cp.GetHubSyncStatus()

	_ = os.WriteFile(filepath.Join(dir, "skills", "broken.md"), []byte("---\n---\n"), 0o644)
	tr.commit = "badbadbadbadbadbadbadbadbadbadbadbadbadb"
	if _, err := cp.SyncHub(ctx, true); err == nil {
		t.Fatal("a skill with an empty header must be rejected")
	}
	if got := cp.GetHubSyncStatus(); got.SyncedCommit != live.SyncedCommit || got.LastError == "" {
		t.Fatalf("live version must stay: %+v", got)
	}
	// 租约释放了：删掉坏文件后，下一次手动同步能正常执行，而不是一直"同步进行中"。
	_ = os.Remove(filepath.Join(dir, "skills", "broken.md"))
	if st, err := cp.SyncHub(ctx, true); err != nil || st.SyncedCommit != tr.commit {
		t.Fatalf("lease was not released: %+v %v", st, err)
	}
}

// 一批内容要么全部写入，要么一个都不写：中途失败时，已经写过的机器人模板、技能和下架都要回滚。
func TestHubSync_BatchIsAtomic(t *testing.T) {
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, nil)
	dir := resolveTestHubDir(t)
	tr := useTestHub(t, cp, dir)
	ctx := context.Background()
	live := cp.GetHubSyncStatus()
	before, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant")

	// 管理员已经建了一个 app_id 为 builtin-extra 的条目；hub 新增的 extra 用了同一个 app_id，校验过得了、写库才会撞上。
	if _, err := cp.Apps.SaveCatalogAppAdmin(ctx, ecosystem.SaveCatalogAppInput{
		AppID: "builtin-extra", Slug: "custom-extra", Title: "Custom", Description: "d", Kind: "mcp_http", AuthType: "token", EndpointURL: "https://custom.example/mcp",
	}); err != nil {
		t.Fatalf("seed admin app: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "mcp", "extra.json"), []byte(`{"app_id":"builtin-extra","slug":"extra","title":"Extra","description":"d","kind":"mcp_http","auth_type":"token","endpoint_url":"https://extra.example/mcp"}`), 0o644)
	raw := `{"format":"vcoderbot.grok/1","name":"首席助理","role":"chief","default_primary":true,"description":"new","instructions":"changed-by-failed-batch","skills":[],"routines":[],"plugins":[],"memories":[]}`
	_ = os.WriteFile(filepath.Join(dir, "bots", "chief-assistant.json"), []byte(raw), 0o644)
	_ = os.Remove(filepath.Join(dir, "bots", "swe-engineer.json"))
	_ = os.WriteFile(filepath.Join(dir, "removed.json"), []byte(`{"bots":["swe-engineer"],"skills":[],"mcp":[]}`), 0o644)
	tr.commit = "badbadbadbadbadbadbadbadbadbadbadbadbadb"

	st, err := cp.SyncHub(ctx, true)
	if err == nil {
		t.Fatal("expected the write to fail on the duplicate app_id")
	}
	if st.TemplatesUpdated != 0 || st.TemplatesRemoved != 0 || st.SyncedCommit != live.SyncedCommit {
		t.Fatalf("a failed batch must report nothing written and keep the live version: %+v", st)
	}
	if got, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant"); got.Instructions != before.Instructions {
		t.Fatalf("template update leaked out of a failed batch: %q", got.Instructions)
	}
	if _, ok := cp.Bots.ResolveTemplate(ctx, "swe-engineer"); !ok {
		t.Fatal("tombstone leaked out of a failed batch")
	}
}

// 下载期间管理员改了仓库：这次下载到的是旧仓库的内容，不能写进库里，也不能记成"线上当前版本"。
func TestHubSync_SettingsChangedDuringDownloadDiscardsResult(t *testing.T) {
	cp := newTestCP(t, noopProvider{}, runner.NewHub(""), nil, nil)
	dir := resolveTestHubDir(t)
	tr := useTestHub(t, cp, dir)
	ctx := context.Background()
	live := cp.GetHubSyncStatus()
	before, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant")

	raw := `{"format":"vcoderbot.grok/1","name":"首席助理","role":"chief","default_primary":true,"description":"old-repo","instructions":"from-the-old-repo","skills":[],"routines":[],"plugins":[],"memories":[]}`
	_ = os.WriteFile(filepath.Join(dir, "bots", "chief-assistant.json"), []byte(raw), 0o644)
	tr.commit = "badbadbadbadbadbadbadbadbadbadbadbadbadb"
	tr.onFetch = func() {
		tr.onFetch = nil
		if _, err := cp.SaveHubSettings(ctx, "admin", service.SaveHubSettingsInput{Repo: "other-org/other-hub", Ref: "main"}); err != nil {
			t.Errorf("SaveHubSettings: %v", err)
		}
	}
	if _, err := cp.SyncHub(ctx, true); !errors.Is(err, service.ErrHubSettingsChanged) {
		t.Fatalf("expected ErrHubSettingsChanged, got %v", err)
	}
	if got, _ := cp.Bots.ResolveTemplate(ctx, "chief-assistant"); got.Instructions != before.Instructions {
		t.Fatalf("content downloaded for the old settings was written: %q", got.Instructions)
	}
	if got := cp.GetHubSyncStatus(); got.SyncedRepo != live.SyncedRepo || got.SyncedCommit != live.SyncedCommit || got.LastError != "" {
		t.Fatalf("a discarded sync must not change the recorded result: %+v", got)
	}
	// 任务没有被"毒化"：按新设置再同步一次就能正常写入。
	st, err := cp.SyncHub(ctx, true)
	if err != nil || st.SyncedRepo != "other-org/other-hub" || st.TemplatesUpdated != 1 {
		t.Fatalf("sync with the new settings should work: %+v %v", st, err)
	}
}
