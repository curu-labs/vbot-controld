package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const pluginToolDecl = `{
  "format": "vbot.plugin/1",
  "slug": "github",
  "title": "GitHub",
  "description": "review tools",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com"},
  "tools": [
    {
      "name": "repo_list",
      "description": "list repos",
      "request": {"method": "GET", "path": "/user/repos"},
      "response_map": {"type": "list", "fields": {"full_name": "$.full_name"}}
    },
    {
      "name": "pr_comment",
      "description": "post review",
      "write": true,
      "always_confirm": true,
      "input_schema": {"type": "object", "required": ["repo", "pr_number", "body"]},
      "request": {"method": "POST", "path": "/repos/{repo}/pulls/{pr_number}/reviews", "body": {"event": "COMMENT"}},
      "preview": {"title": "review {repo}#{pr_number}", "fields": {"repo": "{repo}"}}
    }
  ]
}`

// openPluginServiceTest wires a ControlPlane with an AppStore that has one
// synced plugin and one granted plugin connection.
func openPluginServiceTest(t *testing.T) (*ControlPlane, auth.Principal, string) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "plugin_service.sqlite")
	gdb, db, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := ecosystem.NewAppStore(gdb, vault.New(strings.Repeat("v", 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "github.json"), []byte(pluginToolDecl), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := store.SyncPluginsFromDir(ctx, dir); err != nil || n != 1 {
		t.Fatalf("sync failed: n=%d err=%v", n, err)
	}
	caller := auth.Principal{UserID: "user-1"}
	conn, err := store.SaveConnection(ctx, caller, ecosystem.SaveConnectionInput{
		Name: "GitHub", Slug: "github", Kind: ecosystem.ConnKindPlugin,
		EndpointURL: "https://api.github.com", AuthHeader: "Authorization",
		Secret: func() *string { s := "gh_tok"; return &s }(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
		BotID: "bot-1", ConnectionID: conn.ConnectionID, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	cp := &ControlPlane{Apps: store}
	return cp, caller, conn.ConnectionID
}

func TestPreparePluginTool_ReadOnlyAllows(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	prof := botProfile("bot-1")
	handled, verdict, _, preview, err := cp.preparePluginTool(context.Background(), caller, prof, "repo_list", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if !handled || verdict == "" || preview != nil {
		t.Fatalf("expected handled allow without preview, got handled=%v verdict=%q preview=%v", handled, verdict, preview)
	}
	if verdict != "allow" {
		t.Fatalf("read-only tool must allow, got %q", verdict)
	}
}

func TestPreparePluginTool_WriteAsks(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	prof := botProfile("bot-1")
	args := json.RawMessage(`{"repo":"team/svc","pr_number":19,"body":"looks good"}`)
	handled, verdict, reason, preview, err := cp.preparePluginTool(context.Background(), caller, prof, "pr_comment", args)
	if err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if !handled || verdict != "ask" {
		t.Fatalf("write tool must ask, got handled=%v verdict=%q", handled, verdict)
	}
	if !strings.Contains(reason, "review team/svc#19") {
		t.Fatalf("preview title not rendered: %q", reason)
	}
	pm, ok := preview.(map[string]any)
	if !ok || pm["repo"] != "team/svc" {
		t.Fatalf("preview fields wrong: %#v", preview)
	}
}

func TestPreparePluginTool_MissingRequiredFails(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	prof := botProfile("bot-1")
	handled, _, _, _, err := cp.preparePluginTool(context.Background(), caller, prof, "pr_comment", json.RawMessage(`{"repo":"team/svc"}`))
	if !handled || err == nil || !strings.Contains(err.Error(), "missing required argument") {
		t.Fatalf("expected required-argument error, got handled=%v err=%v", handled, err)
	}
}

func TestPreparePluginTool_UnknownToolFallsThrough(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	prof := botProfile("bot-1")
	handled, _, _, _, err := cp.preparePluginTool(context.Background(), caller, prof, "not_a_tool", json.RawMessage(`{}`))
	if handled || err != nil {
		t.Fatalf("unknown tool must fall through, got handled=%v err=%v", handled, err)
	}
}

func TestExecutePluginTool_EndToEnd(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	prof := botProfile("bot-1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer gh_tok" {
			t.Errorf("token not injected, got %q", got)
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{"full_name": "team/svc"}})
	}))
	defer srv.Close()
	// Point the plugin connection at the test server via the public API.
	conns, _ := cp.Apps.ListConnections(context.Background(), caller)
	if _, err := cp.Apps.SaveConnection(context.Background(), caller, ecosystem.SaveConnectionInput{
		ConnectionID: conns[0].ConnectionID,
		Name:         conns[0].Name,
		Slug:         conns[0].Slug,
		Kind:         conns[0].Kind,
		EndpointURL:  srv.URL,
		AuthHeader:   "Authorization",
		Secret:       func() *string { s := "gh_tok"; return &s }(),
	}); err != nil {
		t.Fatal(err)
	}

	handled, out, isErr, taint, err := cp.executePluginTool(context.Background(), caller, prof, "repo_list", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if !handled || isErr || taint {
		t.Fatalf("unexpected flags: handled=%v isErr=%v taint=%v", handled, isErr, taint)
	}
	if !strings.Contains(out, "team/svc") {
		t.Fatalf("output wrong: %q", out)
	}
}

func botProfile(botID string) (p office.BotRuntimeProfile) {
	p.BotID = botID
	return
}

func TestAuthorizeBotPlugins_GrantsListedAndDeniesRest(t *testing.T) {
	cp, caller, connID := openPluginServiceTest(t)
	cp.authorizeBotPlugins(context.Background(), caller, "bot-2", []bot.BotPluginRef{
		{App: "github", Tools: []string{"repo_list"}},
		{App: "not_connected", Tools: []string{"x"}},
	})
	grants, err := cp.Apps.ListBotGrants(context.Background(), caller, "bot-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 {
		t.Fatalf("expected exactly one grant (unconnected app skipped), got %d", len(grants))
	}
	g := grants[0]
	if g.ConnectionID != connID || !g.Enabled {
		t.Fatalf("grant wrong: %+v", g)
	}
	if g.ToolPerms["repo_list"] != ecosystem.PermModeAllow {
		t.Fatalf("repo_list must be allow, got %q", g.ToolPerms["repo_list"])
	}
	// 声明里的 pr_comment（write）未列入模板 → 显式 deny，避免默认暴露整包。
	if g.ToolPerms["pr_comment"] != ecosystem.PermModeDeny {
		t.Fatalf("pr_comment must be deny, got %q", g.ToolPerms["pr_comment"])
	}
}

func TestAuthorizeBotPlugins_HostAppConnection(t *testing.T) {
	ctx := context.Background()
	cp, caller, _ := openPluginServiceTest(t)
	// 宿主态声明：github 挂到 github-mcp，只需授权宿主连接。
	dir := t.TempDir()
	hostDecl := strings.Replace(pluginToolDecl, `"slug": "github",`, `"slug": "github", "host_app": "github-mcp",`, 1)
	if err := os.WriteFile(filepath.Join(dir, "github.json"), []byte(hostDecl), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Apps.SyncPluginsFromDir(ctx, dir); err != nil {
		t.Fatal(err)
	}
	secret := "pat-1"
	mcp, err := cp.Apps.SaveConnection(ctx, caller, ecosystem.SaveConnectionInput{
		Name: "GitHub (MCP)", Slug: "github-mcp", Kind: ecosystem.ConnKindMCPHTTP,
		EndpointURL: "https://api.githubcopilot.com/mcp/", Secret: &secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.authorizeBotPlugins(ctx, caller, "bot-host", []bot.BotPluginRef{
		{App: "github", Tools: []string{"repo_list"}},
	})
	grants, err := cp.Apps.ListBotGrants(ctx, caller, "bot-host")
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].ConnectionID != mcp.ConnectionID {
		t.Fatalf("grant must land on the host connection, got %+v", grants)
	}
	if grants[0].ToolPerms["repo_list"] != ecosystem.PermModeAllow || grants[0].ToolPerms["pr_comment"] != ecosystem.PermModeDeny {
		t.Fatalf("tool perms wrong: %+v", grants[0].ToolPerms)
	}
}

func TestAuthorizeBotPlugins_NoRefsIsNoop(t *testing.T) {
	cp, caller, _ := openPluginServiceTest(t)
	cp.authorizeBotPlugins(context.Background(), caller, "bot-9", nil)
	grants, err := cp.Apps.ListBotGrants(context.Background(), caller, "bot-9")
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 0 {
		t.Fatalf("expected no grants, got %d", len(grants))
	}
}
