package ecosystem

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const hostPluginDecl = `{
  "format": "vbot.plugin/1",
  "slug": "github",
  "title": "GitHub 代码评审",
  "description": "review tools",
  "host_app": "github-mcp",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com"},
  "dispatch": {"capable": true, "forge_kind": "github"},
  "tools": [
    {"name": "repo_list", "request": {"method": "GET", "path": "/user/repos"}},
    {"name": "pr_comment", "write": true,
     "input_schema": {"type": "object", "required": ["repo"], "properties": {"repo": {"type": "string"}}},
     "request": {"method": "POST", "path": "/repos/{repo}/reviews"}}
  ]
}`

const giteaHostPluginDecl = `{
  "format": "vbot.plugin/1",
  "slug": "gitea",
  "title": "Gitea 代码评审",
  "description": "review tools",
  "host_app": "gitea-mcp",
  "endpoint_from_host": "/api/v1",
  "auth": {"type": "token", "default_endpoint": "https://gitea.com/api/v1"},
  "tools": [{"name": "repo_list", "request": {"method": "GET", "path": "/user/repos"}}]
}`

// openHostPluginStore syncs host-bound plugin declarations and connects+grants
// the host applications (github-mcp / gitea-mcp) — no plugin-kind connection.
func openHostPluginStore(t *testing.T) (*AppStore, auth.Principal, AppConnection, AppConnection) {
	t.Helper()
	ctx := context.Background()
	store, caller := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": hostPluginDecl, "gitea.json": giteaHostPluginDecl})
	if n, err := store.SyncPluginsFromDir(ctx, dir); err != nil || n != 2 {
		t.Fatalf("sync: n=%d err=%v", n, err)
	}
	secret := func() *string { s := "pat-1"; return &s }
	gh, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "GitHub (MCP)", Slug: "github-mcp", Kind: ConnKindMCPHTTP,
		EndpointURL: "https://api.githubcopilot.com/mcp/", Secret: secret(),
	})
	if err != nil {
		t.Fatal(err)
	}
	gt, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "Gitea (MCP)", Slug: "gitea-mcp", Kind: ConnKindMCPHTTP,
		EndpointURL: "https://gitea.corp.example/mcp", Secret: secret(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{gh.ConnectionID, gt.ConnectionID} {
		if err := store.SaveBotGrant(ctx, caller, BotConnectionGrant{
			BotID: "bot-host", ConnectionID: id, Enabled: true,
			ToolPerms: map[string]string{"pr_comment": PermModeDeny},
		}); err != nil {
			t.Fatal(err)
		}
	}
	return store, caller, gh, gt
}

func TestHostPluginToolsRideOnHostConnection(t *testing.T) {
	store, caller, gh, _ := openHostPluginStore(t)
	ctx := context.Background()

	// 宿主连接被授权即暴露插件工具；deny 的工具不出现。
	specs, err := store.ResolveBotPluginTools(ctx, caller, "bot-host")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, s := range specs {
		names[s.Name] = true
	}
	if !names["repo_list"] || names["pr_comment"] {
		t.Fatalf("specs = %v, want repo_list and no denied pr_comment", names)
	}

	route, err := store.ResolvePluginToolRoute(ctx, caller, "bot-host", "repo_list", "")
	if err != nil {
		t.Fatal(err)
	}
	if route.ConnectionID != gh.ConnectionID || route.PluginSlug != "github" {
		t.Fatalf("route = %+v, want host connection %s / plugin github", route, gh.ConnectionID)
	}

	conn, secret, err := store.FindGrantedPluginConnection(ctx, caller, "bot-host", gh.ConnectionID)
	if err != nil || conn.ConnectionID != gh.ConnectionID || secret != "pat-1" {
		t.Fatalf("host credential lookup: conn=%s secret=%q err=%v", conn.ConnectionID, secret, err)
	}
}

// openPrivateHostStore 与 openPluginTestStore 相同，但放行内网地址以便接 httptest 假 MCP。
func openPrivateHostStore(t *testing.T) (*AppStore, auth.Principal) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "plugin_host.sqlite")
	gdb, db, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewAppStore(gdb, vault.New(strings.Repeat("v", 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	return store, auth.Principal{UserID: "user-1"}
}

func fakeMcpServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		var req struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2025-03-26"}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"tools": []map[string]any{{"name": "create_issue", "description": "Create issue", "annotations": map[string]any{"readOnlyHint": false}}},
			}})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscoverGrantTools_ListsMcpAndPluginToolsWithSource(t *testing.T) {
	store, caller := openPrivateHostStore(t)
	ctx := context.Background()
	if _, err := store.SyncPluginsFromDir(ctx, writePluginDir(t, map[string]string{"github.json": hostPluginDecl})); err != nil {
		t.Fatal(err)
	}
	srv := fakeMcpServer(t, http.StatusOK)
	secret := "pat-1"
	conn, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "GitHub (MCP)", Slug: "github-mcp", Kind: ConnKindMCPHTTP,
		EndpointURL: srv.URL + "/mcp", Secret: &secret,
	})
	if err != nil {
		t.Fatal(err)
	}

	tools, warning, err := store.DiscoverGrantTools(ctx, caller, conn.ConnectionID, true)
	if err != nil || warning != "" {
		t.Fatalf("healthy MCP: warning=%q err=%v", warning, err)
	}
	byName := map[string]RemoteMcpTool{}
	for _, tool := range tools {
		byName[tool.Name] = tool
	}
	if byName["create_issue"].Source != "mcp" {
		t.Fatalf("MCP tool source wrong: %+v", byName["create_issue"])
	}
	if byName["repo_list"].Source != "plugin" || !byName["repo_list"].ReadOnlyHint {
		t.Fatalf("plugin tool source wrong: %+v", byName["repo_list"])
	}
	if byName["pr_comment"].Source != "plugin" || byName["pr_comment"].ReadOnlyHint {
		t.Fatalf("plugin write tool marked wrong: %+v", byName["pr_comment"])
	}
}

func TestDiscoverGrantTools_DegradesWhenMcpUnavailable(t *testing.T) {
	store, caller := openPrivateHostStore(t)
	ctx := context.Background()
	if _, err := store.SyncPluginsFromDir(ctx, writePluginDir(t, map[string]string{"github.json": hostPluginDecl})); err != nil {
		t.Fatal(err)
	}
	srv := fakeMcpServer(t, http.StatusInternalServerError)
	secret := "pat-1"
	conn, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "GitHub (MCP)", Slug: "github-mcp", Kind: ConnKindMCPHTTP,
		EndpointURL: srv.URL + "/mcp", Secret: &secret,
	})
	if err != nil {
		t.Fatal(err)
	}

	tools, warning, err := store.DiscoverGrantTools(ctx, caller, conn.ConnectionID, true)
	if err != nil {
		t.Fatalf("MCP failure must degrade, got error: %v", err)
	}
	if warning == "" {
		t.Fatal("expected a non-fatal MCP warning")
	}
	if len(tools) == 0 {
		t.Fatal("expected the plugin's declared tools to survive MCP failure")
	}
	for _, tool := range tools {
		if tool.Source != "plugin" {
			t.Fatalf("degraded list must contain only plugin tools, got %+v", tool)
		}
	}
}

func TestHostPluginEndpoints(t *testing.T) {
	store, caller, gh, gt := openHostPluginStore(t)
	ctx := context.Background()

	// github: 用声明默认地址（不是 MCP 端点）。
	if ep, err := store.PluginEndpoint(ctx, gh); err != nil || ep != "https://api.github.com" {
		t.Fatalf("github ep = %q err=%v, want https://api.github.com", ep, err)
	}
	// gitea: 宿主 origin + /api/v1，自建实例改 MCP 地址后仍能推导 REST 基址。
	if ep, err := store.PluginEndpoint(ctx, gt); err != nil || ep != "https://gitea.corp.example/api/v1" {
		t.Fatalf("gitea ep = %q err=%v", ep, err)
	}
	// 派单三元组：forge_kind 来自声明，forge_url 是平台 REST 地址而非 MCP 端点。
	kind, forgeURL, err := store.DispatchForgeInfo(ctx, gh)
	if err != nil || kind != "github" || forgeURL != "https://api.github.com" {
		t.Fatalf("dispatch info = %q %q err=%v", kind, forgeURL, err)
	}
	// 派单候选：授权宿主连接即入选。
	if c, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-host", ""); err != nil || c.ConnectionID != gh.ConnectionID {
		t.Fatalf("forge lookup: conn=%s err=%v", c.ConnectionID, err)
	}
}
