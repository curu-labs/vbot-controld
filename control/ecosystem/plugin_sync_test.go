package ecosystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/plugins"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const testPluginDecl = `{
  "format": "vbot.plugin/1",
  "slug": "github",
  "family": "code-review",
  "title": "GitHub",
  "description": "review tools",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com", "token_prefix": "Bearer "},
  "dispatch": {"capable": true, "forge_kind": "github"},
  "tools": [
    {
      "name": "repo_list",
      "request": {"method": "GET", "path": "/user/repos"},
      "response_map": {"type": "list", "fields": {"full_name": "$.full_name"}}
    },
    {
      "name": "pr_fetch",
      "taint": true,
      "request": {"method": "GET", "path": "/repos/{repo}/pulls/{pr_number}"},
      "input_schema": {"type": "object", "properties": {"repo": {"type": "string"}, "pr_number": {"type": "integer"}}}
    }
  ]
}`

func openPluginTestStore(t *testing.T) (*AppStore, auth.Principal) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "plugin_sync.sqlite")
	gdb, db, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewAppStore(gdb, vault.New(strings.Repeat("v", 32)), false)
	if err != nil {
		t.Fatal(err)
	}
	return store, auth.Principal{UserID: "user-1"}
}

func writePluginDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSyncPluginsFromDir_UpsertsAndIncrements(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if n, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil || n != 1 {
		t.Fatalf("first sync: n=%d err=%v", n, err)
	}
	// Same bytes again: no write.
	if n, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil || n != 0 {
		t.Fatalf("second sync should be incremental: n=%d err=%v", n, err)
	}
	changed := strings.Replace(testPluginDecl, `"title": "GitHub"`, `"title": "GitHub Review"`, 1)
	dir = writePluginDir(t, map[string]string{"github.json": changed})
	if n, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil || n != 1 {
		t.Fatalf("changed sync: n=%d err=%v", n, err)
	}
	rows, err := store.ListPluginDeclarations(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListPluginDeclarations: %v %d", err, len(rows))
	}
	if !strings.Contains(rows[0].DeclarationJSON, "GitHub Review") {
		t.Fatalf("declaration not updated: %s", rows[0].DeclarationJSON)
	}
}

func TestSyncPluginsFromDir_SkipsInvalidAndMismatched(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{
		"bad.json":    "{not json",
		"wrong.json":  strings.Replace(testPluginDecl, `"slug": "github"`, `"slug": "other"`, 1),
		"github.json": testPluginDecl,
	})
	if n, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	} else if n != 1 {
		t.Fatalf("expected 1 valid plugin, got %d", n)
	}
}

func TestSyncPluginsFromDir_MissingDirIsNoop(t *testing.T) {
	store, _ := openPluginTestStore(t)
	if n, err := store.SyncPluginsFromDir(context.Background(), filepath.Join(t.TempDir(), "absent")); err != nil || n != 0 {
		t.Fatalf("missing dir should be no-op: n=%d err=%v", n, err)
	}
}

func TestRemoveHubPlugins_PreservesAdminRows(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	// Overwrite the row as admin-authored.
	if err := store.gdb.Model(&controldb.PluginDeclarationRecord{}).Where("slug = ?", "github").
		Update("source", "admin").Error; err != nil {
		t.Fatal(err)
	}
	if n, err := store.RemoveHubPlugins(context.Background(), []string{"github"}); err != nil || n != 0 {
		t.Fatalf("admin row must survive tombstone: n=%d err=%v", n, err)
	}
	rows, _ := store.ListPluginDeclarations(context.Background())
	if len(rows) != 1 {
		t.Fatal("admin row was deleted")
	}
}

func TestLoadPluginDecl_RespectsEnabledFlag(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	decl, err := store.loadPluginDecl(context.Background(), "github")
	if err != nil || decl == nil || decl.Slug != "github" {
		t.Fatalf("loadPluginDecl failed: %v", err)
	}
	if err := store.gdb.Model(&controldb.PluginDeclarationRecord{}).Where("slug = ?", "github").
		Update("enabled", 0).Error; err != nil {
		t.Fatal(err)
	}
	store.invalidatePluginCache("github")
	if _, err := store.loadPluginDecl(context.Background(), "github"); err != plugins.ErrNotFound {
		t.Fatalf("disabled plugin should be ErrNotFound, got %v", err)
	}
}

func TestResolveBotPluginTools_FullChain(t *testing.T) {
	store, caller := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	conn, err := store.SaveConnection(context.Background(), caller, SaveConnectionInput{
		Name:        "GitHub",
		Slug:        "github",
		Kind:        ConnKindPlugin,
		EndpointURL: "https://api.github.com",
		AuthHeader:  "Authorization",
		Secret:      strPtr("gh_token"),
	})
	if err != nil {
		t.Fatalf("SaveConnection failed: %v", err)
	}
	if err := store.SaveBotGrant(context.Background(), caller, BotConnectionGrant{
		BotID: "bot-1", ConnectionID: conn.ConnectionID, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	specs, err := store.ResolveBotPluginTools(context.Background(), caller, "bot-1")
	if err != nil {
		t.Fatalf("ResolveBotPluginTools failed: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 tools, got %d", len(specs))
	}
	if specs[0].Name != "repo_list" || specs[1].Name != "pr_fetch" {
		t.Fatalf("tool names wrong: %+v", specs)
	}

	// Deny one tool via ToolPerms.
	if err := store.gdb.Model(&controldb.BotAppGrantRecord{}).
		Where("bot_id = ? AND connection_id = ?", "bot-1", conn.ConnectionID).
		Update("tool_perms_json", `{"pr_fetch":"deny"}`).Error; err != nil {
		t.Fatal(err)
	}
	specs, err = store.ResolveBotPluginTools(context.Background(), caller, "bot-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 1 || specs[0].Name != "repo_list" {
		t.Fatalf("deny not honoured: %+v", specs)
	}
}

func TestResolvePluginToolRoute_PrefersExplicitConnection(t *testing.T) {
	store, caller := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	conn, err := store.SaveConnection(context.Background(), caller, SaveConnectionInput{
		Name: "GitHub", Slug: "github", Kind: ConnKindPlugin,
		EndpointURL: "https://api.github.com", AuthHeader: "Authorization", Secret: strPtr("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBotGrant(context.Background(), caller, BotConnectionGrant{
		BotID: "bot-1", ConnectionID: conn.ConnectionID, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	route, err := store.ResolvePluginToolRoute(context.Background(), caller, "bot-1", "pr_fetch", conn.ConnectionID)
	if err != nil || route == nil {
		t.Fatalf("route lookup failed: %v", err)
	}
	if route.Decl.Name != "pr_fetch" || route.ConnectionID != conn.ConnectionID {
		t.Fatalf("route wrong: %+v", route)
	}
	if _, err := store.ResolvePluginToolRoute(context.Background(), caller, "bot-1", "no_such_tool", ""); err == nil {
		t.Fatal("expected ErrNotFound for unknown tool")
	}
}

func TestPluginEndpoint_FallsBackToDeclaration(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	conn := AppConnection{Kind: ConnKindPlugin, Slug: "github"}
	ep, err := store.PluginEndpoint(context.Background(), conn)
	if err != nil || ep != "https://api.github.com" {
		t.Fatalf("fallback endpoint = %q err=%v", ep, err)
	}
	conn.EndpointURL = "https://ghe.example.com"
	ep, err = store.PluginEndpoint(context.Background(), conn)
	if err != nil || ep != "https://ghe.example.com" {
		t.Fatalf("override endpoint = %q err=%v", ep, err)
	}
}

func strPtr(s string) *string { return &s }
