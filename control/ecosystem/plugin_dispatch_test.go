package ecosystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

// dispatchCapableDecl is dispatch-capable; dispatchBlockedDecl is not.
const dispatchCapableDecl = `{
  "format": "vbot.plugin/1", "slug": "github", "title": "GitHub", "description": "d",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com"},
  "dispatch": {"capable": true, "forge_kind": "github"},
  "tools": [{"name": "repo_list", "request": {"method": "GET", "path": "/user/repos"}}]
}`

const dispatchBlockedDecl = `{
  "format": "vbot.plugin/1", "slug": "readonly", "title": "ReadOnly", "description": "d",
  "auth": {"type": "token", "default_endpoint": "https://example.com"},
  "tools": [{"name": "lookup", "request": {"method": "GET", "path": "/x"}}]
}`

func openDispatchTestStore(t *testing.T, decls map[string]string) (*AppStore, auth.Principal) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "plugin_dispatch.sqlite")
	gdb, db, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewAppStore(gdb, vault.New(strings.Repeat("v", 32)), false)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range decls {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := store.SyncPluginsFromDir(ctx, dir); err != nil {
		t.Fatalf("sync failed: %v", err)
	} else if n != len(decls) {
		t.Fatalf("synced %d, want %d", n, len(decls))
	}
	return store, auth.Principal{UserID: "user-1"}
}

// The dispatch lookup must select a granted plugin connection whose declaration
// says dispatch.capable=true, and must skip connections whose plugin is not
// dispatch-capable.
func TestLookupGrantedForgeConnection_DispatchCapable(t *testing.T) {
	store, caller := openDispatchTestStore(t, map[string]string{
		"github.json":   dispatchCapableDecl,
		"readonly.json": dispatchBlockedDecl,
	})
	ctx := context.Background()

	capable, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "GitHub", Slug: "github", Kind: ConnKindPlugin,
		EndpointURL: "https://api.github.com", AuthHeader: "Authorization", Secret: strPtr("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "ReadOnly", Slug: "readonly", Kind: ConnKindPlugin,
		EndpointURL: "https://example.com", AuthHeader: "Authorization", Secret: strPtr("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{capable.ConnectionID, blocked.ConnectionID} {
		if err := store.SaveBotGrant(ctx, caller, BotConnectionGrant{BotID: "bot-1", ConnectionID: id, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}

	got, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-1", "")
	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if got.ConnectionID != capable.ConnectionID {
		t.Fatalf("expected the dispatch-capable connection, got %q", got.Slug)
	}

	kind, err := store.PluginForgeKind(ctx, got.Slug)
	if err != nil || kind != "github" {
		t.Fatalf("PluginForgeKind = %q err=%v, want github", kind, err)
	}
	if _, err := store.PluginForgeKind(ctx, "readonly"); err == nil {
		t.Fatal("non-dispatch plugin must not expose a forge_kind")
	}
}

func TestLookupGrantedForgeConnection_OnlyBlockedGranted(t *testing.T) {
	store, caller := openDispatchTestStore(t, map[string]string{"readonly.json": dispatchBlockedDecl})
	ctx := context.Background()
	conn, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "ReadOnly", Slug: "readonly", Kind: ConnKindPlugin,
		EndpointURL: "https://example.com", AuthHeader: "Authorization", Secret: strPtr("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBotGrant(ctx, caller, BotConnectionGrant{BotID: "bot-1", ConnectionID: conn.ConnectionID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-1", ""); err == nil {
		t.Fatal("expected error when only a non-dispatch-capable connection is granted")
	}
}

func TestLookupGrantedForgeConnection_NoGrant(t *testing.T) {
	store, caller := openDispatchTestStore(t, map[string]string{"github.json": dispatchCapableDecl})
	ctx := context.Background()
	if _, err := store.SaveConnection(ctx, caller, SaveConnectionInput{
		Name: "GitHub", Slug: "github", Kind: ConnKindPlugin,
		EndpointURL: "https://api.github.com", AuthHeader: "Authorization", Secret: strPtr("tok"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-1", ""); err == nil {
		t.Fatal("expected error when the connection is not granted")
	}
}

// The migration folds legacy kinds into 'plugin' while leaving slug and the
// encrypted secret untouched.
func TestPostMigrate_FoldsLegacyConnectionKinds(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "plugin_migrate.sqlite")
	gdb, db, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	legacy := []controldb.AppConnectionRecord{
		{ConnectionID: "c1", UserID: "u", Name: "GitHub", Slug: "github", Kind: "github", EndpointURL: "https://api.github.com", SecretCipher: "enc1", CreatedAtMs: 1, UpdatedAtMs: 1},
		{ConnectionID: "c2", UserID: "u", Name: "Gitea", Slug: "gitea", Kind: "gitea", EndpointURL: "https://gitea.com/api/v1", SecretCipher: "enc2", CreatedAtMs: 1, UpdatedAtMs: 1},
		{ConnectionID: "c3", UserID: "u", Name: "Jira", Slug: "jira", Kind: "mcp_http", EndpointURL: "http://jira-mcp/mcp", CreatedAtMs: 1, UpdatedAtMs: 1},
	}
	for i := range legacy {
		if err := gdb.Create(&legacy[i]).Error; err != nil {
			t.Fatal(err)
		}
	}

	if err := controldb.Migrate(ctx, gdb); err != nil {
		t.Fatalf("Migrate failed: %v", err)
	}

	var rows []controldb.AppConnectionRecord
	if err := gdb.Order("connection_id ASC").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	byID := map[string]controldb.AppConnectionRecord{}
	for _, r := range rows {
		byID[r.ConnectionID] = r
	}
	if byID["c1"].Kind != "plugin" || byID["c2"].Kind != "plugin" {
		t.Fatalf("legacy kinds not folded: %+v", byID)
	}
	if byID["c1"].Slug != "github" || byID["c2"].Slug != "gitea" {
		t.Fatalf("slug must be preserved: %+v", byID)
	}
	if byID["c1"].SecretCipher != "enc1" || byID["c2"].SecretCipher != "enc2" {
		t.Fatalf("secret cipher must be preserved: %+v", byID)
	}
	if byID["c3"].Kind != "mcp_http" {
		t.Fatalf("unrelated kind must be untouched: %+v", byID["c3"])
	}

	// Idempotent: a second run changes nothing and does not error.
	if err := controldb.Migrate(ctx, gdb); err != nil {
		t.Fatalf("second run failed: %v", err)
	}
}

// After migration, a legacy-connection Bot must still be dispatchable through
// the plugin path — this is the "vcoder must not break" regression.
func TestDispatchAfterMigration_LegacyConnectionStillWorks(t *testing.T) {
	store, caller := openDispatchTestStore(t, map[string]string{"github.json": dispatchCapableDecl})
	ctx := context.Background()

	// Simulate a pre-migration row by inserting it directly.
	if err := store.gdb.Create(&controldb.AppConnectionRecord{
		ConnectionID: "legacy1", UserID: caller.UserID, Name: "GitHub", Slug: "github", Kind: "github",
		EndpointURL: "https://api.github.com", AuthHeader: "Authorization", SecretCipher: "enc",
		CreatedAtMs: 1, UpdatedAtMs: 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBotGrant(ctx, caller, BotConnectionGrant{BotID: "bot-1", ConnectionID: "legacy1", Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// Pre-migration the lookup must fail (legacy kind is not a plugin).
	if _, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-1", ""); err == nil {
		t.Fatal("legacy kind must not satisfy the plugin lookup before migration")
	}

	if err := controldb.Migrate(ctx, store.gdb); err != nil {
		t.Fatal(err)
	}

	conn, err := store.LookupGrantedForgeConnection(ctx, caller, "bot-1", "")
	if err != nil {
		t.Fatalf("post-migration lookup failed: %v", err)
	}
	if conn.Slug != "github" || conn.EndpointURL != "https://api.github.com" {
		t.Fatalf("post-migration connection wrong: %+v", conn)
	}
	kind, err := store.PluginForgeKind(ctx, conn.Slug)
	if err != nil || kind != "github" {
		t.Fatalf("forge_kind = %q err=%v", kind, err)
	}
}
