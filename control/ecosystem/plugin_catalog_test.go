package ecosystem

import (
	"context"
	"testing"
)

func TestListCatalogForUser_IncludesPluginProjection(t *testing.T) {
	store, caller := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	cat, err := store.ListCatalogForUser(context.Background(), caller)
	if err != nil {
		t.Fatal(err)
	}
	var app *CatalogApp
	for i := range cat {
		if cat[i].Slug == "github" {
			app = &cat[i]
		}
	}
	if app == nil {
		t.Fatalf("plugin entry missing from catalog: %+v", cat)
	}
	if app.Kind != ConnKindPlugin {
		t.Fatalf("kind = %q, want plugin", app.Kind)
	}
	if app.EndpointURL != "https://api.github.com" {
		t.Fatalf("endpoint_url = %q, want declaration default", app.EndpointURL)
	}
	if app.TokenPrefix != "Bearer " {
		t.Fatalf("token_prefix = %q, want declaration value", app.TokenPrefix)
	}
	if len(app.Tools) != 2 {
		t.Fatalf("tools = %d, want 2", len(app.Tools))
	}
	if app.Tools[0].Name != "repo_list" || app.Tools[0].Write {
		t.Fatalf("repo_list projection wrong: %+v", app.Tools[0])
	}
	if app.Tools[1].Name != "pr_fetch" {
		t.Fatalf("pr_fetch projection wrong: %+v", app.Tools[1])
	}
	if !app.Enabled {
		t.Fatalf("projection must be enabled")
	}
}

func TestListCatalogForUser_AdminCatalogRowWins(t *testing.T) {
	store, caller := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	admin, err := store.SaveCatalogAppAdmin(context.Background(), SaveCatalogAppInput{
		Slug: "github", Title: "Admin GitHub", Description: "d", Kind: ConnKindPlugin,
		EndpointURL: "https://api.github.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	cat, err := store.ListCatalogForUser(context.Background(), caller)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, a := range cat {
		if a.Slug == "github" {
			count++
			if a.AppID != admin.AppID {
				t.Fatalf("admin row must win, got app_id=%q", a.AppID)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one github entry, got %d", count)
	}
}

func TestGetCatalogApp_ResolvesPluginBySlug(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": testPluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	app, err := store.GetCatalogApp(context.Background(), "github")
	if err != nil {
		t.Fatalf("plugin lookup failed: %v", err)
	}
	if app.Kind != ConnKindPlugin || app.AuthType != "token" {
		t.Fatalf("projection wrong: kind=%q auth_type=%q", app.Kind, app.AuthType)
	}
	if _, err := store.GetCatalogApp(context.Background(), "missing"); err == nil {
		t.Fatalf("expected not-found error for unknown slug")
	}
}

const writePluginDecl = `{
  "format": "vbot.plugin/1",
  "slug": "github",
  "title": "GitHub",
  "description": "review tools",
  "auth": {"type": "token", "default_endpoint": "https://api.github.com"},
  "tools": [
    {"name": "repo_list", "description": "list repos",
     "request": {"method": "GET", "path": "/user/repos"}},
    {"name": "pr_comment", "description": "post review", "write": true, "always_confirm": true,
     "input_schema": {"type": "object", "required": ["repo", "pr_number"], "properties": {"repo": {"type": "string"}, "pr_number": {"type": "integer"}}},
     "request": {"method": "POST", "path": "/repos/{repo}/pulls/{pr_number}/reviews"}}
  ]
}`

func TestPluginConnectionTools_MapsWriteFlag(t *testing.T) {
	store, _ := openPluginTestStore(t)
	dir := writePluginDir(t, map[string]string{"github.json": writePluginDecl})
	if _, err := store.SyncPluginsFromDir(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	tools, err := store.pluginConnectionTools(context.Background(), AppConnection{Slug: "github", Kind: ConnKindPlugin})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 {
		t.Fatalf("tools = %d, want 2", len(tools))
	}
	if tools[0].Name != "repo_list" || !tools[0].ReadOnlyHint || tools[0].Effective != PermModeAllow {
		t.Fatalf("repo_list mapping wrong: %+v", tools[0])
	}
	if tools[1].Name != "pr_comment" || tools[1].ReadOnlyHint || tools[1].Effective != PermModeAsk {
		t.Fatalf("pr_comment (write) mapping wrong: %+v", tools[1])
	}
}
