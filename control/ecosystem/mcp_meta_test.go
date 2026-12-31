package ecosystem

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func newMockMCPHandler(tools []map[string]any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": mcpProtocolVersion},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"tools": tools},
			})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "called:" + p.Name}},
				},
			})
		}
	})
}

func TestMetaToolDeferralDestructiveHintAndDiscovery(t *testing.T) {
	// Large MCP server (15 tools > DirectMcpServerToolLimit=12) + small MCP server (2 tools).
	largeTools := make([]map[string]any, 0, 15)
	for i := 1; i <= 12; i++ {
		largeTools = append(largeTools, map[string]any{
			"name":        fmt.Sprintf("list_resource_%d", i),
			"description": fmt.Sprintf("List resource %d", i),
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"repo": map[string]any{"type": "string"}}},
			"annotations": map[string]any{"readOnlyHint": true},
		})
	}
	largeTools = append(largeTools,
		map[string]any{
			"name":        "create_pull_request_review",
			"description": "Submit a review comment on a pull request",
			"inputSchema": map[string]any{"type": "object", "required": []string{"repo", "pr"}, "properties": map[string]any{"repo": map[string]any{"type": "string"}, "pr": map[string]any{"type": "integer"}}},
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false},
		},
		map[string]any{
			"name":        "merge_pull_request",
			"description": "Merge a pull request into target branch",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"repo": map[string]any{"type": "string"}}},
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true},
		},
		map[string]any{
			"name":        "blocked_admin_tool",
			"description": "Tool denied by user policy",
			"annotations": map[string]any{"readOnlyHint": false},
		},
	)

	largeHandler := newMockMCPHandler(largeTools)
	smallHandler := newMockMCPHandler([]map[string]any{
		{"name": "search_docs", "description": "Search docs", "annotations": map[string]any{"readOnlyHint": true}},
		{"name": "create_doc", "description": "Create doc", "annotations": map[string]any{"readOnlyHint": false}},
	})
	mux := http.NewServeMux()
	mux.Handle("/github/mcp", largeHandler)
	mux.Handle("/docs/mcp", smallHandler)

	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "meta.sqlite") + "?_pragma=busy_timeout(5000)"
	gdb, sqlDB, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	store, err := NewAppStore(gdb, vault.New("meta-test-key"), true)
	if err != nil {
		t.Fatal(err)
	}
	store.httpClient = &http.Client{Transport: memRoundTripper{handler: mux}}
	alice := auth.Principal{UserID: "alice"}

	// Register catalog apps with `provides` and `service_url`
	if _, err := store.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "github",
		Title:       "GitHub",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "token",
		EndpointURL: "http://127.0.0.1/github/mcp",
		ServiceURL:  "https://api.github.com",
		Provides:    []string{CapabilityCodeHost},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "docs",
		Title:       "Docs",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "none",
		EndpointURL: "http://127.0.0.1/docs/mcp",
	}); err != nil {
		t.Fatal(err)
	}

	tok := "gho_test_token_123456"
	ghConn, err := store.SaveConnection(ctx, alice, SaveConnectionInput{
		Name:        "GitHub",
		Slug:        "github",
		Kind:        ConnKindMCPHTTP,
		EndpointURL: "http://127.0.0.1/github/mcp",
		Secret:      &tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	docsConn, err := store.SaveConnection(ctx, alice, SaveConnectionInput{
		Name:        "Docs",
		Slug:        "docs",
		Kind:        ConnKindMCPHTTP,
		EndpointURL: "http://127.0.0.1/docs/mcp",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveBotGrant(ctx, alice, BotConnectionGrant{
		BotID:        "bot_pr",
		ConnectionID: ghConn.ConnectionID,
		Enabled:      true,
		ToolPerms:    map[string]string{"blocked_admin_tool": PermModeDeny},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveBotGrant(ctx, alice, BotConnectionGrant{
		BotID:        "bot_pr",
		ConnectionID: docsConn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Large server (14 non-denied tools > 12) is deferred; small server (2 tools) is direct!
	res := store.ResolveBotMcpCatalog(ctx, alice, "bot_pr")
	if len(res.DirectSpecs) != 2 {
		t.Fatalf("expected only 2 direct tool specs from small server, got %d: %+v", len(res.DirectSpecs), res.DirectSpecs)
	}
	if len(res.AllRoutes) != 16 {
		t.Fatalf("expected 16 total non-denied routes (14 github + 2 docs), got %d", len(res.AllRoutes))
	}
	mergeRoute, err := store.LookupBotMcpRoute(ctx, alice, "bot_pr", "github", "merge_pull_request")
	if err != nil {
		t.Fatalf("LookupBotMcpRoute(merge_pull_request): %v", err)
	}
	if !mergeRoute.Deferred || !mergeRoute.Destructive || !mergeRoute.AlwaysConfirm || mergeRoute.Mode != PermModeAsk {
		t.Fatalf("expected destructiveHint=true to enforce Deferred+Destructive+AlwaysConfirm+Ask, got %+v", mergeRoute)
	}
	reviewRoute, err := store.LookupBotMcpRoute(ctx, alice, "bot_pr", "github", "create_pull_request_review")
	if err != nil {
		t.Fatalf("LookupBotMcpRoute(create_pull_request_review): %v", err)
	}
	if reviewRoute.Destructive || reviewRoute.AlwaysConfirm || reviewRoute.Mode != PermModeAsk {
		t.Fatalf("expected non-destructive write tool to be ask without AlwaysConfirm, got %+v", reviewRoute)
	}
	if _, err := store.LookupBotMcpRoute(ctx, alice, "bot_pr", "github", "blocked_admin_tool"); err == nil {
		t.Fatal("expected denied tool to be hidden from LookupBotMcpRoute")
	}

	// 2. DiscoverBotMcpTools: overview (no server/query) omits schemas, filtered query includes schema and hides denied tools.
	overview, err := store.DiscoverBotMcpTools(ctx, alice, "bot_pr", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(overview, `"slug": "github"`) || !strings.Contains(overview, `"on_demand": true`) || strings.Contains(overview, "blocked_admin_tool") {
		t.Fatalf("unexpected overview output: %s", overview)
	}

	filtered, err := store.DiscoverBotMcpTools(ctx, alice, "bot_pr", "github", "pull review", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(filtered, "create_pull_request_review") || !strings.Contains(filtered, `"input_schema"`) || strings.Contains(filtered, "list_resource_1") {
		t.Fatalf("unexpected filtered discovery output: %s", filtered)
	}

	// 3. Capability provider & service_url resolution (zero GitHub/Gitea constants in controld)
	codeConn, err := store.LookupGrantedConnectionByCapability(ctx, alice, "bot_pr", CapabilityCodeHost, "")
	if err != nil || codeConn.ConnectionID != ghConn.ConnectionID {
		t.Fatalf("LookupGrantedConnectionByCapability(code_host): conn=%+v err=%v", codeConn, err)
	}
	provider, svcURL := store.ResolveCapabilityProviderAndURL(ctx, codeConn, CapabilityCodeHost)
	if provider != "github" || svcURL != "https://api.github.com" {
		t.Fatalf("expected (github, https://api.github.com), got (%q, %q)", provider, svcURL)
	}

	// Subtype tag + stripped `/mcp` fallback when service_url is empty (e.g. native Gitea MCP)
	if _, err := store.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "corp-git",
		Title:       "Corp Git",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "token",
		EndpointURL: "https://git.corp.local/mcp",
		Provides:    []string{"code_host:gitea"},
	}); err != nil {
		t.Fatal(err)
	}
	p2, u2 := store.ResolveCapabilityProviderAndURL(ctx, AppConnection{
		Slug:        "corp-git",
		Kind:        ConnKindMCPHTTP,
		EndpointURL: "https://git.corp.local/mcp",
	}, CapabilityCodeHost)
	if p2 != "gitea" || u2 != "https://git.corp.local" {
		t.Fatalf("expected (gitea, https://git.corp.local), got (%q, %q)", p2, u2)
	}

	// 4. `<mcp_servers>` prompt section reads cached SQL metadata WITHOUT decrypting Vault secrets!
	storeMismatchedVault, err := NewAppStore(gdb, vault.New("wrong-vault-key"), true)
	if err != nil {
		t.Fatal(err)
	}
	prompt := storeMismatchedVault.BuildBotAppsPromptSection(ctx, alice, "bot_pr")
	if !strings.Contains(prompt, "<mcp_servers>") ||
		!strings.Contains(prompt, "github (GitHub") ||
		!strings.Contains(prompt, "on-demand via mcp_discover_tools/mcp_call_tool") ||
		!strings.Contains(prompt, "provides: code_host") {
		t.Fatalf("unexpected <mcp_servers> prompt section:\n%s", prompt)
	}
}

func TestHubCatalogTransitionUpgradesLegacyForgeConnection(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "legacy_upgrade.sqlite") + "?_pragma=busy_timeout(5000)"
	gdb, sqlDB, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	store, err := NewAppStore(gdb, vault.New("upgrade-test-key"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Seed pre-Wave2 legacy DB rows directly (as they exist in production before Wave 2 hub sync).
	if err := gdb.Create(&controldb.AppCatalogRecord{
		AppID:       "builtin-github",
		Slug:        "github",
		Title:       "GitHub",
		Kind:        "github",
		AuthType:    "token",
		Scope:       ScopeUser,
		EndpointURL: "https://api.github.com",
		TokenHeader: "Authorization",
		TokenPrefix: "Bearer ",
		HeadersJSON: "{}",
		Source:      "hub:github",
		Enabled:     1,
		UpdatedAtMs: 1000,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&controldb.AppConnectionRecord{
		ConnectionID: "conn_legacy_gh",
		UserID:       "alice",
		Name:         "GitHub",
		Slug:         "github",
		Kind:         "github",
		EndpointURL:  "https://api.github.com",
		AuthHeader:   "Authorization",
		AuthPrefix:   "Bearer ",
		HeadersJSON:  "{}",
		Status:       "ok",
		CreatedAtMs:  1000,
		UpdatedAtMs:  1000,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&controldb.AppConnectionRecord{
		ConnectionID: "conn_custom_ghe",
		UserID:       "bob",
		Name:         "Custom GHE",
		Slug:         "github",
		Kind:         "github",
		EndpointURL:  "https://ghe.corp.internal/api/v3",
		AuthHeader:   "Authorization",
		AuthPrefix:   "Bearer ",
		HeadersJSON:  "{}",
		Status:       "ok",
		CreatedAtMs:  1000,
		UpdatedAtMs:  1000,
	}).Error; err != nil {
		t.Fatal(err)
	}

	// Wave 2 hub sync updates `github` to standard `mcp_http` + `service_url`.
	changed, err := store.upsertHubCatalogApp(ctx, SaveCatalogAppInput{
		AppID:       "builtin-github",
		Slug:        "github",
		Title:       "GitHub",
		Description: "GitHub MCP",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "oauth",
		EndpointURL: "https://api.githubcopilot.com/mcp/",
		ServiceURL:  "https://api.github.com",
		Provides:    []string{CapabilityCodeHost},
	}, 2000)
	if err != nil || !changed {
		t.Fatalf("upsertHubCatalogApp: changed=%v err=%v", changed, err)
	}

	// Alice's default connection auto-upgrades to `mcp_http` + `https://api.githubcopilot.com/mcp`.
	aliceConn, err := store.GetConnection(ctx, auth.Principal{UserID: "alice"}, "conn_legacy_gh")
	if err != nil {
		t.Fatal(err)
	}
	if aliceConn.Kind != ConnKindMCPHTTP || aliceConn.EndpointURL != "https://api.githubcopilot.com/mcp" {
		t.Fatalf("expected legacy default github connection to upgrade to mcp_http, got %+v", aliceConn)
	}

	// Bob's custom enterprise URL is NEVER overwritten!
	bobConn, err := store.GetConnection(ctx, auth.Principal{UserID: "bob"}, "conn_custom_ghe")
	if err != nil {
		t.Fatal(err)
	}
	if bobConn.EndpointURL != "https://ghe.corp.internal/api/v3" {
		t.Fatalf("expected custom enterprise endpoint to be preserved untouched, got %+v", bobConn)
	}
}
