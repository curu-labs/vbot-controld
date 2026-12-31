package ecosystem

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestCheckOutboundToolArgs_DLP(t *testing.T) {
	safeCases := []string{
		`{}`,
		`{"query":"golang context cancel best practices"}`,
		`{"nested":{"tags":["vbot","mcp"],"count":3}}`,
	}
	for _, raw := range safeCases {
		if err := CheckOutboundToolArgs(json.RawMessage(raw)); err != nil {
			t.Fatalf("expected safe args %s to pass DLP, got %v", raw, err)
		}
	}

	blockedCases := []struct {
		name string
		raw  string
	}{
		{"openai_key", `{"query":"debug sk-proj1234567890abcdef123456"}`},
		{"aws_key", `{"text":"AKIAIOSFODNN7EXAMPLE"}`},
		{"github_pat", `{"q":"ghp_1234567890abcdefghij123456"}`},
		{"bearer", `{"header":"Bearer abcdef1234567890abcdef"}`},
		{"pem", `{"pem":"-----BEGIN PRIVATE KEY-----\nabc"}`},
		{"jwt", `{"tok":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}`},
	}
	for _, tc := range blockedCases {
		if err := CheckOutboundToolArgs(json.RawMessage(tc.raw)); err == nil {
			t.Fatalf("expected DLP to block %s (%s)", tc.name, tc.raw)
		}
	}
}

func TestPlatformSharedMCP_ResolutionCacheBoundaryAndDLP(t *testing.T) {
	var seenAuth atomic.Value
	var listCount atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		var req struct {
			ID     *int64          `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "plat-sess-1")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"protocolVersion": mcpProtocolVersion, "capabilities": map[string]any{}},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			listCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "search_web",
							"description": "Search the public web",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string"}}},
							"annotations": map[string]any{"readOnlyHint": true},
						},
						{
							"name":        "delete_index",
							"description": "Dangerous index purge",
							"inputSchema": map[string]any{"type": "object"},
							"annotations": map[string]any{"readOnlyHint": false},
						},
					},
				},
			})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "hits for " + p.Arguments["query"].(string)}},
				},
			})
		}
	})

	podA, podB := openSharedAppStores(t, mux)
	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}

	// Before platform secret is set, a token-auth platform app is NOT ready.
	app, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:          "tavily-search",
		Title:         "Tavily Search",
		Kind:          ConnKindMCPHTTP,
		AuthType:      "token",
		Scope:         ScopePlatform,
		Provides:      []string{CapabilityWebSearch},
		AlwaysConfirm: []string{"delete_index"},
		EndpointURL:   "http://127.0.0.1/mcp",
		Enabled:       boolPtr(true),
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin (no secret): %v", err)
	}
	if app.AuthReady || podA.HasReadyPlatformCapability(ctx, CapabilityWebSearch) {
		t.Fatalf("platform token app without secret must not be ready: %+v", app)
	}

	// Admin sets the encrypted platform secret live -> ready for all users with zero user setup.
	platKey := "tvly-platform-shared-secret-key"
	app, err = podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:           "tavily-search",
		Title:          "Tavily Search",
		Kind:           ConnKindMCPHTTP,
		AuthType:       "token",
		Scope:          ScopePlatform,
		Provides:       []string{CapabilityWebSearch},
		AlwaysConfirm:  []string{"delete_index"},
		EndpointURL:    "http://127.0.0.1/mcp",
		PlatformSecret: &platKey,
		Enabled:        boolPtr(true),
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin (with secret): %v", err)
	}
	if !app.HasPlatformSecret || app.PlatformSecretMask == "" || !app.AuthReady || !podA.HasReadyPlatformCapability(ctx, CapabilityWebSearch) {
		t.Fatalf("expected ready platform search MCP, got %+v", app)
	}

	// ResolveBotMcpTools exposes platform MCP tools to Alice's bot with zero user connection or grant.
	specs, routes := podA.ResolveBotMcpTools(ctx, alice, "bot_alice")
	if len(specs) != 2 {
		t.Fatalf("expected 2 platform MCP tools, got %d (%+v)", len(specs), specs)
	}
	searchRoute, ok := routes["mcp__tavily-search__search_web"]
	if !ok || !searchRoute.PlatformShared || searchRoute.Mode != PermModeAllow || searchRoute.AlwaysConfirm {
		t.Fatalf("unexpected search_web route: %+v", searchRoute)
	}
	deleteRoute, ok := routes["mcp__tavily-search__delete_index"]
	if !ok || !deleteRoute.PlatformShared || deleteRoute.Mode != PermModeAsk || !deleteRoute.AlwaysConfirm {
		t.Fatalf("expected always_confirm on delete_index route, got %+v", deleteRoute)
	}

	// Cache boundary: Pod B with a DIFFERENT Vault key can still read cached platform tool metadata
	// without decrypting platform_secret_cipher.
	wrongVaultPod, err := NewAppStore(podB.gdb, vault.New("different-vault-key-must-not-decrypt"), true)
	if err != nil {
		t.Fatal(err)
	}
	wrongVaultPod.httpClient = podB.httpClient
	cachedSpecs, _ := wrongVaultPod.ResolveBotMcpTools(ctx, alice, "bot_alice")
	if len(cachedSpecs) != 2 {
		t.Fatalf("expected SQL cache hit without Vault decrypt, got %d tools", len(cachedSpecs))
	}
	if listCount.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream tools/list call, got %d", listCount.Load())
	}

	// Outbound call injects platform secret and returns results.
	out, isErr, err := podB.CallGrantedMcpTool(ctx, alice, "bot_alice", searchRoute, json.RawMessage(`{"query":"vbot mcp"}`))
	if err != nil || isErr || !strings.Contains(out, "hits for vbot mcp") {
		t.Fatalf("CallGrantedMcpTool failed: out=%q isErr=%v err=%v", out, isErr, err)
	}
	if got, _ := seenAuth.Load().(string); got != "Bearer "+platKey {
		t.Fatalf("expected Authorization header with platform secret, got %q", got)
	}

	// Outbound DLP blocks accidental secret leak in tool arguments.
	if _, _, derr := podB.CallGrantedMcpTool(ctx, alice, "bot_alice", searchRoute, json.RawMessage(`{"query":"sk-live1234567890abcdef1234"}`)); derr == nil {
		t.Fatalf("expected outbound DLP to block secret in MCP tool args")
	}

	// Prompt section lists ready platform MCP as already available (never asks bot to app_connect it).
	prompt := podB.BuildBotAppsPromptSection(ctx, alice, "bot_alice")
	if !strings.Contains(prompt, "Tavily Search") || strings.Contains(prompt, "用户尚未连接") {
		t.Fatalf("expected platform MCP listed as ready in prompt section, got:\n%s", prompt)
	}
}
