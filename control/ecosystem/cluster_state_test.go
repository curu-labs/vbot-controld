package ecosystem

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

type memRoundTripper struct {
	handler http.Handler
}

func (m memRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.handler.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func openSharedAppStores(t *testing.T, handler http.Handler) (*AppStore, *AppStore) {
	t.Helper()
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "cluster_eco.sqlite") + "?_pragma=busy_timeout(5000)"
	gdb1, db1, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db1.Close() })
	gdb2, db2, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db2.Close() })

	v := vault.New(strings.Repeat("v", 32))
	podA, err := NewAppStore(gdb1, v, true)
	if err != nil {
		t.Fatal(err)
	}
	podB, err := NewAppStore(gdb2, v, true)
	if err != nil {
		t.Fatal(err)
	}
	if handler != nil {
		hc := &http.Client{Transport: memRoundTripper{handler: handler}}
		podA.httpClient = hc
		podB.httpClient = hc
	}
	return podA, podB
}

func TestMultiReplica_OAuthStateCallbackAcrossPods(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			Code         string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if body.ClientID != "cli_123" || body.ClientSecret != "sec_super_secret" || body.Code != "auth_code_ok" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "uat_cross_pod_token"})
	})

	podA, podB := openSharedAppStores(t, mux)
	ctx := context.Background()
	_, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:              "feishu",
		Title:             "Feishu Docs",
		Kind:              ConnKindMCPHTTP,
		AuthType:          "oauth",
		EndpointURL:       "https://mcp.feishu.example/mcp",
		OAuthAuthorizeURL: "https://accounts.feishu.example/authorize",
		OAuthTokenURL:     "https://accounts.feishu.example/oauth/token",
		OAuthTokenBody:    "json",
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin: %v", err)
	}

	alice := auth.Principal{UserID: "alice"}
	authURL, err := podA.BeginOAuthFlow(ctx, alice, "feishu", "cli_123", "sec_super_secret", "https://vbot.example/cb", "https://vbot.example")
	if err != nil {
		t.Fatalf("BeginOAuthFlow on podA: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	if state == "" {
		t.Fatal("missing OAuth state query parameter")
	}

	// Verify secret is encrypted at rest in SQL (never plaintext).
	var tkt controldb.OAuthStateTicketRecord
	if err := podB.gdb.Where("state = ?", state).First(&tkt).Error; err != nil {
		t.Fatalf("ticket not persisted in SQL: %v", err)
	}
	storedCipher := tkt.ClientSecretCipher
	if strings.Contains(storedCipher, "sec_super_secret") || !strings.HasPrefix(storedCipher, "enc:v1:") {
		t.Fatalf("expected encrypted client_secret_cipher, got %q", storedCipher)
	}

	// Callback lands on Pod B (different replica!) -> succeeds.
	conn, origin, err := podB.CompleteOAuthCallback(ctx, state, "auth_code_ok")
	if err != nil {
		t.Fatalf("CompleteOAuthCallback on podB failed: %v", err)
	}
	if origin != "https://vbot.example" || conn.Slug != "feishu" {
		t.Fatalf("unexpected callback result: conn=%+v origin=%q", conn, origin)
	}

	// Replaying the same state on either pod fails closed (atomic one-time consumption).
	if _, _, err := podA.CompleteOAuthCallback(ctx, state, "auth_code_ok"); err == nil {
		t.Fatal("expected state replay on podA to fail")
	}
}

func TestMultiReplica_GitHubDeviceFlowAcrossPods(t *testing.T) {
	var allowToken atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/login/device/code", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":      "dev_code_1",
			"user_code":        "ABCD-1234",
			"verification_uri": "https://github.com/login/device",
			"expires_in":       300,
			"interval":         1,
		})
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		if !allowToken.Load() {
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_multi_replica_tok"})
	})

	podA, podB := openSharedAppStores(t, mux)
	podA.SetDeviceFlowBaseURL("http://127.0.0.1")
	podB.SetDeviceFlowBaseURL("http://127.0.0.1")

	ctx := context.Background()
	_, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "github",
		Title:       "GitHub",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "oauth",
		EndpointURL: "https://api.githubcopilot.com/mcp/",
		ServiceURL:  "https://api.github.com",
		DeviceFlow: &DeviceFlowConfig{
			DeviceCodeURL: "https://github.com/login/device/code",
			TokenURL:      "https://github.com/login/oauth/access_token",
			Scope:         "repo read:org",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	alice := auth.Principal{UserID: "alice"}
	st, err := podA.StartDeviceFlow(ctx, alice, "github", "gh_client_1")
	if err != nil || st.State != "pending" || st.UserCode != "ABCD-1234" {
		t.Fatalf("StartDeviceFlow: st=%+v err=%v", st, err)
	}

	// Pod B sees pending status immediately via SQL.
	if bSt := podB.GetDeviceFlowStatus(alice, "github"); bSt.State != "pending" || bSt.UserCode != "ABCD-1234" {
		t.Fatalf("podB expected pending device flow, got %+v", bSt)
	}

	// Pod B cancels the flow -> both pods immediately see "none".
	podB.CancelDeviceFlow(alice, "github")
	if bSt := podA.GetDeviceFlowStatus(alice, "github"); bSt.State != "none" {
		t.Fatalf("expected podA to see cancelled flow as none, got %+v", bSt)
	}

	// Start a second flow on Pod A and approve it -> Pod B sees "done" + ConnectionID.
	allowToken.Store(true)
	if _, err := podA.StartDeviceFlow(ctx, alice, "github", "gh_client_1"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bSt := podB.GetDeviceFlowStatus(alice, "github")
		if bSt.State == "done" && bSt.ConnectionID != "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("podB did not observe done device flow status: %+v", podB.GetDeviceFlowStatus(alice, "github"))
}

func TestMultiReplica_StreamableMCPSessionAndInvalidationAcrossPods(t *testing.T) {
	var initCount, listCount, callCount atomic.Int32
	var seenCallSID atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *int64          `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			n := initCount.Add(1)
			w.Header().Set("Mcp-Session-Id", "sid-"+strings.Repeat("x", int(n)))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": mcpProtocolVersion}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			listCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{{
						"name":        "search_docs",
						"description": "Search docs",
						"annotations": map[string]any{"readOnlyHint": true},
					}},
				},
			})
		case "tools/call":
			callCount.Add(1)
			seenCallSID.Store(r.Header.Get("Mcp-Session-Id"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "ok-from-mcp"}},
				},
			})
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	})

	podA, podB := openSharedAppStores(t, mux)
	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}
	tok := "mcp_tok_1"
	conn, err := podA.SaveConnection(ctx, alice, SaveConnectionInput{
		Name:        "Docs MCP",
		Slug:        "docs",
		Kind:        ConnKindMCPHTTP,
		EndpointURL: "https://docs.example/mcp",
		Secret:      &tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := podA.SaveBotGrant(ctx, alice, BotConnectionGrant{
		BotID:        "bot_1",
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Pod A discovers tools -> performs 1 initialize + 1 tools/list and stores session+tools in SQL.
	toolsA, err := podA.DiscoverTools(ctx, alice, conn.ConnectionID, false)
	if err != nil || len(toolsA) != 1 {
		t.Fatalf("podA.DiscoverTools: tools=%+v err=%v", toolsA, err)
	}
	if initCount.Load() != 1 || listCount.Load() != 1 {
		t.Fatalf("expected 1 init & 1 list after podA, got init=%d list=%d", initCount.Load(), listCount.Load())
	}

	// 2. Pod B discovers tools -> served directly from shared SQL cache (0 extra RPCs!).
	toolsB, err := podB.DiscoverTools(ctx, alice, conn.ConnectionID, false)
	if err != nil || len(toolsB) != 1 {
		t.Fatalf("podB.DiscoverTools: tools=%+v err=%v", toolsB, err)
	}
	if initCount.Load() != 1 || listCount.Load() != 1 {
		t.Fatalf("expected podB to hit shared SQL tools cache without RPCs, got init=%d list=%d", initCount.Load(), listCount.Load())
	}

	// 3. Pod B invokes tools/call -> reuses Pod A's persisted Mcp-Session-Id without re-initializing!
	out, isErr, err := podB.CallGrantedMcpTool(ctx, alice, "bot_1", ResolvedMcpRoute{
		ConnectionID: conn.ConnectionID,
		ServerSlug:   "docs",
		ServerName:   "Docs MCP",
		RemoteTool:   "search_docs",
		Write:        false,
	}, json.RawMessage(`{}`))
	if err != nil || isErr || out != "ok-from-mcp" {
		t.Fatalf("podB.CallGrantedMcpTool: out=%q isErr=%v err=%v", out, isErr, err)
	}
	if initCount.Load() != 1 || seenCallSID.Load() != "sid-x" {
		t.Fatalf("expected podB to reuse sid-x with 0 extra init, got init=%d sid=%v", initCount.Load(), seenCallSID.Load())
	}

	// 4. Pod A updates the connection -> invalidates shared mcp_sessions so Pod B re-initializes fresh!
	tok2 := "mcp_tok_2"
	if _, err := podA.SaveConnection(ctx, alice, SaveConnectionInput{
		ConnectionID: conn.ConnectionID,
		Name:         "Docs MCP",
		Slug:         "docs",
		Kind:         ConnKindMCPHTTP,
		EndpointURL:  "https://docs.example/mcp",
		Secret:       &tok2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := podB.DiscoverTools(ctx, alice, conn.ConnectionID, false); err != nil {
		t.Fatal(err)
	}
	if initCount.Load() != 2 || listCount.Load() != 2 {
		t.Fatalf("expected cross-pod invalidation to trigger fresh init & list on podB, got init=%d list=%d", initCount.Load(), listCount.Load())
	}
}
