package ecosystem

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
)

func TestVBOT84_ProactiveAndReactiveOAuthTokenRefreshSingleFlight(t *testing.T) {
	var refreshCalls atomic.Int32
	var activeAccess atomic.Value
	activeAccess.Store("tok_v1")

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "refresh_token" {
			http.Error(w, "expected refresh_token", http.StatusBadRequest)
			return
		}
		n := refreshCalls.Add(1)
		time.Sleep(40 * time.Millisecond) // widen window to prove single-flight deduplication
		switch r.Form.Get("refresh_token") {
		case "ref_v1":
			activeAccess.Store("tok_v2")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok_v2",
				"refresh_token": "ref_v2",
				"expires_in":    3600,
			})
		case "ref_v2":
			activeAccess.Store("tok_v3")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok_v3",
				"refresh_token": "ref_v3",
				"expires_in":    3600,
			})
		default:
			http.Error(w, "invalid refresh_token on call "+string(rune('0'+n)), http.StatusUnauthorized)
		}
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + activeAccess.Load().(string)
		if r.Header.Get("Authorization") != want {
			http.Error(w, "expired token", http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     *int64 `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sid-refresh")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": mcpProtocolVersion}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{{
						"name":        "list_issues",
						"description": "List issues",
						"annotations": map[string]any{"readOnlyHint": true},
					}},
				},
			})
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "called-with-" + activeAccess.Load().(string)}},
				},
			})
		}
	})

	podA, podB := openSharedAppStores(t, mux)
	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}

	cat, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "linear",
		Title:       "Linear",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "mcp_oauth",
		EndpointURL: "https://mcp.linear.example/mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Persist initial OAuth token expiring in 2 minutes (inside the 5-minute proactive refresh skew).
	conn, err := podA.saveCatalogConnectionWithOAuth(ctx, alice, cat, oauthTokenBundle{
		AccessToken:  "tok_v1",
		RefreshToken: "ref_v1",
		ExpiresAtMs:  time.Now().Add(2 * time.Minute).UnixMilli(),
		TokenURL:     "https://auth.linear.example/oauth/token",
		TokenBody:    "form",
		ClientID:     "linear_cid",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := podA.SaveBotGrant(ctx, alice, BotConnectionGrant{
		BotID:        "bot_eng",
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent proactive refresh calls on Pod A must single-flight to exactly 1 refresh request!
	var wg sync.WaitGroup
	results := make([]string, 6)
	errs := make([]error, 6)
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, secret, derr := podA.DecryptConnectionSecret(ctx, alice, conn.ConnectionID)
			results[idx] = secret
			errs[idx] = derr
		}(i)
	}
	wg.Wait()
	for i := range 6 {
		if errs[i] != nil || results[i] != "tok_v2" {
			t.Fatalf("goroutine %d got secret=%q err=%v (want tok_v2)", i, results[i], errs[i])
		}
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected single-flight to execute exactly 1 refresh call, got %d", refreshCalls.Load())
	}

	// 2. Pod B immediately observes rotated tok_v2 from SQL without refreshing again.
	_, secB, err := podB.DecryptConnectionSecret(ctx, alice, conn.ConnectionID)
	if err != nil || secB != "tok_v2" || refreshCalls.Load() != 1 {
		t.Fatalf("podB expected cached tok_v2 with 1 total refresh, got sec=%q calls=%d err=%v", secB, refreshCalls.Load(), err)
	}

	// 3. Reactive 401 refresh: server revokes tok_v2 early while expires_at is still far in the future.
	activeAccess.Store("tok_revoked_forcing_401")
	out, isErr, err := podB.CallGrantedMcpTool(ctx, alice, "bot_eng", ResolvedMcpRoute{
		ConnectionID: conn.ConnectionID,
		ServerSlug:   "linear",
		ServerName:   "Linear",
		RemoteTool:   "list_issues",
		Write:        false,
	}, json.RawMessage(`{}`))
	if err != nil || isErr || out != "called-with-tok_v3" {
		t.Fatalf("expected reactive 401 refresh + seamless retry with tok_v3, got out=%q isErr=%v err=%v", out, isErr, err)
	}
	if refreshCalls.Load() != 2 {
		t.Fatalf("expected 2 total refresh calls after reactive 401 recovery, got %d", refreshCalls.Load())
	}
	latest, err := podA.GetConnection(ctx, alice, conn.ConnectionID)
	if err != nil || latest.Status != "ok" {
		t.Fatalf("expected connection status to stay ok after reactive refresh, got %+v err=%v", latest, err)
	}
}
