package ecosystem

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestMCPOAuth21_DiscoveryDCRPKCEAndMultiReplicaReuse(t *testing.T) {
	var dcrCalls atomic.Int32
	var seenChallenge atomic.Value
	var seenResource atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mcp_access_v1" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://mcp.saas.example/.well-known/oauth-protected-resource/v1/mcp", scope="read:jira write:jira"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/.well-known/oauth-protected-resource/v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":              "https://mcp.saas.example/v1/mcp",
			"authorization_servers": []string{"https://auth.saas.example"},
			"scopes_supported":      []string{"read:jira"},
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                "https://auth.saas.example",
			"authorization_endpoint":                "https://auth.saas.example/authorize",
			"token_endpoint":                        "https://auth.saas.example/oauth/token",
			"registration_endpoint":                 "https://auth.saas.example/oauth/register",
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	})
	mux.HandleFunc("/oauth/register", func(w http.ResponseWriter, r *http.Request) {
		dcrCalls.Add(1)
		var req struct {
			ClientName   string   `json:"client_name"`
			RedirectURIs []string `json:"redirect_uris"`
			AuthMethod   string   `json:"token_endpoint_auth_method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ClientName != "VBot" || len(req.RedirectURIs) != 1 || req.AuthMethod != "none" {
			http.Error(w, "unexpected DCR payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  "dcr_client_999",
			"token_endpoint_auth_method": "none",
		})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != "dcr_client_999" || r.Form.Get("code") != "pkce_code_1" {
			http.Error(w, "bad token exchange params", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChallenge != seenChallenge.Load() {
			http.Error(w, "PKCE verification failed", http.StatusUnauthorized)
			return
		}
		if r.Form.Get("resource") != seenResource.Load() {
			http.Error(w, "resource mismatch", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "mcp_access_v1",
			"refresh_token": "mcp_refresh_v1",
			"expires_in":    3600,
			"token_type":    "Bearer",
		})
	})

	podA, podB := openSharedAppStores(t, mux)
	ctx := context.Background()
	cat, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "jira",
		Title:       "Jira",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "oauth",
		EndpointURL: "https://mcp.saas.example/v1/mcp",
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin: %v", err)
	}
	if !cat.EndpointReady || !cat.AuthReady || cat.NeedsUserClient {
		t.Fatalf("expected mcp_oauth app ready without user client, got %+v", cat)
	}

	alice := auth.Principal{UserID: "alice"}
	redirectURI := "https://vbot.corp.example/auth/mcp/oauth/callback"

	// Pod A starts MCP OAuth flow -> performs RFC 9728 + RFC 8414 + DCR + PKCE.
	authURL, err := podA.BeginOAuthFlowWithOptions(ctx, alice, BeginOAuthOptions{
		Slug:        "jira",
		RedirectURI: redirectURI,
		BotID:       "bot_pm",
	})
	if err != nil {
		t.Fatalf("BeginOAuthFlowWithOptions: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	if q.Get("client_id") != "dcr_client_999" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("unexpected authorize query: %s", parsed.RawQuery)
	}
	if q.Get("scope") != "read:jira write:jira" || q.Get("resource") != "https://mcp.saas.example/v1/mcp" {
		t.Fatalf("unexpected scope/resource in authorize query: %s", parsed.RawQuery)
	}
	seenChallenge.Store(q.Get("code_challenge"))
	seenResource.Store(q.Get("resource"))

	// Verify code_verifier is encrypted at rest in SQL.
	var tkt controldb.OAuthStateTicketRecord
	if err := podB.gdb.Where("state = ?", q.Get("state")).First(&tkt).Error; err != nil {
		t.Fatalf("load ticket: %v", err)
	}
	if !strings.HasPrefix(tkt.CodeVerifierCipher, "enc:v1:") {
		t.Fatalf("expected encrypted code_verifier_cipher, got %q", tkt.CodeVerifierCipher)
	}

	// Pod B completes callback -> PKCE validated, access + refresh token persisted, BotID returned.
	res, err := podB.CompleteOAuthCallbackResult(ctx, q.Get("state"), "pkce_code_1")
	if err != nil {
		t.Fatalf("CompleteOAuthCallbackResult: %v", err)
	}
	if res.BotID != "bot_pm" || res.Connection.Slug != "jira" || res.Connection.Status != "ok" {
		t.Fatalf("unexpected callback result: %+v", res)
	}
	if res.Connection.refreshTokenCipher == "" || res.Connection.tokenExpiresAtMs <= time.Now().UnixMilli() {
		t.Fatalf("expected refresh token and expiry persisted, got refresh=%q exp=%d", res.Connection.refreshTokenCipher, res.Connection.tokenExpiresAtMs)
	}
	_, plain, err := podA.DecryptConnectionSecret(ctx, alice, res.Connection.ConnectionID)
	if err != nil || plain != "mcp_access_v1" {
		t.Fatalf("DecryptConnectionSecret: plain=%q err=%v", plain, err)
	}

	// Second user on Pod B reuses cached DCR client from SQL (no duplicate DCR POST!).
	bob := auth.Principal{UserID: "bob"}
	authURL2, err := podB.BeginOAuthFlowWithOptions(ctx, bob, BeginOAuthOptions{
		Slug:        "jira",
		RedirectURI: redirectURI,
	})
	if err != nil {
		t.Fatalf("second BeginOAuthFlowWithOptions: %v", err)
	}
	if dcrCalls.Load() != 1 {
		t.Fatalf("expected cached SQL DCR client reused across pods (1 call), got %d", dcrCalls.Load())
	}
	if !strings.Contains(authURL2, "client_id=dcr_client_999") {
		t.Fatalf("expected cached client_id in second auth URL: %s", authURL2)
	}
}

func TestSelfHostedOAuthTemplateAndGitHubMCPDeviceFlow(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login/device/code", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":      "dev_mcp_1",
			"user_code":        "MCP1-9999",
			"verification_uri": "https://github.com/login/device",
			"expires_in":       300,
			"interval":         1,
		})
	})
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "gho_mcp_device_tok",
			"refresh_token": "ghr_mcp_refresh_tok",
			"expires_in":    28800,
		})
	})

	podA, podB := openSharedAppStores(t, mux)
	podA.SetDeviceFlowBaseURL("http://127.0.0.1")

	ctx := context.Background()

	// 1. Self-hosted Gitea MCP admin sets endpoint + auth_type=oauth with declarative OAuth paths.
	gitea, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:               "gitea",
		Title:              "Corp Gitea",
		Kind:               ConnKindMCPHTTP,
		AuthType:           "oauth",
		EndpointURL:        "https://git.corp.internal/mcp",
		OAuthAuthorizePath: "/login/oauth/authorize",
		OAuthTokenPath:     "/login/oauth/access_token",
		OAuthClientID:      "gitea_corp_cid",
		Enabled:            boolPtr(true),
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin gitea: %v", err)
	}
	if gitea.OAuthAuthorizeURL != "https://git.corp.internal/login/oauth/authorize" ||
		gitea.OAuthTokenURL != "https://git.corp.internal/login/oauth/access_token" {
		t.Fatalf("expected auto-derived Gitea OAuth URLs, got auth=%q token=%q", gitea.OAuthAuthorizeURL, gitea.OAuthTokenURL)
	}
	if !gitea.EndpointReady || !gitea.AuthReady {
		t.Fatalf("expected admin-configured Gitea ready, got %+v", gitea)
	}

	// 2. Admin configures OAuth Client ID once in DB (no env var, no restart);
	// sibling app sharing the same RFC 8628 `device_code_url` automatically inherits it across replicas.
	sharedDF := &DeviceFlowConfig{
		DeviceCodeURL: "https://github.com/login/device/code",
		TokenURL:      "https://github.com/login/oauth/access_token",
		Scope:         "repo read:org",
	}
	if _, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:          "github",
		Title:         "GitHub",
		Kind:          ConnKindMCPHTTP,
		AuthType:      "oauth",
		EndpointURL:   "https://api.githubcopilot.com/mcp/",
		ServiceURL:    "https://api.github.com",
		DeviceFlow:    sharedDF,
		OAuthClientID: "Ov23liAdminConfiguredDB",
	}); err != nil {
		t.Fatalf("SaveCatalogAppAdmin github: %v", err)
	}
	ghMCP, err := podA.SaveCatalogAppAdmin(ctx, SaveCatalogAppInput{
		Slug:        "github-ent",
		Title:       "GitHub Enterprise",
		Kind:        ConnKindMCPHTTP,
		AuthType:    "token",
		EndpointURL: "https://api.githubcopilot.com/mcp/",
		DeviceFlow:  sharedDF,
	})
	if err != nil {
		t.Fatalf("SaveCatalogAppAdmin github-ent: %v", err)
	}
	if !ghMCP.SupportsDeviceFlow || !ghMCP.AuthReady {
		t.Fatalf("expected github-ent SupportsDeviceFlow & AuthReady via shared device_code_url client ID, got %+v", ghMCP)
	}

	alice := auth.Principal{UserID: "alice"}
	st, err := podA.StartDeviceFlow(ctx, alice, "github-ent", "")
	if err != nil || st.State != "pending" || st.AppSlug != "github-ent" {
		t.Fatalf("StartDeviceFlow(github-ent): st=%+v err=%v", st, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bSt := podB.GetDeviceFlowStatus(alice, "github-ent")
		if bSt.State == "done" && bSt.ConnectionID != "" {
			conn, err := podB.GetConnection(ctx, alice, bSt.ConnectionID)
			if err != nil {
				t.Fatal(err)
			}
			if conn.Slug != "github-ent" || conn.refreshTokenCipher == "" {
				t.Fatalf("expected github-ent connection with persisted refresh_token, got %+v", conn)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("github-ent device flow did not complete: %+v", podB.GetDeviceFlowStatus(alice, "github-ent"))
}

func boolPtr(b bool) *bool { return &b }
