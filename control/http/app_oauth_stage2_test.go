package controlhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
)

func TestStage2_DefaultRedirectURIMcpOAuthCallbackAndGitHubMCPDevice(t *testing.T) {
	h := newM6Harness(t)

	// Mock remote MCP OAuth 2.1 server (RFC 9728 + RFC 8414 + RFC 7591 DCR + PKCE + token refresh)
	// plus GitHub Device Code endpoints.
	var mockSrv *httptest.Server
	mockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/mcp":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+mockSrv.URL+`/.well-known/oauth-protected-resource", scope="mcp:read"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource":              mockSrv.URL + "/v1/mcp",
				"authorization_servers": []string{mockSrv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                mockSrv.URL,
				"authorization_endpoint":                mockSrv.URL + "/oauth/authorize",
				"token_endpoint":                        mockSrv.URL + "/oauth/token",
				"registration_endpoint":                 mockSrv.URL + "/oauth/register",
				"token_endpoint_auth_methods_supported": []string{"none"},
			})
		case "/oauth/register":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "dcr_http_client"})
		case "/oauth/token":
			_ = r.ParseForm()
			if r.Form.Get("code_verifier") == "" || r.Form.Get("client_id") != "dcr_http_client" {
				http.Error(w, "missing pkce verifier or client_id", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "http_mcp_access_tok",
				"refresh_token": "http_mcp_refresh_tok",
				"expires_in":    3600,
			})
		case "/login/device/code":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":      "dev_gh_mcp",
				"user_code":        "GHMC-5678",
				"verification_uri": "https://github.com/login/device",
				"expires_in":       300,
				"interval":         1,
			})
		case "/login/oauth/access_token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "gho_mcp_http_tok",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockSrv.Close()

	// 1. Register an auto-discovery OAuth MCP app (auth_type="oauth" with empty static URLs)
	// with HTML-sensitive characters in title to verify escaping.
	if res := doAPI(t, h.handler, h.adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":         "atlassian-mcp",
		"title":        "Atlassian <MCP>",
		"kind":         ecosystem.ConnKindMCPHTTP,
		"auth_type":    "oauth",
		"endpoint_url": mockSrv.URL + "/v1/mcp",
		"enabled":      true,
	}); !res.OK() {
		t.Fatalf("save auto-discovery oauth catalog app failed: %d %s", res.Status, string(res.Body))
	}

	var testBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name": "Atlassian 助手",
		"role": "pm",
	}).Decode(t, &testBot)

	// 2. Call POST /api/v1/apps/oauth/start WITHOUT redirect_uri -> backend auto-fills from X-Forwarded-*!
	startBody, _ := json.Marshal(map[string]any{
		"slug":   "atlassian-mcp",
		"bot_id": testBot.BotID,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/apps/oauth/start", bytes.NewReader(startBody))
	req.Header.Set("Authorization", "Bearer "+h.aliceTok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "vbot.company.test")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/apps/oauth/start failed: %d %s", rec.Code, rec.Body.String())
	}
	var startOut struct {
		AuthorizeURL string `json:"authorize_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &startOut); err != nil {
		t.Fatal(err)
	}
	authU, err := url.Parse(startOut.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	if gotRedir := authU.Query().Get("redirect_uri"); gotRedir != "https://vbot.company.test/auth/mcp/oauth/callback" {
		t.Fatalf("expected default redirect_uri from forwarded origin, got %q", gotRedir)
	}
	if authU.Query().Get("code_challenge_method") != "S256" || authU.Query().Get("client_id") != "dcr_http_client" {
		t.Fatalf("expected PKCE + DCR client_id, got %s", authU.RawQuery)
	}

	// 3. Callback completes, renders self-closing BroadcastChannel HTML (escaped!), and auto-grants bot_id.
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/mcp/oauth/callback?state="+url.QueryEscape(authU.Query().Get("state"))+"&code=ok_code_1", nil)
	cbRec := httptest.NewRecorder()
	h.handler.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("callback failed: %d %s", cbRec.Code, cbRec.Body.String())
	}
	cbHTML := cbRec.Body.String()
	if !strings.Contains(cbHTML, `BroadcastChannel("vbot-oauth")`) || !strings.Contains(cbHTML, "window.close()") {
		t.Fatalf("expected self-closing BroadcastChannel callback HTML, got: %s", cbHTML)
	}
	if strings.Contains(cbHTML, "Atlassian <MCP>") || !strings.Contains(cbHTML, "Atlassian &lt;MCP&gt;") {
		t.Fatalf("expected HTML-escaped app name in callback page, got: %s", cbHTML)
	}
	var grantsOut struct {
		Grants []struct {
			Enabled    bool `json:"enabled"`
			Connection struct {
				Slug string `json:"slug"`
			} `json:"connection"`
		} `json:"grants"`
	}
	doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/bots/"+testBot.BotID+"/grants", nil).Decode(t, &grantsOut)
	granted := false
	for _, g := range grantsOut.Grants {
		if g.Connection.Slug == "atlassian-mcp" && g.Enabled {
			granted = true
		}
	}
	if !granted {
		t.Fatalf("expected OAuth callback with bot_id to auto-grant bot, got grants=%+v", grantsOut.Grants)
	}

	// 4. Generic RFC 8628 Device Flow using admin DB-configured Client ID (live, no restart).
	sharedDF := map[string]any{
		"device_code_url": "https://github.com/login/device/code",
		"token_url":       "https://github.com/login/oauth/access_token",
		"scope":           "repo read:org",
	}
	if res := doAPI(t, h.handler, h.adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":            "github",
		"title":           "GitHub",
		"kind":            ecosystem.ConnKindMCPHTTP,
		"auth_type":       "oauth",
		"endpoint_url":    "https://api.githubcopilot.com/mcp/",
		"service_url":     "https://api.github.com",
		"device_flow":     sharedDF,
		"oauth_client_id": "Ov23liAdminDBHTTP",
		"enabled":         true,
	}); !res.OK() {
		t.Fatalf("save github catalog app failed: %d %s", res.Status, string(res.Body))
	}
	if res := doAPI(t, h.handler, h.adminTok, http.MethodPut, "/api/v1/admin/mcp-catalog", map[string]any{
		"slug":         "github-ent",
		"title":        "GitHub Enterprise",
		"kind":         ecosystem.ConnKindMCPHTTP,
		"auth_type":    "oauth",
		"endpoint_url": mockSrv.URL + "/v1/mcp",
		"device_flow":  sharedDF,
		"enabled":      true,
	}); !res.OK() {
		t.Fatalf("save github-ent catalog app failed: %d %s", res.Status, string(res.Body))
	}
	h.cp.Apps.SetDeviceFlowBaseURL(mockSrv.URL)

	if devStart := doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/apps/device/start", map[string]any{
		"slug": "github-ent",
	}); !devStart.OK() {
		t.Fatalf("POST /api/v1/apps/device/start(github-ent) failed: %d %s", devStart.Status, string(devStart.Body))
	}
	waitFor(t, "github-ent device code flow authorized", func() bool {
		var st ecosystem.DeviceFlowStatus
		doAPI(t, h.handler, h.aliceTok, http.MethodGet, "/api/v1/apps/device/github-ent", nil).Decode(t, &st)
		return st.State == "done" && st.AppSlug == "github-ent"
	})
}
