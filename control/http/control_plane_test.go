package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/runner"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
)

// cpTestSharedDB opens a file-backed SQLite database shared by several pods.
func cpTestSharedDB(t *testing.T, name string) *gorm.DB {
	t.Helper()
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN:          filepath.Join(t.TempDir(), name),
		MaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	return gdb
}

// cpTestPodCP builds one pod's control plane on the shared database.
func cpTestPodCP(t *testing.T, gdb *gorm.DB, hub *runner.Hub, authn *tenant.Authenticator) *ControlPlane {
	t.Helper()
	st, err := agent.NewStore(gdb, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authn == nil || !authn.Enabled() {
		return NewControlPlane(agent.New(st, nil, hub, agent.Config{}), hub, noopProvider{})
	}
	return NewAuthenticatedControlPlane(agent.New(st, nil, hub, agent.Config{}), hub, noopProvider{}, authn)
}

func cpTestSandboxes(t *testing.T, authn *tenant.Authenticator, hub *runner.Hub) *providersvc.Manager {
	return providersvc.NewManager(inMemorySandboxDriver{baseDir: t.TempDir()}, authn, hub, providersvc.ManagerConfig{
		ControlPlaneWSURL:   "ws://127.0.0.1:8787/ws/runner",
		IdleTTL:             15 * time.Minute,
		WaitForRunnerOnline: false,
	})
}

func TestControlPlaneWebBotEndpointsAndTenantIsolation(t *testing.T) {
	authn := tenant.NewAuthenticator("test-web-bot-secret")
	exp := time.Now().Add(time.Hour).Unix()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp}
	bob := tenant.Principal{OrgID: "org_acme", UserID: "user_bob", ExpUnix: exp}
	aliceTok, err := authn.SignToken(alice)
	if err != nil {
		t.Fatal(err)
	}
	bobTok, err := authn.SignToken(bob)
	if err != nil {
		t.Fatal(err)
	}

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	handler := cp.Handler()

	// 1. CORS preflight on /api/v1/bots and 404 on unknown routes.
	// CORS answers allowlisted origins only (C2 §1.1).
	for origin, allowed := range map[string]bool{
		"tauri://localhost":       true,
		"https://tauri.localhost": true,
		"https://evil.example":    false,
	} {
		optReq := httptest.NewRequest(http.MethodOptions, "/api/v1/bots", nil)
		optReq.Header.Set("Origin", origin)
		optRec := httptest.NewRecorder()
		handler.ServeHTTP(optRec, optReq)
		got := optRec.Header().Get("Access-Control-Allow-Origin")
		if optRec.Code != http.StatusNoContent || (got == origin) != allowed || (!allowed && got != "") {
			t.Fatalf("CORS preflight from %s: status %d, allow-origin %q, want allowed=%v", origin, optRec.Code, got, allowed)
		}
	}
	notFoundRec := httptest.NewRecorder()
	handler.ServeHTTP(notFoundRec, httptest.NewRequest(http.MethodGet, "/sessions/sess_123", nil))
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown non-API route, got %d: %s", notFoundRec.Code, notFoundRec.Body.String())
	}

	// 2. Alice's and Bob's resident sessions, with a seeded chat exchange for Alice.
	ctx := context.Background()
	st := cp.Agent.Store()
	aliceSess, err := st.CreateSession(ctx, agent.Session{OrgID: alice.OrgID, UserID: alice.UserID, RunnerID: "runner-desktop-alice"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []agent.ChatMessage{
		{SessionID: aliceSess.SessionID, Direction: "in", Peer: agent.SenderUser, Text: "重构 Web Bot 网关与多租户连接池"},
		{SessionID: aliceSess.SessionID, Direction: "out", Peer: agent.SenderUser, Text: "收到，先对齐 RPC 协议"},
	} {
		if _, err := st.AppendMessage(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	bobSess, err := st.CreateSession(ctx, agent.Session{OrgID: bob.OrgID, UserID: bob.UserID, RunnerID: "runner-vm-shared"})
	if err != nil {
		t.Fatal(err)
	}

	// 3. GET /api/v1/sessions only returns the caller's own sessions.
	var listed struct {
		Sessions []api.SessionView `json:"sessions"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/sessions?limit=20", nil).Decode(t, &listed)
	if len(listed.Sessions) != 1 || listed.Sessions[0].SessionID != aliceSess.SessionID {
		t.Fatalf("expected exactly Alice's session, got %+v", listed.Sessions)
	}
	doAPI(t, handler, bobTok, http.MethodGet, "/api/v1/sessions", nil).Decode(t, &listed)
	if len(listed.Sessions) != 1 || listed.Sessions[0].SessionID != bobSess.SessionID {
		t.Fatalf("expected exactly Bob's session, got %+v", listed.Sessions)
	}

	// 4. Bob cannot read or write Alice's session.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/sessions/" + aliceSess.SessionID + "/history", nil},
		{http.MethodGet, "/api/v1/sessions/" + aliceSess.SessionID, nil},
		{http.MethodGet, "/api/v1/sessions/" + aliceSess.SessionID + "/notes", nil},
		{http.MethodGet, "/api/v1/sessions/" + aliceSess.SessionID + "/stream", nil},
		{http.MethodPost, "/api/v1/sessions/" + aliceSess.SessionID + "/turns", map[string]any{"prompt": "hi"}},
	} {
		resp := doAPI(t, handler, bobTok, tc.method, tc.path, tc.body)
		if resp.Status != http.StatusForbidden {
			t.Fatalf("expected 403 when Bob calls %s %s, got status=%d body=%s", tc.method, tc.path, resp.Status, string(resp.Body))
		}
	}

	// 5. Alice reads her chat history: the send exchange with the user.
	var hist api.SessionHistoryResult
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/sessions/"+aliceSess.SessionID+"/history", nil).Decode(t, &hist)
	if hist.Session.SessionID != aliceSess.SessionID || len(hist.Messages) != 2 ||
		hist.Messages[0].Direction != "in" || hist.Messages[0].Peer != "user" || hist.Messages[0].Text != "重构 Web Bot 网关与多租户连接池" ||
		hist.Messages[1].Direction != "out" || hist.Messages[1].Peer != "user" || hist.Messages[1].Text != "收到，先对齐 RPC 协议" {
		t.Fatalf("unexpected history payload: %+v", hist)
	}

	// 6. The resident session's lifecycle and model are not client-controlled.
	var got api.SessionView
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/sessions/"+aliceSess.SessionID, nil).Decode(t, &got)
	if got.SessionID != aliceSess.SessionID || got.RunnerID != "runner-desktop-alice" || got.TurnStatus != api.TurnIdle {
		t.Fatalf("unexpected session.get: %+v", got)
	}
	var fields map[string]any
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/sessions/"+aliceSess.SessionID, nil).Decode(t, &fields)
	if _, ok := fields["model"]; ok {
		t.Fatal("session model should be absent")
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/sessions", nil).Decode(t, &listed)
	if len(listed.Sessions) != 1 {
		t.Fatalf("expected Alice's session to survive, got %+v", listed.Sessions)
	}
}

func TestControlPlaneLocalLoginAndDynamicSandboxVMProvisioning(t *testing.T) {
	authn := tenant.NewAuthenticator("enterprise-sso-jwt-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.DefaultLocalOrg = "org_acme"
	cp.Sandboxes = cpTestSandboxes(t, authn, hub)
	if _, err := cp.BootstrapAdminFromEnv(context.Background(), "chen.li", "StrongPass#2026"); err != nil {
		t.Fatalf("BootstrapAdminFromEnv: %v", err)
	}
	h := cp.Handler()

	// 1. `/auth/config` reports local login & sandbox pool availability.
	cfgRec := httptest.NewRecorder()
	h.ServeHTTP(cfgRec, httptest.NewRequest(http.MethodGet, "/auth/config", nil))
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("unexpected /auth/config status: %d", cfgRec.Code)
	}
	var authCfg map[string]any
	_ = json.Unmarshal(cfgRec.Body.Bytes(), &authCfg)
	if authCfg["min_client_contract"] != "3.0.0" {
		t.Fatalf("expected default min_client_contract 3.0.0, got %+v", authCfg["min_client_contract"])
	}
	if _, ok := authCfg["max_client_contract"]; ok {
		t.Fatalf("max_client_contract must be omitted unless configured: %+v", authCfg)
	}
	if authCfg["local_login_enabled"] != true || authCfg["sandbox_pool_ready"] != true {
		t.Fatalf("unexpected auth config: %+v", authCfg)
	}

	// 2. `/auth/local/login` authenticates and issues session JWT.
	loginBody := strings.NewReader(`{"username":"chen.li","password":"StrongPass#2026"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/local/login", loginBody)
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on /auth/local/login, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginPayload struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginPayload)
	ssoJWT := loginPayload.Token
	if ssoJWT == "" {
		t.Fatalf("missing token in login payload: %s", loginRec.Body.String())
	}

	// 3. GET /api/v1/auth/me with the issued SSO JWT.
	var who map[string]any
	doAPI(t, h, ssoJWT, http.MethodGet, "/api/v1/auth/me", nil).Decode(t, &who)
	if who["user_id"] != "chen.li" || who["org_id"] != "org_acme" {
		t.Fatalf("unexpected whoami: %+v", who)
	}

	// 4. Hiring an employee on `auto:vm` provisions the user's Cloud Machine.
	var created bot.Bot
	doAPI(t, h, ssoJWT, http.MethodPost, "/api/v1/bots", map[string]any{"name": "研发助理", "runner_id": "auto:vm"}).Decode(t, &created)

	var sessMeta api.SessionView
	doAPI(t, h, ssoJWT, http.MethodGet, "/api/v1/sessions/"+created.SessionID, nil).Decode(t, &sessMeta)
	if !strings.HasPrefix(sessMeta.RunnerID, "vbot-sandbox-") || sessMeta.BotID != created.BotID {
		t.Fatalf("expected auto:vm employee session to bind vbot-sandbox-* sandbox, got %+v", sessMeta)
	}

	// 5. GET /api/v1/sandboxes & DELETE /api/v1/sandboxes/:id.
	var sbListed struct {
		Sandboxes []providermodel.SandboxInstance `json:"sandboxes"`
	}
	doAPI(t, h, ssoJWT, http.MethodGet, "/api/v1/sandboxes", nil).Decode(t, &sbListed)
	if len(sbListed.Sandboxes) != 1 || sbListed.Sandboxes[0].SandboxID != sessMeta.RunnerID {
		t.Fatalf("unexpected sandbox.list: %+v", sbListed.Sandboxes)
	}
	if relResp := doAPI(t, h, ssoJWT, http.MethodDelete, "/api/v1/sandboxes/"+sessMeta.RunnerID, nil); !relResp.OK() {
		t.Fatalf("DELETE /api/v1/sandboxes/%s failed: status=%d body=%s", sessMeta.RunnerID, relResp.Status, string(relResp.Body))
	}
}

func TestControlPlaneDeviceTokenRejectionOriginAllowlistAndVMOwnership(t *testing.T) {
	authn := tenant.NewAuthenticator("hardened-control-plane-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", ExpUnix: exp})
	bobTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "bob", ExpUnix: exp})
	deviceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", RunnerID: "runner-device-01", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.OIDC = sso.NewOIDCProvider(sso.OIDCConfig{
		ClientID:       "vbot-client",
		AuthEndpoint:   "https://idp.example.com/oauth/authorize",
		TokenEndpoint:  "https://idp.example.com/oauth/token",
		RedirectURL:    "https://bot.example.com/auth/callback",
		AllowedOrigins: []string{"https://bot.example.com"},
		StateSecret:    "state-secret-32-bytes-minimum-ok",
	}, authn)
	cp.AllowedOrigins = []string{"https://bot.example.com"}
	cp.Sandboxes = cpTestSandboxes(t, authn, hub)
	h := cp.Handler()

	// 1. Runner device JWTs MUST be rejected on client REST and SSE endpoints.
	devResp := doAPI(t, h, deviceTok, http.MethodGet, "/api/v1/sessions", nil)
	if devResp.Status != http.StatusUnauthorized && devResp.Status != http.StatusForbidden {
		t.Fatalf("expected runner device token rejected on REST, got status=%d body=%s", devResp.Status, string(devResp.Body))
	}
	sseReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/sess_1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+deviceTok)
	sseRec := httptest.NewRecorder()
	h.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusUnauthorized && sseRec.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 on SSE with runner device token, got %d", sseRec.Code)
	}

	// 2. `/auth/login` enforces `AllowedOrigins`.
	badLoginRec := httptest.NewRecorder()
	h.ServeHTTP(badLoginRec, httptest.NewRequest(http.MethodGet, "/auth/login?origin=https://evil.attacker.example", nil))
	if badLoginRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for untrusted return origin, got %d", badLoginRec.Code)
	}
	goodLoginRec := httptest.NewRecorder()
	h.ServeHTTP(goodLoginRec, httptest.NewRequest(http.MethodGet, "/auth/login?origin=http://127.0.0.1:19527", nil))
	if goodLoginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found for loopback desktop origin, got %d", goodLoginRec.Code)
	}

	// 3. Alice's employee gets her Cloud Machine; Bob in the same org cannot bind an employee to it or read its files.
	var created bot.Bot
	doAPI(t, h, aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "Alice 助理", "runner_id": "auto:vm"}).Decode(t, &created)
	if !strings.HasPrefix(created.RunnerID, "vbot-sandbox-") {
		t.Fatalf("expected Alice's employee on a vbot-sandbox-* machine, got %q", created.RunnerID)
	}

	bobSteal := doAPI(t, h, bobTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "Bob 助理", "runner_id": created.RunnerID})
	if bobSteal.Status != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob binds Alice's Cloud VM %q, got status=%d body=%s", created.RunnerID, bobSteal.Status, string(bobSteal.Body))
	}
	bobFiles := doAPI(t, h, bobTok, http.MethodGet, "/api/v1/workspaces/files?runner_id="+url.QueryEscape(created.RunnerID), nil)
	if bobFiles.Status != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob inspects Alice's Cloud VM files, got status=%d body=%s", bobFiles.Status, string(bobFiles.Body))
	}
}

func TestCrossPodAndRestartSandboxOwnershipAuthorization(t *testing.T) {
	db := cpTestSharedDB(t, "cluster_pods.db")

	authn := tenant.NewAuthenticator("multi-pod-sandbox-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", ExpUnix: exp})
	bobTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "bob", ExpUnix: exp})

	buildPodHandler := func(podID string) http.Handler {
		hub := runner.NewClusterHub("", runner.HubOptions{PodID: podID, Authenticator: authn})
		cp := cpTestPodCP(t, db, hub, authn)
		cp.Sandboxes = cpTestSandboxes(t, authn, hub)
		return cp.Handler()
	}

	podA := buildPodHandler("pod_a")
	podB := buildPodHandler("pod_b") // Pod B has an empty in-memory sandbox map.

	// 1. Alice provisions a Cloud Sandbox VM on Pod A.
	var inst providermodel.SandboxInstance
	doAPI(t, podA, aliceTok, http.MethodPost, "/api/v1/machine/wake", nil).Decode(t, &inst)

	// 2. Alice uses her VM on Pod B (bind an employee + GET /api/v1/sandboxes) via shared SQL.
	if podBBot := doAPI(t, podB, aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "Pod B 助理", "runner_id": inst.SandboxID}); !podBBot.OK() {
		t.Fatalf("expected Alice allowed to bind her Cloud VM %s on peer Pod B, got status=%d body=%s", inst.SandboxID, podBBot.Status, string(podBBot.Body))
	}
	var listed struct {
		Sandboxes []providermodel.SandboxInstance `json:"sandboxes"`
	}
	doAPI(t, podB, aliceTok, http.MethodGet, "/api/v1/sandboxes", nil).Decode(t, &listed)
	if len(listed.Sandboxes) != 1 || listed.Sandboxes[0].SandboxID != inst.SandboxID {
		t.Fatalf("expected Pod B sandbox.list to return Alice's VM, got %+v", listed.Sandboxes)
	}

	// 3. Bob on Pod B is still forbidden from binding or releasing Alice's VM.
	if bobPodB := doAPI(t, podB, bobTok, http.MethodPost, "/api/v1/bots", map[string]any{"name": "Bob 助理", "runner_id": inst.SandboxID}); bobPodB.Status != http.StatusForbidden {
		t.Fatalf("expected Bob forbidden on Pod B, got status=%d body=%s", bobPodB.Status, string(bobPodB.Body))
	}
	if bobRelPodB := doAPI(t, podB, bobTok, http.MethodDelete, "/api/v1/sandboxes/"+inst.SandboxID, nil); bobRelPodB.Status != http.StatusForbidden {
		t.Fatalf("expected Bob release forbidden on Pod B, got status=%d body=%s", bobRelPodB.Status, string(bobRelPodB.Body))
	}

	// 4. A restarted pod (fresh Manager & Hub) still lets Alice release her VM.
	podC := buildPodHandler("pod_c_restarted")
	if relPodC := doAPI(t, podC, aliceTok, http.MethodDelete, "/api/v1/sandboxes/"+inst.SandboxID, nil); !relPodC.OK() {
		t.Fatalf("expected Alice able to release VM after restart on Pod C, got status=%d body=%s", relPodC.Status, string(relPodC.Body))
	}
}

func TestCrossPodOIDCAndLegacyBotLiteCallbackCompatibility(t *testing.T) {
	db := cpTestSharedDB(t, "oidc_cluster.db")

	const (
		issuer       = "https://oidc.corp.internal"
		clientID     = "bot-lite-client"
		clientSecret = "bot-lite-secret"
	)

	var lastSeenRedirectURI string
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/token",
			"userinfo_endpoint":      issuer + "/userinfo",
		})
	})
	idpMux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != clientID || p != clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		lastSeenRedirectURI = r.FormValue("redirect_uri")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "tok_botlite_compat",
			"token_type":   "Bearer",
		})
	})
	idpMux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":                "u_7788",
			"preferred_username": "chen.wei",
			"email":              "chen.wei@corp.internal",
			"name":               "Chen Wei",
		})
	})

	idpClient := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		idpMux.ServeHTTP(rec, req)
		return rec.Result(), nil
	})}

	authn := tenant.NewAuthenticator("cluster-shared-jwt-secret")
	buildPod := func(podID, configuredRedirectURL string) http.Handler {
		hub := runner.NewClusterHub("", runner.HubOptions{PodID: podID, Authenticator: authn})
		cp := cpTestPodCP(t, db, hub, authn)
		cp.OIDC = sso.NewOIDCProvider(sso.OIDCConfig{
			ProviderName: "BotLite Internal OIDC",
			IssuerURL:    issuer,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  configuredRedirectURL,
			HTTPClient:   idpClient,
			StateSecret:  "cluster-shared-jwt-secret",
		}, authn)
		return cp.Handler()
	}

	// Case 1: Custom RedirectURL (`/api/auth/oidc/callback`) across Pod A -> Pod B via /auth/oidc/login!
	legacyRedirect := "https://bot.corp.internal/api/auth/oidc/callback"
	podA := buildPod("pod_a", legacyRedirect)
	podB := buildPod("pod_b", legacyRedirect)

	loginReq := httptest.NewRequest(http.MethodGet, "https://bot.corp.internal/auth/oidc/login?origin=http://127.0.0.1:19888/auth/desktop-callback/nonce1", nil)
	loginRec := httptest.NewRecorder()
	podA.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /auth/oidc/login on Pod A, got %d (%s)", loginRec.Code, loginRec.Body.String())
	}
	idpRedirect, _ := url.Parse(loginRec.Header().Get("Location"))
	state := idpRedirect.Query().Get("state")
	if gotRedir := idpRedirect.Query().Get("redirect_uri"); gotRedir != legacyRedirect {
		t.Fatalf("expected redirect_uri=%q, got %q", legacyRedirect, gotRedir)
	}

	// Callback lands on Pod B at `/api/auth/oidc/callback` -> must succeed and mint valid JWT!
	cbURL := "/api/auth/oidc/callback?state=" + url.QueryEscape(state) + "&code=code_from_idp"
	cbReq := httptest.NewRequest(http.MethodGet, cbURL, nil)
	cbRec := httptest.NewRecorder()
	podB.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /api/auth/oidc/callback on Pod B, got %d (%s)", cbRec.Code, cbRec.Body.String())
	}
	loc := cbRec.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://127.0.0.1:19888/auth/desktop-callback/nonce1#") || !strings.Contains(loc, "vcoder_jwt=") {
		t.Fatalf("unexpected desktop handoff redirect location: %s", loc)
	}
	if lastSeenRedirectURI != legacyRedirect {
		t.Fatalf("expected token exchange redirect_uri=%q, got %q", legacyRedirect, lastSeenRedirectURI)
	}

	// Replaying the same callback state on Pod A MUST fail via shared SQLite/Postgres nonce ledger!
	replayRec := httptest.NewRecorder()
	podA.ServeHTTP(replayRec, httptest.NewRequest(http.MethodGet, cbURL, nil))
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on cross-pod state replay, got %d", replayRec.Code)
	}

	// Case 2: Unset RedirectURL auto-derives `https://<host>/auth/callback` from request headers
	podAuto := buildPod("pod_auto", "")
	autoLoginReq := httptest.NewRequest(http.MethodGet, "http://internal-svc:8787/auth/login?origin=https://vbot.corp.internal", nil)
	autoLoginReq.Header.Set("X-Forwarded-Proto", "https")
	autoLoginReq.Header.Set("X-Forwarded-Host", "vbot.corp.internal")
	autoLoginRec := httptest.NewRecorder()
	podAuto.ServeHTTP(autoLoginRec, autoLoginReq)
	if autoLoginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 with auto-derived redirect_uri, got %d (%s)", autoLoginRec.Code, autoLoginRec.Body.String())
	}
	autoLoc, _ := url.Parse(autoLoginRec.Header().Get("Location"))
	if got := autoLoc.Query().Get("redirect_uri"); got != "https://vbot.corp.internal/auth/callback" {
		t.Fatalf("expected auto-derived redirect_uri https://vbot.corp.internal/auth/callback, got %q", got)
	}
}
