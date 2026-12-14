package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/control/office"
	"github.com/curu-labs/vbot-controld/control/sso"
	sessionsqlite "github.com/curu-labs/vbot-controld/control/storage/sqlite"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
)

type noopProvider struct{}

func (noopProvider) StreamTurn(_ context.Context, _ llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	return llm.StreamResult{Text: "ok"}, nil
}

func callRPC(t *testing.T, h http.Handler, token, method string, params any) protocol.RawFrame {
	t.Helper()
	rawParams, _ := json.Marshal(params)
	body, _ := json.Marshal(protocol.RawFrame{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"req_1"`),
		Method:  method,
		Params:  rawParams,
	})
	req := httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
	}
	var out protocol.RawFrame
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode rpc frame: %v", err)
	}
	return out
}

func TestControlPlaneWebBotEndpointsAndTenantIsolation(t *testing.T) {
	store, err := session.NewMemoryStore(), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	authn := tenant.NewAuthenticator("test-web-bot-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, err := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})
	if err != nil {
		t.Fatal(err)
	}
	bobTok, err := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_bob", ExpUnix: exp})
	if err != nil {
		t.Fatal(err)
	}

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	eng := office.MustNewEngine(store, hub, noopProvider{}, loop.Config{})
	cp := NewAuthenticatedControlPlane(store, hub, eng, authn)

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><title>VCoder Web Bot</title>"), 0o644); err != nil {
		t.Fatal(err)
	}
	cp.WebDistDir = webDir
	handler := cp.Handler()

	// 1. Verify CORS preflight on /rpc and SPA fallback on /
	optReq := httptest.NewRequest(http.MethodOptions, "/rpc", nil)
	optRec := httptest.NewRecorder()
	handler.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusNoContent || optRec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected CORS 204 preflight, got %d", optRec.Code)
	}

	spaReq := httptest.NewRequest(http.MethodGet, "/sessions/sess_123", nil)
	spaRec := httptest.NewRecorder()
	handler.ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "VCoder Web Bot") {
		t.Fatalf("expected SPA index.html fallback, got %d: %s", spaRec.Code, spaRec.Body.String())
	}

	// 2. Alice creates a session, appends user + assistant messages, updates mode & model
	createResp := callRPC(t, handler, aliceTok, "session.create", map[string]any{
		"runner_id":       "runner-desktop-alice",
		"model":           "claude-sonnet-5.5",
		"permission_mode": "default",
	})
	if createResp.Error != nil {
		t.Fatalf("session.create failed: %+v", createResp.Error)
	}
	var created protocol.SessionCreateResult
	_ = json.Unmarshal(createResp.Result, &created)

	_, err = store.AppendEntry(context.Background(), session.Entry{
		SessionID: created.SessionID,
		Role:      session.RoleUser,
		Blocks:    []session.ContentBlock{{Type: "text", Text: "重构 Web Bot 网关与多租户连接池"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = store.SetTodos(context.Background(), created.SessionID, []session.TodoItem{
		{Content: "对齐 RPC 协议", Status: "completed"},
	})

	// Bob creates his own session
	bobCreate := callRPC(t, handler, bobTok, "session.create", map[string]any{
		"runner_id": "runner-vm-shared",
		"model":     "claude-sonnet-5.5",
	})
	if bobCreate.Error != nil {
		t.Fatalf("bob session.create failed: %+v", bobCreate.Error)
	}

	// 3. Alice's `session.list` only sees Alice's session with extracted title
	listResp := callRPC(t, handler, aliceTok, "session.list", map[string]any{"limit": 20})
	if listResp.Error != nil {
		t.Fatalf("session.list failed: %+v", listResp.Error)
	}
	var listed struct {
		Sessions []session.SessionSummary `json:"sessions"`
	}
	_ = json.Unmarshal(listResp.Result, &listed)
	if len(listed.Sessions) != 1 || listed.Sessions[0].SessionID != created.SessionID {
		t.Fatalf("expected exactly Alice's session, got %+v", listed.Sessions)
	}
	if listed.Sessions[0].Title != "重构 Web Bot 网关与多租户连接池" {
		t.Fatalf("unexpected extracted title: %q", listed.Sessions[0].Title)
	}

	// 4. Bob cannot read or mutate Alice's session (`CodeForbidden`)
	forbidHist := callRPC(t, handler, bobTok, "session.history", map[string]any{"session_id": created.SessionID})
	if forbidHist.Error == nil || forbidHist.Error.Code != CodeForbidden {
		t.Fatalf("expected CodeForbidden when Bob reads Alice's history, got %+v", forbidHist.Error)
	}

	// 5. Alice reads `session.history`, updates `session.set_mode` + `session.set_model`, and deletes
	histResp := callRPC(t, handler, aliceTok, "session.history", map[string]any{"session_id": created.SessionID})
	if histResp.Error != nil {
		t.Fatalf("session.history failed: %+v", histResp.Error)
	}
	var histPayload struct {
		Session session.SessionMeta `json:"session"`
		Entries []session.Entry     `json:"entries"`
		Todos   []session.TodoItem  `json:"todos"`
	}
	_ = json.Unmarshal(histResp.Result, &histPayload)
	if len(histPayload.Entries) != 1 || len(histPayload.Todos) != 1 {
		t.Fatalf("unexpected history payload: %+v", histPayload)
	}

	modeResp := callRPC(t, handler, aliceTok, "session.set_mode", map[string]any{
		"session_id":      created.SessionID,
		"permission_mode": "plan",
	})
	if modeResp.Error != nil {
		t.Fatalf("session.set_mode failed: %+v", modeResp.Error)
	}

	modelResp := callRPC(t, handler, aliceTok, "session.set_model", map[string]any{
		"session_id": created.SessionID,
		"model":      "claude-opus-5.5",
	})
	if modelResp.Error != nil {
		t.Fatalf("session.set_model failed: %+v", modelResp.Error)
	}

	delResp := callRPC(t, handler, aliceTok, "session.delete", map[string]any{"session_id": created.SessionID})
	if delResp.Error != nil {
		t.Fatalf("session.delete failed: %+v", delResp.Error)
	}
	afterDel := callRPC(t, handler, aliceTok, "session.list", map[string]any{})
	_ = json.Unmarshal(afterDel.Result, &listed)
	if len(listed.Sessions) != 0 {
		t.Fatalf("expected 0 sessions after delete, got %+v", listed.Sessions)
	}
}

func TestControlPlaneSSOLoginAndDynamicSandboxVMProvisioning(t *testing.T) {
	store, err := session.NewMemoryStore(), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	authn := tenant.NewAuthenticator("enterprise-sso-jwt-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	eng := office.MustNewEngine(store, hub, noopProvider{}, loop.Config{})
	cp := NewAuthenticatedControlPlane(store, hub, eng, authn)
	cp.DevSSO = true

	memDrv := inMemorySandboxDriver{baseDir: t.TempDir()}
	cp.Sandboxes = providersvc.NewManager(memDrv, authn, hub, providersvc.ManagerConfig{
		ControlPlaneWSURL:   "ws://127.0.0.1:8787/ws/runner",
		MaxSandboxesPerUser: 2,
		IdleTTL:             15 * time.Minute,
		WaitForRunnerOnline: false,
	})
	h := cp.Handler()

	// 1. Check `/auth/config` reports SSO & sandbox pool availability
	cfgReq := httptest.NewRequest(http.MethodGet, "/auth/config", nil)
	cfgRec := httptest.NewRecorder()
	h.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("unexpected /auth/config status: %d", cfgRec.Code)
	}
	var authCfg map[string]any
	_ = json.Unmarshal(cfgRec.Body.Bytes(), &authCfg)
	if authCfg["dev_login_enabled"] != true || authCfg["sandbox_pool_ready"] != true {
		t.Fatalf("unexpected auth config: %+v", authCfg)
	}

	// 2. Trigger `/auth/login` redirect and extract issued fragment JWT
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login?origin=https://bot.example.com&org=org_acme&user=chen.li@example.com", nil)
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found on /auth/login, got %d", loginRec.Code)
	}
	loc := loginRec.Header().Get("Location")
	idx := strings.IndexByte(loc, '#')
	if idx < 0 {
		t.Fatalf("expected URL fragment token in Location %q", loc)
	}
	fragVals, _ := url.ParseQuery(loc[idx+1:])
	ssoJWT := fragVals.Get("vcoder_jwt")
	if ssoJWT == "" {
		t.Fatalf("missing vcoder_jwt in redirect fragment %q", loc)
	}

	// 3. Verify `auth.whoami` with issued SSO JWT
	whoResp := callRPC(t, h, ssoJWT, "auth.whoami", map[string]any{})
	if whoResp.Error != nil {
		t.Fatalf("auth.whoami failed: %+v", whoResp.Error)
	}
	var who map[string]any
	_ = json.Unmarshal(whoResp.Result, &who)
	if who["user_id"] != "chen.li@example.com" || who["org_id"] != "org_acme" {
		t.Fatalf("unexpected whoami: %+v", who)
	}

	// 4. Auto-provision a Cloud Sandbox VM via `session.create(runner_id="auto:vm")`
	sessResp := callRPC(t, h, ssoJWT, "session.create", map[string]any{
		"runner_id": "auto:vm",
		"model":     "claude-sonnet-5.5",
	})
	if sessResp.Error != nil {
		t.Fatalf("session.create(auto:vm) failed: %+v", sessResp.Error)
	}
	var sessCreated protocol.SessionCreateResult
	_ = json.Unmarshal(sessResp.Result, &sessCreated)

	metaResp := callRPC(t, h, ssoJWT, "session.get", map[string]any{"session_id": sessCreated.SessionID})
	var sessMeta session.SessionMeta
	_ = json.Unmarshal(metaResp.Result, &sessMeta)
	if !strings.HasPrefix(sessMeta.RunnerID, "vm-") {
		t.Fatalf("expected auto:vm session to bind vm-* sandbox, got %q", sessMeta.RunnerID)
	}

	// 5. Verify `sandbox.list` & `sandbox.release`
	sbListResp := callRPC(t, h, ssoJWT, "sandbox.list", map[string]any{})
	var sbListed struct {
		Sandboxes []providermodel.SandboxInstance `json:"sandboxes"`
	}
	_ = json.Unmarshal(sbListResp.Result, &sbListed)
	if len(sbListed.Sandboxes) != 1 || sbListed.Sandboxes[0].SandboxID != sessMeta.RunnerID {
		t.Fatalf("unexpected sandbox.list: %+v", sbListed.Sandboxes)
	}

	relResp := callRPC(t, h, ssoJWT, "sandbox.release", map[string]any{"sandbox_id": sessMeta.RunnerID})
	if relResp.Error != nil {
		t.Fatalf("sandbox.release failed: %+v", relResp.Error)
	}
}

func TestControlPlaneDeviceTokenRejectionOriginAllowlistAndVMOwnership(t *testing.T) {
	store, err := session.NewMemoryStore(), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	authn := tenant.NewAuthenticator("hardened-control-plane-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", ExpUnix: exp})
	bobTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "bob", ExpUnix: exp})
	deviceTok, _ := authn.SignToken(tenant.Principal{
		OrgID:    "org_acme",
		UserID:   "alice",
		RunnerID: "runner-device-01",
		ExpUnix:  exp,
	})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	eng := office.MustNewEngine(store, hub, noopProvider{}, loop.Config{})
	cp := NewAuthenticatedControlPlane(store, hub, eng, authn)
	cp.DevSSO = true
	cp.AllowedOrigins = []string{"https://bot.example.com"}
	cp.Sandboxes = providersvc.NewManager(
		inMemorySandboxDriver{baseDir: t.TempDir()},
		authn,
		hub,
		providersvc.ManagerConfig{
			ControlPlaneWSURL:   "ws://127.0.0.1:8787/ws/runner",
			MaxSandboxesPerUser: 2,
			IdleTTL:             15 * time.Minute,
			WaitForRunnerOnline: false,
		},
	)
	h := cp.Handler()

	// 1. Runner device JWTs MUST be rejected on client `/rpc` and `/ws/client`.
	devRPC := callRPC(t, h, deviceTok, "session.list", map[string]any{})
	if devRPC.Error == nil || devRPC.Error.Code != CodeUnauthorized {
		t.Fatalf("expected runner device token rejected on /rpc, got %+v", devRPC.Error)
	}
	wsReq := httptest.NewRequest(http.MethodGet, "/ws/client", nil)
	wsReq.Header.Set("Authorization", "Bearer "+deviceTok)
	wsRec := httptest.NewRecorder()
	h.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /ws/client with runner device token, got %d", wsRec.Code)
	}

	// 2. `/auth/login` enforces `AllowedOrigins` (blocks foreign open redirects, permits allowlisted & loopback).
	badLogin := httptest.NewRequest(http.MethodGet, "/auth/login?origin=https://evil.attacker.example", nil)
	badLoginRec := httptest.NewRecorder()
	h.ServeHTTP(badLoginRec, badLogin)
	if badLoginRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for untrusted return origin, got %d", badLoginRec.Code)
	}
	goodLogin := httptest.NewRequest(http.MethodGet, "/auth/login?origin=http://127.0.0.1:19527", nil)
	goodLoginRec := httptest.NewRecorder()
	h.ServeHTTP(goodLoginRec, goodLogin)
	if goodLoginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found for loopback desktop origin, got %d", goodLoginRec.Code)
	}

	// 3. Alice provisions a Cloud Sandbox VM; Bob in the same org CANNOT bind a session or read files on Alice's VM!
	aliceSess := callRPC(t, h, aliceTok, "session.create", map[string]any{"runner_id": "auto:vm"})
	if aliceSess.Error != nil {
		t.Fatalf("alice auto:vm failed: %+v", aliceSess.Error)
	}
	var created protocol.SessionCreateResult
	_ = json.Unmarshal(aliceSess.Result, &created)
	metaResp := callRPC(t, h, aliceTok, "session.get", map[string]any{"session_id": created.SessionID})
	var aliceMeta session.SessionMeta
	_ = json.Unmarshal(metaResp.Result, &aliceMeta)

	bobSteal := callRPC(t, h, bobTok, "session.create", map[string]any{"runner_id": aliceMeta.RunnerID})
	if bobSteal.Error == nil || bobSteal.Error.Code != CodeForbidden {
		t.Fatalf("expected CodeForbidden when Bob binds Alice's Cloud VM %q, got %+v", aliceMeta.RunnerID, bobSteal.Error)
	}
	bobFiles := callRPC(t, h, bobTok, "workspace.files", map[string]any{"runner_id": aliceMeta.RunnerID})
	if bobFiles.Error == nil || bobFiles.Error.Code != CodeForbidden {
		t.Fatalf("expected CodeForbidden when Bob inspects Alice's Cloud VM files, got %+v", bobFiles.Error)
	}
}

func TestCrossPodAndRestartSandboxOwnershipAuthorization(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cluster_pods.db")
	sharedStore, err := sessionsqlite.Open(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedStore.Close()

	authn := tenant.NewAuthenticator("multi-pod-sandbox-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "alice", ExpUnix: exp})
	bobTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "bob", ExpUnix: exp})

	// Shared cluster RunnerDirectory (simulating Redis across Pod A and Pod B)
	sharedDir := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	_ = sharedDir

	buildPodHandler := func(podID string) http.Handler {
		hub := runner.NewClusterHub("", runner.HubOptions{
			PodID:         podID,
			Authenticator: authn,
		})
		eng := office.MustNewEngine(sharedStore, hub, noopProvider{}, loop.Config{})
		cp := NewAuthenticatedControlPlane(sharedStore, hub, eng, authn)
		cp.Sandboxes = providersvc.NewManager(
			inMemorySandboxDriver{baseDir: t.TempDir()},
			authn,
			hub,
			providersvc.ManagerConfig{
				ControlPlaneWSURL:   "ws://127.0.0.1:8787/ws/runner",
				MaxSandboxesPerUser: 2,
				IdleTTL:             15 * time.Minute,
				WaitForRunnerOnline: false,
			},
		)
		return cp.Handler()
	}

	podA := buildPodHandler("pod_a")
	podB := buildPodHandler("pod_b") // Pod B has a completely empty in-memory `m.sandboxes` map!

	// 1. Alice provisions a Cloud Sandbox VM on Pod A
	provResp := callRPC(t, podA, aliceTok, "sandbox.provision", map[string]any{})
	if provResp.Error != nil {
		t.Fatalf("podA sandbox.provision failed: %+v", provResp.Error)
	}
	var inst providermodel.SandboxInstance
	_ = json.Unmarshal(provResp.Result, &inst)

	// 2. Alice accesses her VM on Pod B (`session.create` + `sandbox.list`) -> MUST SUCCEED via shared SQL!
	podBSess := callRPC(t, podB, aliceTok, "session.create", map[string]any{"runner_id": inst.SandboxID})
	if podBSess.Error != nil {
		t.Fatalf("expected Alice allowed to bind her Cloud VM %s on peer Pod B, got %+v", inst.SandboxID, podBSess.Error)
	}
	podBList := callRPC(t, podB, aliceTok, "sandbox.list", map[string]any{})
	var listed struct {
		Sandboxes []providermodel.SandboxInstance `json:"sandboxes"`
	}
	_ = json.Unmarshal(podBList.Result, &listed)
	if len(listed.Sandboxes) != 1 || listed.Sandboxes[0].SandboxID != inst.SandboxID {
		t.Fatalf("expected Pod B sandbox.list to return Alice's VM, got %+v", listed.Sandboxes)
	}

	// 3. Bob on Pod B is STILL forbidden from binding or releasing Alice's VM!
	bobPodB := callRPC(t, podB, bobTok, "session.create", map[string]any{"runner_id": inst.SandboxID})
	if bobPodB.Error == nil || bobPodB.Error.Code != CodeForbidden {
		t.Fatalf("expected Bob forbidden on Pod B, got %+v", bobPodB.Error)
	}
	bobRelPodB := callRPC(t, podB, bobTok, "sandbox.release", map[string]any{"sandbox_id": inst.SandboxID})
	if bobRelPodB.Error == nil || bobRelPodB.Error.Code != CodeForbidden {
		t.Fatalf("expected Bob release forbidden on Pod B, got %+v", bobRelPodB.Error)
	}

	// 4. Simulate full Pod restart (`podC` with fresh Manager & Hub) -> Alice can still release her VM!
	podC := buildPodHandler("pod_c_restarted")
	relPodC := callRPC(t, podC, aliceTok, "sandbox.release", map[string]any{"sandbox_id": inst.SandboxID})
	if relPodC.Error != nil {
		t.Fatalf("expected Alice able to release VM after restart on Pod C, got %+v", relPodC.Error)
	}
}

func TestCrossPodOIDCAndLegacyBotLiteCallbackCompatibility(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "oidc_cluster.db")
	sharedStore, err := sessionsqlite.Open(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedStore.Close()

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
		eng := office.MustNewEngine(sharedStore, hub, noopProvider{}, loop.Config{})
		cp := NewAuthenticatedControlPlane(sharedStore, hub, eng, authn)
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

	// Case 1: Reuse legacy `bot-lite` RedirectURL (`/api/auth/oidc/callback`) across Pod A -> Pod B!
	legacyRedirect := "https://bot.corp.internal/api/auth/oidc/callback"
	podA := buildPod("pod_a", legacyRedirect)
	podB := buildPod("pod_b", legacyRedirect)

	loginReq := httptest.NewRequest(http.MethodGet, "https://bot.corp.internal/api/auth/oidc/login?origin=http://127.0.0.1:19888/auth/desktop-callback/nonce1", nil)
	loginRec := httptest.NewRecorder()
	podA.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /api/auth/oidc/login on Pod A, got %d (%s)", loginRec.Code, loginRec.Body.String())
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

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
