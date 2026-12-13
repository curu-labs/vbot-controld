package transport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/websearch"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/control/vcoder"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

const (
	CodeUnauthorized  = api.CodeUnauthorized
	CodeForbidden     = api.CodeForbidden
	CodeNotFound      = api.CodeNotFound
	CodeConflict      = api.CodeConflict
	CodeQuotaExceeded = api.CodeQuotaExceeded
)

// ControlPlane exposes `/ws/runner`, `/ws/client`, `/rpc`, `/internal/runner-rpc`, `/auth/*`, `/healthz`,
// dynamic Cloud Sandbox VM provisioning, and optional static Web Bot SPA hosting (`WebDistDir`).
type ControlPlane struct {
	// Agent runs every employee (docs/design/digital-employee.md).
	Agent      *agent.Runtime
	DB         *sql.DB
	IsPostgres bool
	Runners    *runner.Hub
	// Provider is the platform model provider for users without their own.
	Provider llm.Provider
	Authn    *tenant.Authenticator
	// verifyBearer replaces Authn's token check; only tests set it.
	verifyBearer          func(token string) (tenant.Principal, error)
	WebSearch             *websearch.Search
	Catalog               *llm.ModelCatalog
	DefaultModel          string
	CompactModel          string
	MemoryModel           string
	OIDC                  *sso.OIDCProvider
	SSO                   sso.SSOProvider
	Sandboxes             *sandboxprovider.Manager
	Bots                  *bot.SQLStore
	Apps                  *ecosystem.AppStore
	Forge                 *gitforge.Client
	Feishu                *channel.FeishuBridge
	Takeovers             *devices.Coordinator
	vcoderWebhookURL      string
	vcoderWebhookSecret   string
	VCoderCloud           *vcoder.Client
	VCoderCloudURL        string
	VCoderServiceToken    string
	TrustedCoderURL       string
	HubDir                string
	HubMCPDir             string
	FeishuHTTPClient      *http.Client
	BrowserExecutor       func(ctx context.Context, runnerID, op string, rawArgs json.RawMessage) (string, error)
	RunnerExec            gitforge.RunnerToolExecutor
	AllowPrivateEndpoints bool
	EnableAutoOnboarding  bool
	vault                 *vault.Vault
	vaultMu               sync.RWMutex
	botsMu                sync.Mutex
	appsMu                sync.Mutex
	subsysMu              sync.Mutex
	hubMu                 sync.Mutex
	hubSyncedOnce         bool
	hubLastDigest         string
	hubStatus             HubSyncStatus
	tidyMu                sync.Mutex
	autoTidySet           bool
	autoTidyOn            bool
	tidyDelay             time.Duration
	tidyTimers            map[string]*time.Timer
	tidyRunning           map[string]bool
	tidyPending           map[string]bool
	DevSSO                bool
	DefaultLocalOrg       string
	AdminUsers            []string
	AllowedOrigins        []string
	WebDistDir            string
	upgrader              websocket.Upgrader
}

// NewAuthenticatedControlPlane wires the control plane as the runtime's host.
// Without an authenticator (or with one lacking a secret) every client request
// is refused.
func NewAuthenticatedControlPlane(rt *agent.Runtime, runners *runner.Hub, provider llm.Provider, authn *tenant.Authenticator) *ControlPlane {
	if authn == nil {
		authn = tenant.NewAuthenticator("")
	}
	cat, defModel := LoadPlatformCatalogFromEnv(os.Getenv)
	cp := &ControlPlane{
		Agent:        rt,
		Runners:      runners,
		Provider:     provider,
		Authn:        authn,
		Catalog:      cat,
		DefaultModel: defModel,
		CompactModel: strings.TrimSpace(os.Getenv("VBOT_COMPACT_MODEL")),
		MemoryModel:  strings.TrimSpace(os.Getenv("VBOT_MEMORY_MODEL")),
	}
	cp.upgrader = websocket.Upgrader{
		CheckOrigin:  func(r *http.Request) bool { return cp.originAllowed(r, r.Header.Get("Origin")) },
		Subprotocols: []string{clientSubprotocol},
	}
	if rt != nil {
		rt.SetHost(cp)
		cp.DB, cp.IsPostgres = rt.Store().DB()
		if runners != nil {
			runners.SetDesktopRegistration(devices.Registry{DB: cp.DB}.Register)
			runners.SetCloudOnline(rt.CloudOnline)
		}
	}
	_ = cp.ensureBotStore()
	return cp
}

// SetVault seals the pre-derived AES-256-GCM credential vault onto the ControlPlane
// so raw master key strings never sit exposed on exported struct fields.
func (cp *ControlPlane) SetVault(v *vault.Vault) {
	cp.vaultMu.Lock()
	cp.vault = v
	cp.vaultMu.Unlock()
}

func (cp *ControlPlane) credentialVault() *vault.Vault {
	cp.vaultMu.RLock()
	v := cp.vault
	cp.vaultMu.RUnlock()
	if v != nil {
		return v
	}
	cp.vaultMu.Lock()
	defer cp.vaultMu.Unlock()
	if cp.vault == nil {
		cp.vault = vault.New("")
	}
	return cp.vault
}

func (cp *ControlPlane) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		cp.setCORS(w, r)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/ws/runner", cp.Runners.ServeWS)
	mux.HandleFunc("/internal/runner-rpc", cp.Runners.ServeInternalForward)
	mux.HandleFunc("/auth/config", cp.serveAuthConfig)
	mux.HandleFunc("/auth/login", cp.serveAuthLogin)
	mux.HandleFunc("/auth/oidc/login", cp.serveAuthLogin)
	mux.HandleFunc("/api/auth/oidc/login", cp.serveAuthLogin)
	mux.HandleFunc("/auth/local/login", cp.serveLocalLoginHTTP)
	mux.HandleFunc("/api/auth/login", cp.serveLocalLoginHTTP)
	mux.HandleFunc("/api/auth/password", cp.serveLocalPasswordHTTP)
	mux.HandleFunc("/api/admin/users", cp.serveAdminUsersHTTP)
	callbackPaths := map[string]bool{
		"/auth/callback":          true,
		"/auth/oidc/callback":     true,
		"/api/auth/callback":      true,
		"/api/auth/oidc/callback": true,
	}
	for p := range callbackPaths {
		mux.HandleFunc(p, cp.serveAuthCallback)
	}
	if cp.OIDC != nil {
		if customCb := strings.TrimSpace(cp.OIDC.RedirectCallbackPath()); customCb != "" && !callbackPaths[customCb] {
			reserved := map[string]bool{
				"/": true, "/healthz": true, "/ws/runner": true, "/internal/runner-rpc": true,
				"/auth/config": true, "/auth/login": true, "/auth/oidc/login": true, "/api/auth/oidc/login": true,
				"/auth/local/login": true, "/api/auth/login": true, "/api/auth/password": true, "/api/admin/users": true,
				"/auth/token/exchange": true, "/auth/mcp/oauth/callback": true, "/ws/client": true, "/rpc": true,
			}
			if !reserved[customCb] && customCb != "/api/usage" && customCb != "/api/team-memories" && !strings.HasPrefix(customCb, "/api/team-memories/") && !strings.HasPrefix(customCb, "/api/memory-journal/") && !strings.HasPrefix(customCb, "/api/bots/") && !strings.HasPrefix(customCb, "/api/sessions/") && !strings.HasPrefix(customCb, "/api/deliverables/") && !strings.HasPrefix(customCb, "/webhooks/") {
				mux.HandleFunc(customCb, cp.serveAuthCallback)
			}
		}
	}
	mux.HandleFunc("/auth/token/exchange", cp.serveAuthTokenExchange)
	mux.HandleFunc("/auth/mcp/oauth/callback", cp.serveMcpOAuthCallbackHTTP)
	mux.HandleFunc("/api/usage", cp.serveUserUsageHTTP)
	mux.HandleFunc("/api/team-memories", cp.serveTeamMemoriesHTTP)
	mux.HandleFunc("/api/team-memories/", cp.serveTeamMemoriesHTTP)
	mux.HandleFunc("/api/memory-journal/", cp.serveMemoryJournalHTTP)
	mux.HandleFunc("/api/bots/", cp.serveBotUploadHTTP)
	mux.HandleFunc("/api/sessions/", cp.serveSessionExportHTTP)
	mux.HandleFunc("/api/deliverables/", cp.serveDeliverableContentHTTP)
	mux.HandleFunc("/webhooks/vcoder", cp.serveVCoderWebhook)
	mux.HandleFunc("/webhooks/feishu/events", cp.serveFeishuEvents)
	mux.HandleFunc("/webhooks/feishu/card", cp.serveFeishuCardAction)
	mux.HandleFunc("/ws/client", cp.serveClientWS)
	mux.HandleFunc("/rpc", cp.serveHTTPRPC)
	if strings.TrimSpace(cp.WebDistDir) != "" {
		mux.Handle("/", cp.serveWebBotSPA(cp.WebDistDir))
	}
	return mux
}

// DefaultAllowedOrigins are the browser origins of the Tauri desktop app,
// always allowed (C2 §1.1).
var DefaultAllowedOrigins = []string{
	"tauri://localhost", "http://tauri.localhost", "https://tauri.localhost",
	// The packaged WebView loads its assets from the Rust loopback host.
	"http://127.0.0.1:18787", "http://127.0.0.1:18788", "http://127.0.0.1:18789",
}

// originAllowed reports whether a browser origin may call the client API: the
// desktop app, an origin listed in AllowedOrigins (VBOT_ALLOWED_ORIGINS), or
// the server's own origin (the web app it serves). Requests without an Origin
// header come from non-browser clients and are not subject to it.
func (cp *ControlPlane) originAllowed(r *http.Request, origin string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return true
	}
	for _, list := range [][]string{DefaultAllowedOrigins, cp.AllowedOrigins} {
		for _, o := range list {
			if strings.EqualFold(strings.TrimRight(strings.TrimSpace(o), "/"), origin) {
				return true
			}
		}
	}
	if u, err := url.Parse(origin); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	return false
}

// setCORS allows the request's origin when it is on the allowlist.
func (cp *ControlPlane) setCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || !cp.originAllowed(r, origin) {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Add("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
}

func (cp *ControlPlane) serveWebBotSPA(distDir string) http.Handler {
	fs := http.FileServer(http.Dir(distDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		if clean == "." || clean == "" || clean == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
			return
		}
		fullPath := filepath.Join(distDir, clean)
		if info, err := os.Stat(fullPath); err == nil && !info.IsDir() {
			if clean == "assets/index.js" || clean == "assets/index.css" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fs.ServeHTTP(w, r)
			return
		}
		// SPA fallback to index.html for client-side routes
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
	})
}

// authenticateRequest authenticates a client request by its Authorization
// header. Tokens are never accepted in the URL.
func (cp *ControlPlane) authenticateRequest(r *http.Request) (tenant.Principal, error) {
	return cp.authenticateToken(r.Header.Get("Authorization"))
}

func (cp *ControlPlane) authenticateToken(token string) (tenant.Principal, error) {
	verify := cp.verifyBearer
	if verify == nil {
		if cp.Authn == nil {
			return tenant.Principal{}, tenant.ErrUnauthorized
		}
		verify = cp.Authn.VerifyBearer
	}
	prin, err := verify(token)
	if err != nil {
		return tenant.Principal{}, err
	}
	if prin.RunnerID != "" {
		return tenant.Principal{}, fmt.Errorf("%w: runner device token is not permitted on client endpoints", tenant.ErrForbidden)
	}
	return prin, nil
}

// AttachSQLDB binds the database shared by the business stores (bots, apps,
// feishu, sandboxes, OIDC).
func (cp *ControlPlane) AttachSQLDB(db *sql.DB, isPostgres bool) {
	cp.DB = db
	cp.IsPostgres = isPostgres
	_ = cp.ensureBotStore()
}

func (cp *ControlPlane) sqlDatabase() (*sql.DB, bool, bool) {
	if cp.DB != nil {
		return cp.DB, cp.IsPostgres, true
	}
	if cp.Agent != nil {
		db, pg := cp.Agent.Store().DB()
		return db, pg, db != nil
	}
	return nil, false, false
}

func (cp *ControlPlane) bindSandboxStore() {
	if cp.Sandboxes == nil {
		return
	}
	if db, pg, ok := cp.sqlDatabase(); ok {
		cp.Sandboxes.AttachSQLStore(db, pg)
	}
}

func (cp *ControlPlane) authorizeRunner(ctx context.Context, caller tenant.Principal, runnerID string) error {
	if runnerID == "" {
		return nil
	}
	cp.bindSandboxStore()
	if cp.Sandboxes != nil {
		if err := cp.Sandboxes.AuthorizeSandbox(ctx, caller, runnerID); err != nil {
			return err
		}
	}
	if cp.Runners != nil {
		if err := cp.Runners.AuthorizeRunnerAccess(ctx, caller, runnerID); err != nil {
			return err
		}
	}
	return nil
}

func (cp *ControlPlane) bindOIDCStore() {
	if cp.OIDC == nil {
		return
	}
	if db, pg, ok := cp.sqlDatabase(); ok {
		cp.OIDC.AttachSQLStore(db, pg)
	}
}

func (cp *ControlPlane) activeSSO() sso.SSOProvider {
	cp.bindOIDCStore()
	if cp.SSO != nil && cp.SSO.Enabled() {
		return cp.SSO
	}
	if cp.OIDC != nil && cp.OIDC.Enabled() {
		return cp.OIDC
	}
	return nil
}

func inferRequestOrigin(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" || strings.ContainsAny(host, " /\r\n\t\\@") {
		return ""
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	if proto != "http" && proto != "https" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	return proto + "://" + host
}

func (cp *ControlPlane) serveAuthConfig(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	provider := cp.activeSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	} else if cp.DevSSO {
		provName = "Dev Enterprise SSO"
	}
	writeJSON(w, map[string]any{
		"sso_enabled":         oidcOn,
		"dev_login_enabled":   cp.DevSSO,
		"local_login_enabled": true,
		"default_local_org":   cp.defaultLocalOrg(),
		"provider_name":       provName,
		"auth_required":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready":  cp.Sandboxes != nil,
	})
}

func (cp *ControlPlane) serveAuthLogin(w http.ResponseWriter, r *http.Request) {
	origin := r.URL.Query().Get("origin")
	if origin == "" {
		origin = "/"
	}
	if provider := cp.activeSSO(); provider != nil {
		var (
			redirectURL string
			err         error
		)
		reqOrigin := inferRequestOrigin(r)
		fallbackRedirect := ""
		if reqOrigin != "" {
			fallbackRedirect = reqOrigin + "/auth/callback"
		}
		if reqAware, ok := provider.(interface {
			BeginAuthFlowForRequest(ctx context.Context, returnOrigin, fallbackRedirectURI, requestOrigin string) (string, string, error)
		}); ok {
			redirectURL, _, err = reqAware.BeginAuthFlowForRequest(r.Context(), origin, fallbackRedirect, reqOrigin)
		} else {
			redirectURL, _, err = provider.BeginAuthFlow(r.Context(), origin)
		}
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, tenant.ErrForbidden) {
				status = http.StatusBadRequest
			}
			http.Error(w, err.Error(), status)
			return
		}
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	if cp.DevSSO {
		safeOrigin, originErr := sso.SanitizeAllowedReturnOrigin(origin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0)
		if originErr != nil {
			http.Error(w, originErr.Error(), http.StatusBadRequest)
			return
		}
		org := r.URL.Query().Get("org")
		if org == "" {
			org = "local"
		}
		user := r.URL.Query().Get("user")
		if user == "" {
			user = "dev@localhost"
		}
		prin := tenant.Principal{
			OrgID:       org,
			UserID:      user,
			Email:       user,
			DisplayName: strings.Split(user, "@")[0],
			ExpUnix:     time.Now().Add(24 * time.Hour).Unix(),
		}
		tok, err := cp.Authn.SignToken(prin)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, buildClientTokenFragmentRedirect(safeOrigin, tok, prin), http.StatusFound)
		return
	}
	http.Error(w, "SSO login is not enabled on this server", http.StatusNotFound)
}

func (cp *ControlPlane) serveAuthCallback(w http.ResponseWriter, r *http.Request) {
	provider := cp.activeSSO()
	if provider == nil {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		http.Error(w, "IdP returned error: "+errParam, http.StatusUnauthorized)
		return
	}
	prin, vcoderJWT, returnOrigin, err := provider.HandleCallback(
		r.Context(),
		r.URL.Query().Get("state"),
		r.URL.Query().Get("code"),
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, buildClientTokenFragmentRedirect(returnOrigin, vcoderJWT, prin), http.StatusFound)
}

func (cp *ControlPlane) serveAuthTokenExchange(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	provider := cp.activeSSO()
	if provider == nil {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	var req struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IDToken == "" {
		http.Error(w, "missing id_token", http.StatusBadRequest)
		return
	}
	prin, vcoderJWT, err := provider.VerifyExternalIDToken(r.Context(), req.IDToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{
		"token":     vcoderJWT,
		"principal": prin,
	})
}

func buildClientTokenFragmentRedirect(origin, vcoderJWT string, prin tenant.Principal) string {
	frag := url.Values{}
	frag.Set("vcoder_jwt", vcoderJWT)
	frag.Set("vcoder_org", prin.OrgID)
	frag.Set("vcoder_user", prin.UserID)
	if prin.DisplayName != "" {
		frag.Set("vcoder_name", prin.DisplayName)
	}
	base := strings.TrimSpace(origin)
	if base == "" {
		base = "/"
	}
	return fmt.Sprintf("%s#%s", base, frag.Encode())
}

// WebSocket subprotocols of the client API (C2 §1.1): a browser announces
// "vbot.v2" and passes its JWT as "vbot.jwt.<jwt>", since it cannot set headers.
const (
	clientSubprotocol    = "vbot.v2"
	jwtSubprotocolPrefix = "vbot.jwt."
)

// wsToken finds the client's credentials on a WebSocket upgrade: the JWT
// subprotocol, else the Authorization header (non-browser clients).
func wsToken(r *http.Request) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, jwtSubprotocolPrefix) {
			return strings.TrimPrefix(p, jwtSubprotocolPrefix)
		}
	}
	return r.Header.Get("Authorization")
}

func (cp *ControlPlane) serveClientWS(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); !cp.originAllowed(r, origin) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	offered := websocket.Subprotocols(r)
	if len(offered) > 0 && !slices.Contains(offered, clientSubprotocol) {
		http.Error(w, "unsupported client protocol; this server speaks "+clientSubprotocol, http.StatusBadRequest)
		return
	}
	caller, err := cp.authenticateToken(wsToken(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	conn, err := cp.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	reqCtx := tenant.WithPrincipal(r.Context(), caller)
	var peer *protocol.Peer
	activeSubs := make(map[string]func())
	var subsMu sync.Mutex
	subscriptionsClosed := false

	peer = protocol.NewPeer(conn, func(ctx context.Context, method string, params json.RawMessage) (any, *protocol.RpcError) {
		ctx = tenant.WithPrincipal(ctx, caller)
		if method == "session.subscribe" {
			var p protocol.SessionSubscribeParams
			if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.subscribe"}
			}
			if _, err := cp.authorizedSession(ctx, caller, p.SessionID); err != nil {
				return nil, mapDomainError(err)
			}
			events := cp.Agent.Store()

			// JS callers use MAX_SAFE_INTEGER to request live-only mode. Capture
			// a real stream cursor before subscribing, then replay the gap below.
			afterSeq := p.AfterSeq
			if afterSeq == 9007199254740991 {
				tail, tailErr := events.LatestEventSeq(ctx, p.SessionID)
				if tailErr != nil {
					return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: tailErr.Error()}
				}
				afterSeq = tail
			}
			liveCh, unsub := events.SubscribeEvents(p.SessionID)
			forwardCtx, cancelForward := context.WithCancel(context.Background())
			stopSub := func() {
				cancelForward()
				unsub()
			}
			subsMu.Lock()
			if subscriptionsClosed {
				subsMu.Unlock()
				stopSub()
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "connection closed"}
			}
			prevStop := activeSubs[p.SessionID]
			activeSubs[p.SessionID] = stopSub
			subsMu.Unlock()
			if prevStop != nil {
				prevStop()
			}

			history, err := events.ListEventsSince(ctx, p.SessionID, afterSeq)
			if err != nil {
				subsMu.Lock()
				delete(activeSubs, p.SessionID)
				subsMu.Unlock()
				stopSub()
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
			}
			lastReplaySeq := afterSeq
			for _, evt := range history {
				if evt.Seq > lastReplaySeq {
					lastReplaySeq = evt.Seq
				}
				_ = peer.Notify("session.event", evt)
			}

			go func(minSeq uint64) {
				for {
					select {
					case <-peer.Done():
						return
					case <-forwardCtx.Done():
						return
					case evt, ok := <-liveCh:
						if !ok {
							return
						}
						if evt.Seq > minSeq {
							minSeq = evt.Seq
							_ = peer.Notify("session.event", evt)
						}
					}
				}
			}(lastReplaySeq)

			return map[string]any{"replayed": len(history), "last_seq": lastReplaySeq}, nil
		}
		return cp.dispatchClientMethod(ctx, caller, method, params)
	}, nil)

	_ = peer.Serve(reqCtx)
	subsMu.Lock()
	subscriptionsClosed = true
	for _, fn := range activeSubs {
		fn()
	}
	subsMu.Unlock()
}

func (cp *ControlPlane) serveHTTPRPC(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeJSON(w, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`"unauth"`),
			Error:   &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()},
		})
		return
	}

	var req protocol.RawFrame
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      json.RawMessage(`"invalid"`),
			Error:   &protocol.RpcError{Code: protocol.CodeParseError, Message: err.Error()},
		})
		return
	}
	ctx := tenant.WithPrincipal(r.Context(), caller)
	res, rpcErr := cp.dispatchClientMethod(ctx, caller, req.Method, req.Params)
	if rpcErr != nil {
		writeJSON(w, protocol.RawFrame{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      req.ID,
			Error:   rpcErr,
		})
		return
	}
	rawRes, _ := json.Marshal(res)
	writeJSON(w, protocol.RawFrame{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      req.ID,
		Result:  rawRes,
	})
}

func (cp *ControlPlane) dispatchClientMethod(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError) {
	cp.bindSandboxStore()
	cp.ensureHubSyncedOnce(ctx)
	if apps := cp.ensureAppStore(); apps != nil && method != "auth.whoami" && apps.IsUserDisabled(ctx, caller) {
		return nil, &protocol.RpcError{Code: CodeForbidden, Message: "账号已被管理员禁用"}
	}
	for _, handler := range []func(context.Context, tenant.Principal, string, json.RawMessage) (any, *protocol.RpcError, bool){
		cp.handleMemoryGovRPC,
		cp.handleDeviceRPC,
		cp.handleAuthorizationsRPC,
		cp.handleBotRPC,
		cp.handleEcosystemRPC,
		cp.handleTakeoverRPC,
		cp.handleFeishuRPC,
		cp.handleSkillsRPC,
		cp.handleAppCatalogRPC,
		cp.handleMarketShareRPC,
		cp.handleExportChatRPC,
		cp.handleUserUsageRPC,
		cp.handleLocalAuthAndGrokRPC,
		cp.handleWorkspaceFilesRPC,
		cp.handleUserLLMRPC,
		cp.handleAdminDomainRPC,
		cp.handleVCoderCloudRPC,
	} {
		if res, rpcErr, handled := handler(ctx, caller, method, params); handled {
			return res, rpcErr
		}
	}
	switch method {
	case "auth.whoami":
		hasLocalPass := false
		if apps := cp.ensureAppStore(); apps != nil {
			hasLocalPass = apps.HasLocalPassword(ctx, caller)
		}
		return map[string]any{
			"org_id":             caller.OrgID,
			"user_id":            caller.UserID,
			"email":              caller.Email,
			"name":               caller.DisplayName,
			"is_admin":           cp.isAdminPrincipal(ctx, caller),
			"has_local_password": hasLocalPass,
			"auth_enabled":       cp.Authn != nil && cp.Authn.Enabled(),
			"sandbox_pool_ready": cp.Sandboxes != nil,
		}, nil

	case "sandbox.provision":
		if cp.Sandboxes == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "cloud sandbox pool is not enabled"}
		}
		var req sandboxprovider.ProvisionRequest
		if len(params) > 0 {
			_ = json.Unmarshal(params, &req)
		}
		inst, err := cp.Sandboxes.Provision(ctx, caller, req)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return inst, nil

	case "sandbox.list":
		var list []sandboxprovider.SandboxInstance
		if cp.Sandboxes != nil {
			list = cp.Sandboxes.ListForUser(caller)
		}
		if list == nil {
			list = []sandboxprovider.SandboxInstance{}
		}
		return map[string]any{"sandboxes": list}, nil

	case "sandbox.release":
		if cp.Sandboxes == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "cloud sandbox pool is not enabled"}
		}
		var p struct {
			SandboxID string `json:"sandbox_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SandboxID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing sandbox_id"}
		}
		if err := cp.Sandboxes.Release(ctx, caller, p.SandboxID); err != nil {
			return nil, mapDomainError(err)
		}
		return map[string]any{"released": true}, nil

	case "session.get", "session.list", "session.history", "session.notes", "session.stream", "tasks.list",
		"turn.submit", "turn.cancel", "queue.remove", "queue.clear", "queue.update", "tasks.cancel",
		"approval.respond", "question.respond":
		return cp.handleSessionRPC(ctx, caller, method, params)

	case "runner.list":
		runners := cp.Runners.ListRunners(ctx, caller)
		return map[string]any{"runners": runners}, nil

	case "workspace.files":
		var p struct {
			RunnerID string `json:"runner_id"`
			MaxFiles int    `json:"max_files,omitempty"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.RunnerID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing runner_id"}
		}
		if err := cp.authorizeRunner(ctx, caller, p.RunnerID); err != nil {
			return nil, mapDomainError(err)
		}
		maxFiles := p.MaxFiles
		if maxFiles <= 0 || maxFiles > 1000 {
			maxFiles = 300
		}
		snap, err := cp.Runners.WorkspaceSnapshot(ctx, p.RunnerID, protocol.WorkspaceSnapshotParams{
			MaxFiles:      maxFiles,
			IncludeGit:    true,
			IncludeSkills: true,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return snap, nil

	case "workspace.read_file":
		var p struct {
			RunnerID string `json:"runner_id"`
			Path     string `json:"path"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.RunnerID == "" || p.Path == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing runner_id or path"}
		}
		if err := cp.authorizeRunner(ctx, caller, p.RunnerID); err != nil {
			return nil, mapDomainError(err)
		}
		rawArgs, _ := json.Marshal(map[string]any{"file_path": p.Path})
		res, err := cp.Runners.ExecuteTool(ctx, p.RunnerID, protocol.ToolExecuteParams{
			ToolName:  "fs.read",
			Arguments: rawArgs,
			TimeoutMs: 15_000,
		}, nil)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if res.Status != protocol.ToolStatusOk {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: res.Output}
		}
		return map[string]any{"path": p.Path, "content": res.Output}, nil

	default:
		return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
	}
}

func mapDomainError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, tenant.ErrUnauthorized):
		return &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()}
	case errors.Is(err, tenant.ErrForbidden):
		return &protocol.RpcError{Code: CodeForbidden, Message: err.Error()}
	case errors.Is(err, tenant.ErrQuotaExceeded):
		return &protocol.RpcError{Code: CodeQuotaExceeded, Message: err.Error()}
	case errors.Is(err, agent.ErrSessionNotFound), errors.Is(err, agent.ErrActionNotFound), errors.Is(err, agent.ErrTaskNotFound):
		return &protocol.RpcError{Code: CodeNotFound, Message: err.Error()}
	case errors.Is(err, agent.ErrActionDecided), errors.Is(err, devices.ErrChanged):
		return &protocol.RpcError{Code: CodeConflict, Message: err.Error()}
	case ecosystem.IsValidationError(err):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
