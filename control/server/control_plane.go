package server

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
	"strings"
	"sync"
	"time"

	coreeco "github.com/curu-labs/agent-core/ecosystem"
	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/profiles/coding"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/delegate"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/gitforge"
	"github.com/curu-labs/vbot-controld/control/office"
	"github.com/curu-labs/vbot-controld/control/sso"
	"github.com/curu-labs/vbot-controld/control/takeover"
	"github.com/curu-labs/vbot-controld/control/vcodercloud"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/gorilla/websocket"
)

const (
	CodeUnauthorized  = -32001
	CodeForbidden     = -32003
	CodeQuotaExceeded = -32029
)

// ControlPlane exposes `/ws/runner`, `/ws/client`, `/rpc`, `/internal/runner-rpc`, `/auth/*`, `/healthz`,
// dynamic Cloud Sandbox VM provisioning, and optional static Web Bot SPA hosting (`WebDistDir`).
type ControlPlane struct {
	Store                 session.Store
	DB                    *sql.DB
	IsPostgres            bool
	Runners               *runner.Hub
	Engine                *loop.Engine
	Authn                 *tenant.Authenticator
	WebSearch             *coreeco.WebSearchManager
	MCP                   coding.MCPSource
	Catalog               *llm.ModelCatalog
	DefaultModel          string
	OIDC                  *sso.OIDCProvider
	SSO                   sso.SSOProvider
	Sandboxes             *providersvc.Manager
	Bots                  *bot.SQLStore
	Apps                  *ecosystem.AppStore
	Forge                 *gitforge.Client
	Delegates             *delegate.Store
	Feishu                *channel.FeishuBridge
	Takeovers             *takeover.Coordinator
	VCoderCloud           *vcodercloud.Client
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
	vault                 *ecosystem.Vault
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

func NewControlPlane(store session.Store, runners *runner.Hub, engine *loop.Engine) *ControlPlane {
	return NewAuthenticatedControlPlane(store, runners, engine, tenant.NewAuthenticator(""))
}

func NewAuthenticatedControlPlane(store session.Store, runners *runner.Hub, engine *loop.Engine, authn *tenant.Authenticator) *ControlPlane {
	if authn == nil {
		authn = tenant.NewAuthenticator("")
	}
	cat, defModel := LoadPlatformCatalogFromEnv(os.Getenv)
	cp := &ControlPlane{
		Store:        store,
		Runners:      runners,
		Engine:       engine,
		Authn:        authn,
		Catalog:      cat,
		DefaultModel: defModel,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}
	if engine != nil {
		_ = engine.SetProfiles(cp.ProfileResolver())
	}
	_ = cp.ensureBotStore()
	return cp
}

// ProfileResolver builds VBot's scenario.ProfileResolver across office colleagues,
// SWE colleagues, and standalone coding sessions.
func (cp *ControlPlane) ProfileResolver() scenario.ProfileResolver {
	return office.Resolver(cp, office.Options{
		MCP: cp.MCP,
		WebSearch: func() *scenario.Tool {
			if cp.WebSearch == nil {
				return nil
			}
			return cp.WebSearch.Tool(time.Now())
		},
		RunnerSandboxed: func(ctx context.Context, runnerID string) (bool, bool) {
			if cp.Runners == nil {
				return false, false
			}
			info, ok := cp.Runners.RunnerInfo(ctx, runnerID)
			return info.Sandboxed, ok
		},
		PermissionMode: func(ctx context.Context, sessionID string) protocol.PermissionMode {
			if cp.Store == nil {
				return protocol.PermissionModeDefault
			}
			meta, err := cp.Store.GetSession(ctx, sessionID)
			if err != nil {
				return protocol.PermissionModeDefault
			}
			return meta.PermissionMode
		},
	})
}

// SetVault seals the pre-derived AES-256-GCM credential vault onto the ControlPlane
// so raw master key strings never sit exposed on exported struct fields.
func (cp *ControlPlane) SetVault(v *ecosystem.Vault) {
	cp.vaultMu.Lock()
	cp.vault = v
	cp.vaultMu.Unlock()
}

func (cp *ControlPlane) credentialVault() *ecosystem.Vault {
	cp.vaultMu.RLock()
	v := cp.vault
	cp.vaultMu.RUnlock()
	if v != nil {
		return v
	}
	cp.vaultMu.Lock()
	defer cp.vaultMu.Unlock()
	if cp.vault == nil {
		cp.vault = ecosystem.NewVault("")
	}
	return cp.vault
}

func (cp *ControlPlane) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		setCORS(w)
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
	mux.HandleFunc("/webhooks/feishu/events", cp.serveFeishuEvents)
	mux.HandleFunc("/webhooks/feishu/card", cp.serveFeishuCardAction)
	mux.HandleFunc("/ws/client", cp.serveClientWS)
	mux.HandleFunc("/rpc", cp.serveHTTPRPC)
	if strings.TrimSpace(cp.WebDistDir) != "" {
		mux.Handle("/", cp.serveWebBotSPA(cp.WebDistDir))
	}
	return mux
}

func setCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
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

func (cp *ControlPlane) authenticateRequest(r *http.Request) (tenant.Principal, error) {
	hdr := r.Header.Get("Authorization")
	if hdr == "" {
		hdr = r.URL.Query().Get("token")
	}
	prin, err := cp.Authn.VerifyBearer(hdr)
	if err != nil {
		return tenant.Principal{}, err
	}
	if prin.RunnerID != "" {
		return tenant.Principal{}, fmt.Errorf("%w: runner device token is not permitted on client endpoints", tenant.ErrForbidden)
	}
	return prin, nil
}

// AttachSQLDB binds the vbot-controld-owned *sql.DB directly onto ControlPlane
// so business subsystems (bots, apps, delegates, feishu, sandboxes, OIDC) never
// depend on session.Store exposing a raw SQL connection.
func (cp *ControlPlane) AttachSQLDB(db *sql.DB, isPostgres bool) {
	cp.DB = db
	cp.IsPostgres = isPostgres
	_ = cp.ensureBotStore()
}

func (cp *ControlPlane) sqlDatabase() (*sql.DB, bool, bool) {
	if cp.DB != nil {
		return cp.DB, cp.IsPostgres, true
	}
	if cp.Store == nil {
		return nil, false, false
	}
	if dbProvider, ok := cp.Store.(interface{ Database() (*sql.DB, bool) }); ok {
		db, pg := dbProvider.Database()
		if db != nil {
			return db, pg, true
		}
	}
	return nil, false, false
}

func (cp *ControlPlane) bindSandboxStore() {
	if cp.Sandboxes == nil || cp.Sandboxes.HasMetadataStore() {
		return
	}
	if db, pg, ok := cp.sqlDatabase(); ok {
		if st, err := providerdb.NewSQLMetadataStore(db, pg); err == nil {
			cp.Sandboxes.AttachMetadataStore(st)
		}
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
	setCORS(w)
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
		var tok string
		if cp.Authn != nil && cp.Authn.Enabled() {
			var err error
			tok, err = cp.Authn.SignToken(prin)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		} else {
			tok = prin.OrgID + ":" + prin.UserID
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
	setCORS(w)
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

func (cp *ControlPlane) serveClientWS(w http.ResponseWriter, r *http.Request) {
	caller, err := cp.authenticateRequest(r)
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
			if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
				return nil, mapDomainError(err)
			}

			// JS callers use MAX_SAFE_INTEGER to request live-only mode. Capture
			// a real stream cursor before subscribing, then replay the gap below.
			afterSeq := p.AfterSeq
			if afterSeq == 9007199254740991 {
				tail, tailErr := cp.Store.LatestEventSeq(ctx, p.SessionID)
				if tailErr != nil {
					return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: tailErr.Error()}
				}
				afterSeq = tail
			}
			liveCh, unsub := cp.Store.SubscribeEvents(p.SessionID)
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

			history, err := cp.Store.ListEventsSince(ctx, p.SessionID, afterSeq)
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
	setCORS(w)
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
		cp.handleBotRPC,
		cp.handleEcosystemRPC,
		cp.handleDelegationRPC,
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
		var req providermodel.ProvisionRequest
		if len(params) > 0 {
			_ = json.Unmarshal(params, &req)
		}
		inst, err := cp.Sandboxes.Provision(ctx, caller, req)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return inst, nil

	case "sandbox.list":
		var list []providermodel.SandboxInstance
		if cp.Sandboxes != nil {
			list = cp.Sandboxes.ListForUser(caller)
		}
		if list == nil {
			list = []providermodel.SandboxInstance{}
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

	case "session.create":
		var p protocol.SessionCreateParams
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
		}
		if p.RunnerID == "auto:vm" {
			if cp.Sandboxes == nil {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "auto:vm requested but sandbox pool is disabled"}
			}
			inst, err := cp.Sandboxes.Provision(ctx, caller, providermodel.ProvisionRequest{})
			if err != nil {
				return nil, mapDomainError(err)
			}
			p.RunnerID = inst.SandboxID
		}
		if err := cp.authorizeRunner(ctx, caller, p.RunnerID); err != nil {
			return nil, mapDomainError(err)
		}
		model, rpcErr := cp.platformModel(ctx, caller, p.Model)
		if rpcErr != nil {
			return nil, rpcErr
		}
		p.Model = model
		meta, err := cp.Store.CreateSession(ctx, session.SessionMeta{
			OrgID:          caller.OrgID,
			UserID:         caller.UserID,
			RunnerID:       p.RunnerID,
			Model:          p.Model,
			PermissionMode: p.PermissionMode,
			SystemPrompt:   p.SystemPrompt,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return protocol.SessionCreateResult{SessionID: meta.SessionID}, nil

	case "session.fork":
		var p protocol.SessionForkParams
		if err := json.Unmarshal(params, &p); err != nil || p.SourceSessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.fork"}
		}
		src, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SourceSessionID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if err := cp.authorizeRunner(ctx, caller, src.RunnerID); err != nil {
			return nil, mapDomainError(err)
		}
		meta, err := cp.Store.ForkSession(ctx, p.SourceSessionID, p.FromEntryID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return protocol.SessionCreateResult{SessionID: meta.SessionID}, nil

	case "session.rewind":
		var p protocol.SessionRewindParams
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.rewind"}
		}
		meta, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		rewindCode := p.RewindCode == nil || *p.RewindCode
		rewindConversation := p.RewindConversation == nil || *p.RewindConversation
		if rewindCode && meta.RunnerID != "" {
			if err := cp.authorizeRunner(ctx, caller, meta.RunnerID); err != nil {
				return nil, mapDomainError(err)
			}
		}

		// Hold an exclusive cross-pod `rewinding` lease across both Runner I/O and SQL DAG rewind
		// so no concurrent `turn.submit` can start or corrupt workspace/conversation consistency.
		rewindID, err := cp.Store.BeginRewind(ctx, p.SessionID, p.ToEntryID, rewindConversation)
		if err != nil {
			return nil, mapDomainError(err)
		}
		committed := false
		defer func() {
			if !committed {
				_ = cp.Store.AbortRewind(context.Background(), p.SessionID, rewindID)
			}
		}()

		var wsRewind protocol.WorkspaceRewindResult
		if rewindCode && meta.RunnerID != "" {
			wsRewind, err = cp.Runners.RewindWorkspace(ctx, meta.RunnerID, protocol.WorkspaceRewindParams{
				SessionID:  p.SessionID,
				FromTurnID: p.FromTurnID,
				TurnIDs:    p.TurnIDs,
			})
			if err != nil {
				return nil, mapDomainError(err)
			}
		}
		if err := cp.Store.CompleteRewind(context.Background(), p.SessionID, rewindID, p.ToEntryID, rewindConversation); err != nil {
			return nil, mapDomainError(err)
		}
		committed = true
		_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "session_rewound", map[string]any{
			"to_entry_id":         p.ToEntryID,
			"from_turn_id":        p.FromTurnID,
			"turn_ids":            p.TurnIDs,
			"rewind_code":         rewindCode,
			"rewind_conversation": rewindConversation,
			"restored_files":      wsRewind.RestoredFiles,
			"deleted_new_files":   wsRewind.DeletedNewFiles,
			"failed_files":        wsRewind.FailedFiles,
		})
		return wsRewind, nil

	case "session.get":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing session_id"}
		}
		meta, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return meta, nil

	case "session.list":
		var p struct {
			Limit int `json:"limit,omitempty"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		list, err := cp.Store.ListSessions(ctx, caller, p.Limit)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if list == nil {
			list = []session.SessionSummary{}
		}
		return map[string]any{"sessions": list}, nil

	case "session.history":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing session_id"}
		}
		snap, rpcErr := cp.buildSessionHistory(ctx, caller, p.SessionID)
		if rpcErr != nil {
			return nil, rpcErr
		}
		return snap, nil

	case "session.delete":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing session_id"}
		}
		if err := cp.Store.DeleteSession(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		return map[string]any{"deleted": true}, nil

	case "session.set_mode":
		var p struct {
			SessionID      string                  `json:"session_id"`
			PermissionMode protocol.PermissionMode `json:"permission_mode"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.PermissionMode == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.set_mode"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		if err := cp.Store.UpdatePermissionMode(ctx, p.SessionID, p.PermissionMode); err != nil {
			return nil, mapDomainError(err)
		}
		_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "permission_mode_changed", map[string]any{"mode": p.PermissionMode})
		return map[string]any{"ok": true, "permission_mode": p.PermissionMode}, nil

	case "session.set_model":
		var p struct {
			SessionID string `json:"session_id"`
			Model     string `json:"model"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.Model == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid session.set_model"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		model, rpcErr := cp.platformModel(ctx, caller, p.Model)
		if rpcErr != nil {
			return nil, rpcErr
		}
		p.Model = model
		if err := cp.Store.UpdateModel(ctx, p.SessionID, p.Model); err != nil {
			return nil, mapDomainError(err)
		}
		if bots := cp.ensureBotStore(); bots != nil {
			_ = bots.UpdateBotModelBySession(ctx, caller, p.SessionID, p.Model)
		}
		return map[string]any{"ok": true, "model": p.Model}, nil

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

	case "turn.submit":
		var p protocol.TurnSubmitParams
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.Prompt == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid turn.submit"}
		}
		meta, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if err := cp.authorizeRunner(ctx, caller, meta.RunnerID); err != nil {
			return nil, mapDomainError(err)
		}
		if cp.Sandboxes != nil {
			cp.Sandboxes.Touch(meta.RunnerID)
		}
		if fb := cp.ensureFeishuBridge(); fb != nil {
			fb.ClearAwayIfActive(ctx, caller)
		}
		if bots := cp.ensureBotStore(); bots != nil {
			_ = bots.ClearFirstSkillBySession(ctx, p.SessionID)
		}
		res, err := cp.Engine.Submit(ctx, p)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return res, nil

	case "turn.cancel":
		var p protocol.TurnCancelParams
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid turn.cancel"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		return map[string]any{"cancelled": cp.Engine.Cancel(ctx, p.SessionID)}, nil

	case "queue.remove":
		var p struct {
			SessionID string `json:"session_id"`
			MessageID string `json:"message_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.MessageID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid queue.remove"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		removed, err := cp.Store.RemoveQueuedMessage(ctx, p.SessionID, p.MessageID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if removed {
			_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "messages_cancelled", map[string]any{"message_ids": []string{p.MessageID}})
		}
		return map[string]any{"removed": removed}, nil

	case "queue.clear":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid queue.clear"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		removedIDs, err := cp.Store.ClearQueuedMessages(ctx, p.SessionID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if len(removedIDs) > 0 {
			_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "messages_cancelled", map[string]any{"message_ids": removedIDs})
		}
		return map[string]any{"removed_ids": removedIDs}, nil

	case "queue.steer":
		var p struct {
			SessionID string `json:"session_id"`
			MessageID string `json:"message_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.MessageID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid queue.steer"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		updated, err := cp.Store.SteerQueuedMessage(ctx, p.SessionID, p.MessageID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if updated {
			_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "queue_updated", map[string]any{"message_id": p.MessageID, "priority": "now"})
			if cp.Engine != nil {
				cp.Engine.NotifyUrgentSteering(p.SessionID)
			}
		}
		return map[string]any{"updated": updated}, nil

	case "queue.update":
		var p struct {
			SessionID string `json:"session_id"`
			MessageID string `json:"message_id"`
			Prompt    string `json:"prompt"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.SessionID == "" || p.MessageID == "" || strings.TrimSpace(p.Prompt) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid queue.update"}
		}
		if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
			return nil, mapDomainError(err)
		}
		updated, err := cp.Store.UpdateQueuedMessage(ctx, p.SessionID, p.MessageID, p.Prompt)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if updated {
			_, _ = cp.Store.AppendEvent(ctx, p.SessionID, "", "queue_updated", map[string]any{"message_id": p.MessageID, "prompt": p.Prompt})
		}
		return map[string]any{"updated": updated}, nil

	case "approval.respond":
		var p protocol.ApprovalRespondParams
		if err := json.Unmarshal(params, &p); err != nil || p.ApprovalID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid approval.respond"}
		}
		if p.SessionID != "" {
			if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
				return nil, mapDomainError(err)
			}
		}
		var alwaysAllow struct {
			AlwaysAllowTool bool `json:"always_allow_tool"`
		}
		_ = json.Unmarshal(params, &alwaysAllow)
		if alwaysAllow.AlwaysAllowTool && p.Decision != protocol.ApprovalDeny {
			if err := cp.persistMcpToolAllow(ctx, caller, p.ApprovalID); err != nil {
				return nil, mapDomainError(err)
			}
		}
		if err := cp.Engine.RespondApproval(ctx, p); err != nil {
			return nil, mapDomainError(err)
		}
		cp.syncFeishuApprovalResolved(ctx, p.ApprovalID, "desktop", string(p.Decision))
		return map[string]any{"ok": true}, nil

	case "question.respond":
		var p protocol.QuestionRespondParams
		if err := json.Unmarshal(params, &p); err != nil || p.QuestionID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid question.respond"}
		}
		if p.SessionID != "" {
			if _, err := cp.Store.GetSessionAuthorized(ctx, caller, p.SessionID); err != nil {
				return nil, mapDomainError(err)
			}
		}
		if err := cp.Engine.RespondQuestion(ctx, p); err != nil {
			return nil, mapDomainError(err)
		}
		cp.syncFeishuApprovalResolved(ctx, p.QuestionID, "desktop", "answered")
		return map[string]any{"ok": true}, nil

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
