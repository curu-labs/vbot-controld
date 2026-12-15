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
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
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
	Provider    llm.Provider
	TokenLimits quota.Limits
	Authn       *tenant.Authenticator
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
	Models                *models.Store
	ModelProxy            *ssrf.ModelProxy
	LocalAuth             *localauth.Store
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
	RunnerExec            RunnerToolExecutor
	AllowPrivateEndpoints bool
	EnableAutoOnboarding  bool
	vault                 *vault.Vault
	vaultMu               sync.RWMutex
	botsMu                sync.Mutex
	appsMu                sync.Mutex
	subsysMu              sync.Mutex
	tidyMu                sync.Mutex
	autoTidySet           bool
	autoTidyOn            bool
	tidyDelay             time.Duration
	DevSSO                bool
	DisableLocalLogin     bool
	SingleOrgID           string // when set, locks enterprise single-org deployment mode
	DefaultLocalOrg       string
	AccessTokenTTL        time.Duration
	RefreshTokenTTL       time.Duration
	AdminUsers            []string
	AllowedOrigins        []string
	WebDistDir            string
	StartedAtMs           int64
	SandboxDriver         string
	SandboxIdleTTL        time.Duration
	MaxSandboxesPerUser   int
	ProviderKind          string
	LLMBaseURL            string
	RedisEnabled          bool
	settingsMu            sync.RWMutex
	upgrader              websocket.Upgrader
	rpcOnce               sync.Once
	rpcReg                *rpcRegistry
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
		StartedAtMs:  time.Now().UnixMilli(),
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
			runners.SetPrincipalGuard(cp.verifyActiveUserPrincipal)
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
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/ws/runner", cp.Runners.ServeWS)
	mux.HandleFunc("/internal/runner-rpc", cp.Runners.ServeInternalForward)
	mux.HandleFunc("GET /auth/config", cp.serveAuthConfig)
	mux.HandleFunc("GET /auth/login", cp.serveAuthLogin)
	mux.HandleFunc("GET /auth/oidc/login", cp.serveAuthLogin)
	mux.HandleFunc("GET /api/auth/oidc/login", cp.serveAuthLogin)
	mux.HandleFunc("POST /auth/local/login", cp.serveLocalLoginHTTP)
	mux.HandleFunc("POST /api/auth/login", cp.serveLocalLoginHTTP)
	mux.HandleFunc("POST /auth/refresh", cp.serveAuthRefresh)
	mux.HandleFunc("POST /api/auth/refresh", cp.serveAuthRefresh)
	mux.HandleFunc("POST /auth/logout", cp.serveAuthLogout)
	mux.HandleFunc("POST /api/auth/logout", cp.serveAuthLogout)
	mux.HandleFunc("POST /auth/logout-all", cp.withAuthJSON(cp.serveAuthLogoutAll))
	mux.HandleFunc("POST /api/auth/logout-all", cp.withAuthJSON(cp.serveAuthLogoutAll))
	mux.HandleFunc("POST /api/auth/password", cp.withAuthJSON(cp.serveLocalPasswordHTTP))
	mux.HandleFunc("POST /api/admin/users", cp.withAdminJSON(cp.serveAdminUsersHTTP))
	callbackPaths := map[string]bool{
		"/auth/callback":          true,
		"/auth/oidc/callback":     true,
		"/api/auth/callback":      true,
		"/api/auth/oidc/callback": true,
	}
	for p := range callbackPaths {
		mux.HandleFunc("GET "+p, cp.serveAuthCallback)
	}
	if cp.OIDC != nil {
		if customCb := strings.TrimSpace(cp.OIDC.RedirectCallbackPath()); customCb != "" && !callbackPaths[customCb] {
			reserved := map[string]bool{
				"/": true, "/healthz": true, "/ws/runner": true, "/internal/runner-rpc": true,
				"/auth/config": true, "/auth/login": true, "/auth/oidc/login": true, "/api/auth/oidc/login": true,
				"/auth/local/login": true, "/api/auth/login": true,
				"/auth/refresh": true, "/api/auth/refresh": true,
				"/auth/logout": true, "/api/auth/logout": true,
				"/auth/logout-all": true, "/api/auth/logout-all": true,
				"/api/auth/password": true, "/api/admin/users": true,
				"/auth/token/exchange": true, "/auth/mcp/oauth/callback": true, "/ws/client": true, "/rpc": true,
			}
			if !reserved[customCb] && customCb != "/api/usage" && customCb != "/api/team-memories" && !strings.HasPrefix(customCb, "/api/team-memories/") && !strings.HasPrefix(customCb, "/api/memory-journal/") && !strings.HasPrefix(customCb, "/api/bots/") && !strings.HasPrefix(customCb, "/api/sessions/") && !strings.HasPrefix(customCb, "/api/deliverables/") && !strings.HasPrefix(customCb, "/webhooks/") {
				mux.HandleFunc("GET "+customCb, cp.serveAuthCallback)
			}
		}
	}
	mux.HandleFunc("POST /auth/token/exchange", cp.serveAuthTokenExchange)
	mux.HandleFunc("GET /auth/mcp/oauth/callback", cp.serveMcpOAuthCallbackHTTP)
	mux.HandleFunc("GET /api/usage", cp.withAuth(cp.serveUserUsageHTTP))
	mux.HandleFunc("/api/team-memories", cp.withAuthJSON(cp.serveTeamMemoriesHTTP))
	mux.HandleFunc("/api/team-memories/{rest...}", cp.withAuthJSON(cp.serveTeamMemoriesHTTP))
	mux.HandleFunc("POST /api/memory-journal/{id}/undo", cp.withAuthJSON(cp.serveMemoryJournalHTTP))
	mux.HandleFunc("PUT /api/bots/{botID}/upload", cp.withAuth(cp.serveBotUploadHTTP))
	mux.HandleFunc("POST /api/bots/{botID}/upload", cp.withAuth(cp.serveBotUploadHTTP))
	mux.HandleFunc("/api/bots/{botID}/memories", cp.withAuthJSON(cp.serveBotMemoriesHTTP))
	mux.HandleFunc("/api/bots/{botID}/memories/{rest...}", cp.withAuthJSON(cp.serveBotMemoriesHTTP))
	mux.HandleFunc("GET /api/sessions/{id}/export.md", cp.withAuth(cp.serveSessionExportHTTP))
	mux.HandleFunc("GET /api/sessions/{id}/export", cp.withAuth(cp.serveSessionExportHTTP))
	mux.HandleFunc("GET /api/deliverables/{id}/content", cp.withAuth(cp.serveDeliverableContentHTTP))
	mux.HandleFunc("POST /webhooks/vcoder", cp.serveVCoderWebhook)
	mux.HandleFunc("POST /webhooks/feishu/events", cp.serveFeishuEvents)
	mux.HandleFunc("POST /webhooks/feishu/card", cp.serveFeishuCardAction)
	mux.HandleFunc("/ws/client", cp.serveClientWS)
	mux.HandleFunc("POST /rpc", cp.serveHTTPRPC)
	if strings.TrimSpace(cp.WebDistDir) != "" {
		mux.Handle("/", cp.serveWebBotSPA(cp.WebDistDir))
	}
	return withRecover(cp.withCORS(mux))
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
	return cp.authenticateToken(r.Context(), r.Header.Get("Authorization"))
}

func (cp *ControlPlane) authenticateToken(ctx context.Context, token string) (tenant.Principal, error) {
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
	if err := cp.verifySessionActive(ctx, prin); err != nil {
		return tenant.Principal{}, err
	}
	return prin, nil
}

func (cp *ControlPlane) devLoginEnabled() bool {
	return cp.DevSSO && !cp.DisableLocalLogin
}

func (cp *ControlPlane) allowsSessionMethod(method string) bool {
	return !cp.DisableLocalLogin || method == "sso" || method == "token_exchange"
}

func (cp *ControlPlane) verifySessionActive(ctx context.Context, prin tenant.Principal) error {
	if prin.SessionID == "" {
		return nil
	}
	if cp.DisableLocalLogin && cp.activeSSO() == nil {
		return tenant.ErrUnauthorized
	}
	local := cp.ensureLocalAuthStore()
	if local == nil {
		if cp.DisableLocalLogin {
			return tenant.ErrUnauthorized
		}
		return nil
	}
	active, err := local.IsSessionActiveFor(ctx, prin.SessionID, prin.OrgID, prin.UserID, cp.allowsSessionMethod)
	if err != nil {
		return fmt.Errorf("%w: %v", tenant.ErrUnauthorized, err)
	}
	if !active {
		return fmt.Errorf("%w: %s", tenant.ErrUnauthorized, localauth.ErrSessionRevoked.Error())
	}
	return nil
}

func (cp *ControlPlane) verifyActiveUserPrincipal(ctx context.Context, prin tenant.Principal) error {
	if err := cp.verifySessionActive(ctx, prin); err != nil {
		return err
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(ctx, prin) {
		return fmt.Errorf("%w: %s", tenant.ErrForbidden, localauth.ErrUserDisabled.Error())
	}
	return nil
}

func (cp *ControlPlane) accessTokenTTL() time.Duration {
	if cp.AccessTokenTTL > 0 {
		return cp.AccessTokenTTL
	}
	return localauth.DefaultAccessTokenTTL
}

func (cp *ControlPlane) refreshTokenTTL() time.Duration {
	if cp.RefreshTokenTTL > 0 {
		return cp.RefreshTokenTTL
	}
	return localauth.DefaultRefreshTokenTTL
}

func (cp *ControlPlane) mintSessionTokens(ctx context.Context, prin tenant.Principal, authMethod, userAgent string) (accessJWT, refreshToken string, expiresAt time.Time, err error) {
	expiresAt = time.Now().Add(cp.accessTokenTTL())
	prin.ExpUnix = expiresAt.Unix()
	if local := cp.ensureLocalAuthStore(); local != nil {
		sid, rawRefresh, _, serr := local.CreateSession(ctx, prin.OrgID, prin.UserID, authMethod, userAgent, cp.refreshTokenTTL())
		if serr != nil {
			return "", "", time.Time{}, serr
		}
		prin.SessionID = sid
		refreshToken = rawRefresh
	}
	accessJWT, err = cp.Authn.SignToken(prin)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return accessJWT, refreshToken, expiresAt, nil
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
	provider := cp.activeSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	} else if cp.devLoginEnabled() {
		provName = "Dev Enterprise SSO"
	}
	writeJSON(w, map[string]any{
		"sso_enabled":         oidcOn,
		"dev_login_enabled":   cp.devLoginEnabled(),
		"local_login_enabled": !cp.DisableLocalLogin,
		"refresh_enabled":     !cp.DisableLocalLogin || oidcOn,
		"default_local_org":   cp.defaultLocalOrg(),
		"enterprise_org_id":   cp.defaultLocalOrg(),
		"single_org_mode":     strings.TrimSpace(cp.SingleOrgID) != "",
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
	if cp.devLoginEnabled() {
		safeOrigin, originErr := sso.SanitizeAllowedReturnOrigin(origin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0)
		if originErr != nil {
			http.Error(w, originErr.Error(), http.StatusBadRequest)
			return
		}
		org := r.URL.Query().Get("org")
		if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
			org = fixed
		} else if org == "" {
			org = cp.defaultLocalOrg()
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
		}
		if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
			http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
			return
		}
		tok, refreshTok, _, err := cp.mintSessionTokens(r.Context(), prin, "dev_sso", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, buildClientTokenFragmentRedirect(safeOrigin, tok, refreshTok, prin), http.StatusFound)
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
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, returnOrigin, err := extProv.AuthenticateCallback(r.Context(), state, code)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, localauth.ErrUserDisabled) {
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		accessJWT, refreshTok, _, err := cp.mintSessionTokens(r.Context(), prin, "sso", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, buildClientTokenFragmentRedirect(returnOrigin, accessJWT, refreshTok, prin), http.StatusFound)
		return
	}

	prin, vcoderJWT, returnOrigin, err := provider.HandleCallback(r.Context(), state, code)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
		http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
		return
	}
	http.Redirect(w, r, buildClientTokenFragmentRedirect(returnOrigin, vcoderJWT, "", prin), http.StatusFound)
}

func (cp *ControlPlane) serveAuthTokenExchange(w http.ResponseWriter, r *http.Request) {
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
	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, err := extProv.AuthenticateExternalIDToken(r.Context(), req.IDToken)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, localauth.ErrUserDisabled) {
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		accessJWT, refreshTok, expiresAt, err := cp.mintSessionTokens(r.Context(), prin, "token_exchange", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"token":         accessJWT,
			"refresh_token": refreshTok,
			"expires_at":    expiresAt.Unix(),
			"principal":     prin,
		})
		return
	}
	prin, vcoderJWT, err := provider.VerifyExternalIDToken(r.Context(), req.IDToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
		http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]any{
		"token":     vcoderJWT,
		"principal": prin,
	})
}

func (cp *ControlPlane) resolveExternalUserPrincipal(ctx context.Context, extID sso.ExternalIdentity) (tenant.Principal, error) {
	if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
		extID.OrgID = fixed
	}
	if strings.TrimSpace(extID.OrgID) == "" {
		extID.OrgID = cp.defaultLocalOrg()
	}
	local := cp.ensureLocalAuthStore()
	if local == nil {
		return tenant.Principal{
			OrgID:       extID.OrgID,
			UserID:      extID.PreferredUserID,
			Email:       extID.Email,
			DisplayName: extID.DisplayName,
			Department:  extID.Department,
		}, nil
	}
	rec, err := local.ResolveOrProvisionExternalUser(ctx, localauth.ExternalIdentityInput{
		Provider:        extID.Provider,
		Subject:         extID.Subject,
		OrgID:           extID.OrgID,
		PreferredUserID: extID.PreferredUserID,
		Username:        extID.Username,
		DisplayName:     extID.DisplayName,
		Email:           extID.Email,
		Department:      extID.Department,
	})
	if err != nil {
		return tenant.Principal{}, err
	}
	return tenant.Principal{
		OrgID:       rec.OrgID,
		UserID:      rec.UserID,
		Email:       rec.Email,
		DisplayName: rec.DisplayName,
		Department:  rec.Department,
	}, nil
}

func (cp *ControlPlane) serveAuthRefresh(w http.ResponseWriter, r *http.Request) {
	if cp.DisableLocalLogin && cp.activeSSO() == nil {
		writeHTTPErrorJSON(w, http.StatusNotFound, "会话刷新未启用")
		return
	}
	local := cp.ensureLocalAuthStore()
	if local == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "缺少 refresh_token")
		return
	}
	sess, userRec, nextRefresh, err := local.RotateRefreshTokenFor(r.Context(), req.RefreshToken, cp.refreshTokenTTL(), cp.allowsSessionMethod)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		writeHTTPErrorJSON(w, status, err.Error())
		return
	}
	expiresAt := time.Now().Add(cp.accessTokenTTL())
	prin := tenant.Principal{
		OrgID:       userRec.OrgID,
		UserID:      userRec.UserID,
		Email:       userRec.Email,
		DisplayName: userRec.DisplayName,
		Department:  userRec.Department,
		SessionID:   sess.SessionID,
		ExpUnix:     expiresAt.Unix(),
	}
	accessJWT, err := cp.Authn.SignToken(prin)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "签发访问凭证失败")
		return
	}
	writeJSON(w, map[string]any{
		"token":         accessJWT,
		"refresh_token": nextRefresh,
		"expires_at":    expiresAt.Unix(),
		"org_id":        prin.OrgID,
		"user_id":       prin.UserID,
		"is_admin":      cp.isAdminPrincipal(r.Context(), prin),
	})
}

func (cp *ControlPlane) serveAuthLogout(w http.ResponseWriter, r *http.Request) {
	local := cp.ensureLocalAuthStore()
	if local != nil {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.RefreshToken) != "" {
			_ = local.RevokeSessionByRefreshToken(r.Context(), req.RefreshToken)
		}
		if prin, err := cp.authenticateRequest(r); err == nil && prin.SessionID != "" {
			_ = local.RevokeSession(r.Context(), prin.SessionID)
		}
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (cp *ControlPlane) serveAuthLogoutAll(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	var revoked int64
	if local := cp.ensureLocalAuthStore(); local != nil {
		revoked, _ = local.RevokeUserSessions(r.Context(), caller.OrgID, caller.UserID)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.OrgID, caller.UserID)
	}
	writeJSON(w, map[string]any{"ok": true, "revoked_sessions": revoked})
}

func buildClientTokenFragmentRedirect(origin, vcoderJWT, refreshToken string, prin tenant.Principal) string {
	frag := url.Values{}
	frag.Set("vcoder_jwt", vcoderJWT)
	if strings.TrimSpace(refreshToken) != "" {
		frag.Set("vcoder_refresh", refreshToken)
	}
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
	caller, err := cp.authenticateToken(r.Context(), wsToken(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), caller) {
		http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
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
	if local := cp.ensureLocalAuthStore(); local != nil && method != "auth.whoami" && local.IsUserDisabled(ctx, caller) {
		return nil, &protocol.RpcError{Code: CodeForbidden, Message: "账号已被管理员禁用"}
	}
	h, ok := cp.rpcRegistry().lookup(method)
	if !ok {
		return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
	}
	return h(ctx, caller, params)
}

func mapDomainError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, tenant.ErrUnauthorized):
		return &protocol.RpcError{Code: CodeUnauthorized, Message: err.Error()}
	case errors.Is(err, tenant.ErrForbidden):
		return &protocol.RpcError{Code: CodeForbidden, Message: err.Error()}
	case errors.Is(err, tenant.ErrQuotaExceeded), errors.Is(err, bot.ErrBotDailyBudgetExceeded):
		return &protocol.RpcError{Code: CodeQuotaExceeded, Message: err.Error()}
	case errors.Is(err, agent.ErrSessionNotFound), errors.Is(err, agent.ErrActionNotFound), errors.Is(err, agent.ErrTaskNotFound):
		return &protocol.RpcError{Code: CodeNotFound, Message: err.Error()}
	case errors.Is(err, agent.ErrActionDecided), errors.Is(err, devices.ErrChanged):
		return &protocol.RpcError{Code: CodeConflict, Message: err.Error()}
	case ecosystem.IsValidationError(err), localauth.IsValidationError(err):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return &protocol.RpcError{Code: protocol.CodeInternalError, Message: err.Error()}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
