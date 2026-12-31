package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/curu-labs/vbot-controld/control/vault"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"gorm.io/gorm"
)

type autoTidySetting struct {
	enabled bool
	delay   time.Duration
}

// ControlPlane exposes `/api/v1/*` (HTTP REST + SSE), `/ws/runner`, `/internal/runner-rpc`,
// `/auth/*`, `/webhooks/*`, `/healthz`, and dynamic Cloud Sandbox VM provisioning.
type ControlPlane struct {
	// Agent runs every employee (docs/design/digital-employee.md).
	Agent   *agent.Runtime
	GDB     *gorm.DB
	Runners *runner.Hub
	// Provider is the platform model provider for users without their own.
	Provider    llm.Provider
	TokenLimits quota.Limits
	Authn       *auth.Authenticator
	// VerifyBearer replaces Authn's token check; only tests set it.
	VerifyBearer                      func(token string) (auth.Principal, error)
	Catalog                           *llm.ModelCatalog
	DefaultModel                      string
	CompactModel                      string
	MemoryModel                       string
	OIDC                              *sso.OIDCProvider
	SSO                               sso.SSOProvider
	Sandboxes                         *providersvc.Manager
	Bots                              *bot.SQLStore
	Apps                              *ecosystem.AppStore
	Models                            *models.Store
	LocalAuth                         *localauth.Store
	Channels                          *channel.Gateway
	RemoteTasks                       *remotetask.Store
	Takeovers                         *devices.Coordinator
	DefaultRemoteTaskURL              string
	DefaultRemoteTaskToken            string
	DefaultRemoteTaskTokenHeader      string
	DefaultRemoteTaskWorkspacesPath   string
	DefaultRemoteTaskWebhookSigHeader string
	defaultRemoteWebhookURL           string
	defaultRemoteWebhookSecret        string
	TrustedInternalURLs               []string
	HubTransport                      http.RoundTripper // vbot-hub 下载用；nil 时克隆 http.DefaultTransport，测试注入假 GitHub
	hubCheck                          hubCheckState
	ChannelHTTPClient                 *http.Client
	BrowserExecutor                   func(ctx context.Context, runnerID, op string, rawArgs json.RawMessage) (string, error)
	RunnerExec                        RunnerToolExecutor
	AllowPrivateEndpoints             bool
	EnableAutoOnboarding              bool
	vault                             *vault.Vault
	autoTidy                          atomic.Pointer[autoTidySetting]
	AccessTokenTTL                    time.Duration
	RefreshTokenTTL                   time.Duration
	AdminUsers                        []string
	AllowedOrigins                    []string

	// MinClientContract is the lowest client contract version accepted (env VBOT_MIN_CLIENT_CONTRACT);
	// empty means the HTTP layer default. MaxClientContract is an emergency cap used while the
	// server is rolled back (env VBOT_MAX_CLIENT_CONTRACT); empty means no upper bound.
	MinClientContract string
	MaxClientContract string

	// Read-only runtime metadata populated at startup for admin status/settings views.
	StartedAtMs      int64
	RedisEnabled     bool
	ProviderKind     string
	LLMBaseURL       string
	OIDCProviderName string
	DevSSO           bool
	WebHosted        bool

	settingsMu sync.RWMutex

	draining           atomic.Bool
	drainStreamsMu     sync.Mutex
	drainStreamsCh     chan struct{}
	drainStreamsClosed bool
}

// NewAuthenticatedControlPlane wires the control plane as the runtime's host.
// Without an authenticator (or with one lacking a secret) every client request
// is refused.
func NewAuthenticatedControlPlane(rt *agent.Runtime, runners *runner.Hub, provider llm.Provider, authn *auth.Authenticator) *ControlPlane {
	if authn == nil {
		authn = auth.NewAuthenticator("")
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
		vault:        vault.New(""),
		StartedAtMs:  time.Now().UnixMilli(),
	}
	if rt != nil {
		rt.SetHost(cp)
		cp.GDB = rt.Store().GORM()
		if runners != nil {
			runners.SetDesktopRegistration(devices.Registry{GDB: cp.GDB}.Register)
			runners.SetCloudOnline(rt.CloudOnline)
			runners.SetPrincipalGuard(cp.verifyActiveUserPrincipal)
		}
	}
	cp.initSubsystems()
	return cp
}

func (cp *ControlPlane) initSubsystems() {
	if cp.vault == nil {
		cp.vault = vault.New("")
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return
	}
	if cp.Bots == nil {
		if st, err := bot.NewSQLStore(gdb); err == nil {
			cp.Bots = st
		}
	}
	if cp.LocalAuth == nil {
		if st, err := localauth.NewStore(gdb); err == nil {
			cp.LocalAuth = st
		}
	}
	if cp.Takeovers == nil && cp.Agent != nil {
		if tk, err := devices.NewCoordinator(gdb, devices.DefaultIdleTimeout); err == nil {
			cp.Takeovers = tk
		} else {
			slog.Error("desktop takeovers init failed", "error", err)
		}
	}
	if apps, err := ecosystem.NewAppStore(gdb, cp.vault, cp.AllowPrivateEndpoints); err == nil {
		apps.SetTrustedInternalURLs(cp.TrustedInternalURLs...)
		apps.SetOnAppConnected(func(ctx context.Context, caller auth.Principal, slug, _ string) {
			cp.AutoResolvePendingToolGate(ctx, caller, office.ToolAppConnect, slug)
		})
		cp.Apps = apps
	}
	if ms, err := models.NewStore(gdb, cp.vault, cp.AllowPrivateEndpoints); err == nil {
		cp.Models = ms
	}
	if gw, err := channel.NewGateway(gdb, cp.vault, cp.ChannelHTTPClient); err == nil {
		gw.SetOnConfigured(func(ctx context.Context, caller auth.Principal, channelID string, configured bool, externalUserID string) {
			if configured {
				cp.AutoResolvePendingToolGate(ctx, caller, office.ToolChannelConnect, "")
				cp.AutoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuConnect, "")
			}
			if externalUserID != "" {
				cp.AutoResolvePendingToolGate(ctx, caller, office.ToolChannelPair, "")
				cp.AutoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuPair, "")
			}
		})
		cp.Channels = gw
	}
	if rtStore, err := remotetask.NewStore(gdb, cp.vault, cp.Authn, cp.AllowPrivateEndpoints); err == nil {
		cp.RemoteTasks = rtStore
		cp.syncRemoteTaskFallback()
	}
	cp.BindSandboxStore()
	cp.BindOIDCStore()
}

// SetVault seals the pre-derived AES-256-GCM credential vault onto the ControlPlane
// and refreshes vault-backed stores so raw master key strings never sit exposed on exported struct fields.
func (cp *ControlPlane) SetVault(v *vault.Vault) {
	if v == nil {
		v = vault.New("")
	}
	cp.vault = v
	cp.initSubsystems()
}

// SetDraining toggles pod readiness for graceful shutdown (/readyz returns 503 when draining).
func (cp *ControlPlane) SetDraining(draining bool) {
	cp.draining.Store(draining)
}

// ReadyStatus checks whether this control-plane instance is ready to accept traffic.
func (cp *ControlPlane) ReadyStatus(ctx context.Context) (bool, string) {
	if cp.draining.Load() {
		return false, "draining"
	}
	if gdb, ok := cp.GORMDatabase(); ok {
		if sqlDB, err := gdb.DB(); err == nil {
			if err := sqlDB.PingContext(ctx); err != nil {
				return false, "database_unavailable"
			}
		}
	}
	return true, "ok"
}

// StreamShutdownCh returns a channel closed when the server begins terminating
// long-lived HTTP streams (such as SSE) during graceful shutdown.
func (cp *ControlPlane) StreamShutdownCh() <-chan struct{} {
	cp.drainStreamsMu.Lock()
	defer cp.drainStreamsMu.Unlock()
	if cp.drainStreamsCh == nil {
		cp.drainStreamsCh = make(chan struct{})
		if cp.drainStreamsClosed {
			close(cp.drainStreamsCh)
		}
	}
	return cp.drainStreamsCh
}

// CloseStreams signals long-lived HTTP streams (e.g. SSE) to close cleanly so
// clients reconnect to a healthy peer pod using Last-Event-ID.
func (cp *ControlPlane) CloseStreams() {
	cp.drainStreamsMu.Lock()
	defer cp.drainStreamsMu.Unlock()
	if cp.drainStreamsClosed {
		return
	}
	cp.drainStreamsClosed = true
	if cp.drainStreamsCh != nil {
		close(cp.drainStreamsCh)
	}
}

// AuthenticateRequest authenticates a client request by its Authorization
// header. Tokens are never accepted in the URL.
func (cp *ControlPlane) AuthenticateRequest(r *http.Request) (auth.Principal, error) {
	return cp.AuthenticateToken(r.Context(), r.Header.Get("Authorization"))
}

func (cp *ControlPlane) AuthenticateToken(ctx context.Context, token string) (auth.Principal, error) {
	verify := cp.VerifyBearer
	if verify == nil {
		if cp.Authn == nil {
			return auth.Principal{}, auth.ErrUnauthorized
		}
		verify = cp.Authn.VerifyBearer
	}
	prin, err := verify(token)
	if err != nil {
		return auth.Principal{}, err
	}
	if prin.RunnerID != "" {
		return auth.Principal{}, fmt.Errorf("%w: runner device token is not permitted on client endpoints", auth.ErrForbidden)
	}
	if err := cp.verifySessionActive(ctx, prin); err != nil {
		return auth.Principal{}, err
	}
	return prin, nil
}

func (cp *ControlPlane) verifySessionActive(ctx context.Context, prin auth.Principal) error {
	if prin.SessionID == "" || cp.LocalAuth == nil {
		return nil
	}
	active, err := cp.LocalAuth.IsSessionActive(ctx, prin.SessionID, prin.UserID)
	if err != nil {
		return fmt.Errorf("%w: %v", auth.ErrUnauthorized, err)
	}
	if !active {
		return fmt.Errorf("%w: %s", auth.ErrUnauthorized, localauth.ErrSessionRevoked.Error())
	}
	return nil
}

func (cp *ControlPlane) verifyActiveUserPrincipal(ctx context.Context, prin auth.Principal) error {
	if err := cp.verifySessionActive(ctx, prin); err != nil {
		return err
	}
	if cp.LocalAuth != nil && cp.LocalAuth.IsUserDisabled(ctx, prin) {
		return fmt.Errorf("%w: %s", auth.ErrForbidden, localauth.ErrUserDisabled.Error())
	}
	return nil
}

func (cp *ControlPlane) AccessTokenTTLOrDefault() time.Duration {
	if cp.AccessTokenTTL > 0 {
		return cp.AccessTokenTTL
	}
	return localauth.DefaultAccessTokenTTL
}

func (cp *ControlPlane) RefreshTokenTTLOrDefault() time.Duration {
	if cp.RefreshTokenTTL > 0 {
		return cp.RefreshTokenTTL
	}
	return localauth.DefaultRefreshTokenTTL
}

// StartAuthCleanup runs a low-frequency background purge of expired OIDC states and sessions.
// It replaces per-request deletes so that login latency does not depend on table size.
func (cp *ControlPlane) StartAuthCleanup(ctx context.Context, interval time.Duration) {
	if cp.LocalAuth == nil || interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if err := cp.LocalAuth.PurgeExpiredAuth(ctx, now.UnixMilli()); err != nil {
					slog.WarnContext(ctx, "auth cleanup failed", "error", err)
				}
			}
		}
	}()
}

func (cp *ControlPlane) MintSessionTokens(ctx context.Context, prin auth.Principal, authMethod, userAgent, clientIP string) (accessJWT, refreshToken string, expiresAt time.Time, err error) {
	expiresAt = time.Now().Add(cp.AccessTokenTTLOrDefault())
	prin.ExpUnix = expiresAt.Unix()
	if cp.LocalAuth != nil {
		sid, rawRefresh, _, serr := cp.LocalAuth.CreateSession(ctx, prin.UserID, authMethod, userAgent, clientIP, cp.RefreshTokenTTLOrDefault())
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

// AttachGORM binds a pre-migrated *gorm.DB shared across all control-plane stores.
func (cp *ControlPlane) AttachGORM(gdb *gorm.DB) {
	cp.GDB = gdb
	cp.Bots = nil
	cp.LocalAuth = nil
	cp.Takeovers = nil
	cp.initSubsystems()
}

func (cp *ControlPlane) GORMDatabase() (*gorm.DB, bool) {
	if cp.GDB != nil {
		return cp.GDB, true
	}
	if cp.Agent != nil && cp.Agent.Store() != nil {
		if gdb := cp.Agent.Store().GORM(); gdb != nil {
			return gdb, true
		}
	}
	return nil, false
}

func (cp *ControlPlane) BindSandboxStore() {
	if cp.Sandboxes == nil {
		return
	}
	if cp.Agent != nil && cp.Agent.Store() != nil {
		cp.Sandboxes.SetActivityGuard(cp.Agent.Store().HasRunningTaskOnRunner)
	}
	if cp.Sandboxes.HasMetadataStore() {
		return
	}
	if gdb, ok := cp.GORMDatabase(); ok {
		if st, err := providerdb.NewFromGORM(context.Background(), gdb); err == nil {
			cp.Sandboxes.AttachMetadataStore(st)
		}
	}
}

func (cp *ControlPlane) AuthorizeRunner(ctx context.Context, caller auth.Principal, runnerID string) error {
	if runnerID == "" {
		return nil
	}
	cp.BindSandboxStore()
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

func (cp *ControlPlane) BindOIDCStore() {
	if cp.OIDC == nil {
		return
	}
	if gdb, ok := cp.GORMDatabase(); ok {
		cp.OIDC.AttachStore(gdb)
	}
}

func (cp *ControlPlane) ActiveSSO() sso.SSOProvider {
	cp.BindOIDCStore()
	if cp.SSO != nil && cp.SSO.Enabled() {
		return cp.SSO
	}
	if cp.OIDC != nil && cp.OIDC.Enabled() {
		return cp.OIDC
	}
	return nil
}
