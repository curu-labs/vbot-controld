package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/agent/websearch"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/control/vcoder"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
	"gorm.io/gorm"
)

const (
	CodeUnauthorized  = api.CodeUnauthorized
	CodeForbidden     = api.CodeForbidden
	CodeNotFound      = api.CodeNotFound
	CodeConflict      = api.CodeConflict
	CodeQuotaExceeded = api.CodeQuotaExceeded
)

type autoTidySetting struct {
	enabled bool
	delay   time.Duration
}

// ControlPlane exposes `/ws/runner`, `/ws/client`, `/rpc`, `/internal/runner-rpc`, `/auth/*`, `/healthz`,
// and dynamic Cloud Sandbox VM provisioning.
type ControlPlane struct {
	// Agent runs every employee (docs/design/digital-employee.md).
	Agent   *agent.Runtime
	GDB     *gorm.DB
	Runners *runner.Hub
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
	Sandboxes             *providersvc.Manager
	Bots                  *bot.SQLStore
	Apps                  *ecosystem.AppStore
	Models                *models.Store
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
	autoTidy              atomic.Pointer[autoTidySetting]
	SingleOrgID           string // when set, locks enterprise single-org deployment mode
	DefaultLocalOrg       string
	AccessTokenTTL        time.Duration
	RefreshTokenTTL       time.Duration
	AdminUsers            []string
	AllowedOrigins        []string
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
		vault:        vault.New(""),
	}
	cp.upgrader = websocket.Upgrader{
		CheckOrigin:  func(r *http.Request) bool { return cp.originAllowed(r, r.Header.Get("Origin")) },
		Subprotocols: []string{clientSubprotocol},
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
	cp.Forge = gitforge.NewClient(cp.AllowPrivateEndpoints)
	cp.VCoderCloud = vcoder.NewClient(vcoder.ClientConfig{
		BaseURL:         cp.VCoderCloudURL,
		ServiceToken:    cp.VCoderServiceToken,
		TrustedCoderURL: cp.TrustedCoderURL,
		AllowPrivate:    cp.AllowPrivateEndpoints,
		Authn:           cp.Authn,
	})
	gdb, ok := cp.gormDatabase()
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
			log.Printf("[controld] desktop takeovers: %v", err)
		}
	}
	if apps, err := ecosystem.NewAppStore(gdb, cp.vault, cp.AllowPrivateEndpoints); err == nil {
		apps.SetTrustedCoderURL(cp.TrustedCoderURL)
		apps.SetOnAppConnected(func(ctx context.Context, caller tenant.Principal, slug, _ string) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolAppConnect, slug)
		})
		cp.Apps = apps
	}
	if ms, err := models.NewStore(gdb, cp.vault, cp.AllowPrivateEndpoints); err == nil {
		cp.Models = ms
	}
	if fb, err := channel.NewFeishuBridge(gdb, cp.vault, cp.FeishuHTTPClient); err == nil {
		fb.SetOnScanConnected(func(ctx context.Context, caller tenant.Principal, _ string, paired bool) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuConnect, "")
			if paired {
				cp.autoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuPair, "")
			}
		})
		cp.Feishu = fb
	}
	cp.bindSandboxStore()
	cp.bindOIDCStore()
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

func (cp *ControlPlane) verifySessionActive(ctx context.Context, prin tenant.Principal) error {
	if prin.SessionID == "" || cp.LocalAuth == nil {
		return nil
	}
	active, err := cp.LocalAuth.IsSessionActive(ctx, prin.SessionID, prin.OrgID, prin.UserID)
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
	if cp.LocalAuth != nil && cp.LocalAuth.IsUserDisabled(ctx, prin) {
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
	if cp.LocalAuth != nil {
		sid, rawRefresh, _, serr := cp.LocalAuth.CreateSession(ctx, prin.OrgID, prin.UserID, authMethod, userAgent, cp.refreshTokenTTL())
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

func (cp *ControlPlane) gormDatabase() (*gorm.DB, bool) {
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

func (cp *ControlPlane) bindSandboxStore() {
	if cp.Sandboxes == nil {
		return
	}
	if cp.Agent != nil && cp.Agent.Store() != nil {
		cp.Sandboxes.SetActivityGuard(cp.Agent.Store().HasRunningTaskOnRunner)
	}
	if cp.Sandboxes.HasMetadataStore() {
		return
	}
	if gdb, ok := cp.gormDatabase(); ok {
		if st, err := providerdb.NewFromGORM(context.Background(), gdb); err == nil {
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
	if gdb, ok := cp.gormDatabase(); ok {
		cp.OIDC.AttachStore(gdb)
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
