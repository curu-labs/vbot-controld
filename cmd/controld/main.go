package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/websearch"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	controlhttp "github.com/curu-labs/vbot-controld/control/http"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	clusterredis "github.com/curu-labs/vbot-controld/control/storage/redis"
	"github.com/curu-labs/vbot-controld/control/vault"
	providerclient "github.com/curu-labs/vbot-controld/sandbox-provider/api/http/client"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/telemetry"
)

func main() {
	envFile := flag.String("env-file", "", "Optional .env file path (defaults to ./.env or ../.env when present)")
	addr := flag.String("addr", ":8787", "HTTP/WebSocket listen address")
	pgDSN := flag.String("pg-dsn", "", "PostgreSQL DSN for multi-pod production clusters")
	dbPath := flag.String("db", ":memory:", "SQLite database path when -pg-dsn is unset")
	redisAddr := flag.String("redis-addr", "", "Optional Redis host:port for cross-pod routing & hot streams")
	redisPass := flag.String("redis-pass", "", "Optional Redis password")
	podID := flag.String("pod-id", "", "Unique pod identifier in K8s cluster")
	podPeerURL := flag.String("pod-peer-url", "", "Internal HTTP URL reachable by peer pods")
	jwtSecret := flag.String("jwt-secret", "", "HMAC-SHA256 JWT secret for auth")
	internalSecret := flag.String("internal-secret", "", "Shared secret for /internal/runner-rpc")
	runnerToken := flag.String("runner-token", "", "Static runner token (when jwt-secret is unset)")
	providerKind := flag.String("provider", "anthropic", "LLM provider: anthropic | openai (env VBOT_LLM_PROVIDER)")
	baseURL := flag.String("llm-base-url", "", "LLM gateway base URL")

	// Enterprise Identity & OIDC / IAM flags
	accessTokenTTL := flag.Duration("access-token-ttl", 24*time.Hour, "Access JWT lifetime (env VBOT_ACCESS_TOKEN_TTL)")
	refreshTokenTTL := flag.Duration("refresh-token-ttl", 30*24*time.Hour, "Revocable refresh session lifetime (env VBOT_REFRESH_TOKEN_TTL)")
	oidcIssuer := flag.String("oidc-issuer", "", "Enterprise OIDC Issuer URL")
	oidcClientID := flag.String("oidc-client-id", "", "Enterprise OIDC Client ID")
	oidcClientSecret := flag.String("oidc-client-secret", "", "Enterprise OIDC Client Secret")
	oidcRedirectURL := flag.String("oidc-redirect-url", "", "Enterprise OIDC Redirect Callback URL (auto-derived from request host if unset)")
	oidcProviderName := flag.String("oidc-provider-name", "", "Display name for SSO login button")
	oidcAuthURL := flag.String("oidc-auth-url", "", "Optional explicit OIDC/OAuth2 authorization endpoint")
	oidcTokenURL := flag.String("oidc-token-url", "", "Optional explicit OIDC/OAuth2 token endpoint")
	oidcUserinfoURL := flag.String("oidc-userinfo-url", "", "Optional explicit OIDC/OAuth2 userinfo endpoint")
	oidcJWKSURL := flag.String("oidc-jwks-url", "", "Optional explicit OIDC JWKS endpoint")
	oidcScopes := flag.String("oidc-scopes", "", "Comma- or space-separated OIDC scopes (default: openid,profile,email)")
	oidcTokenAuth := flag.String("oidc-token-auth-method", "", "Token client auth method: auto | basic | post | none")
	oidcTokenBodyFormat := flag.String("oidc-token-body-format", "", "Token endpoint request body format: form | json")
	oidcUserClaim := flag.String("oidc-user-claim", "", "Optional priority claim key for the immutable subject (supports dotted paths e.g. emp_id, data.empNo)")
	oidcDisablePKCE := flag.Bool("oidc-disable-pkce", false, "Disable PKCE code_challenge for legacy OIDC/OAuth2 providers")
	oidcSkipIssuerCheck := flag.Bool("oidc-skip-issuer-check", false, "Skip strict iss claim matching for split-horizon internal/external IdP URLs")
	oidcSkipAudCheck := flag.Bool("oidc-skip-aud-check", false, "Skip strict aud==client_id check for internal IAM ID tokens")
	oidcCACert := flag.String("oidc-ca-cert", "", "Optional PEM CA certificate path for internal enterprise OIDC TLS")
	oidcInsecureTLS := flag.Bool("oidc-insecure-skip-verify", false, "Skip TLS certificate verification for internal OIDC endpoints (dev/testing only)")
	allowedOriginsFlag := flag.String("allowed-origins", "", "Comma-separated allowed return origins for /auth/login redirects")

	// Cloud Sandbox VM Pool flags (controld delegates all sandbox compute to standalone provisionerd)
	sandboxDriverName := flag.String("sandbox-driver", "", "Cloud sandbox VM driver: provisioner | none")
	sandboxRunnerImage := flag.String("sandbox-runner-image", "", "Container image for Cloud VM vbot-runner")
	provisionerURL := flag.String("provisioner-url", "", "HTTP base URL of standalone provisionerd when -sandbox-driver=provisioner")
	provisionerToken := flag.String("provisioner-token", "", "Bearer secret for standalone provisionerd")
	sandboxWSURL := flag.String("sandbox-ws-url", "", "Control plane base WebSocket URL injected into sandbox VMs (e.g. ws://controld:8787)")
	maxTurns := flag.Int("max-turns-per-user", 5, "Active employee loops per user")
	maxUserTPM := flag.Int("max-tpm-per-user", 250000, "Model tokens per user per UTC minute")
	maxGlobalTPM := flag.Int("max-tpm-global", 2500000, "Model tokens across the whole platform per UTC minute")
	sandboxIdleTTL := flag.Duration("sandbox-idle-ttl", 30*time.Minute, "Idle TTL before Cloud Sandbox VMs are reaped")
	sandboxReadyTimeout := flag.Duration("sandbox-ready-timeout", 90*time.Second, "Timeout waiting for a newly created/woken sandbox runner to connect")

	// Trusted Cloud WebSearch flags (Anthropic Messages WebSearch or Brave Search)
	webSearchBackend := flag.String("websearch-backend", "", "WebSearch backend: anthropic | brave (auto-detected from env if unset)")
	webSearchBaseURL := flag.String("websearch-base-url", "", "Anthropic-compatible WebSearch gateway base URL")
	webSearchModel := flag.String("websearch-model", "", "WebSearch orchestration model")
	webSearchMaxResults := flag.Int("websearch-max-results", 0, "Maximum results per WebSearch call")
	vaultMasterKey := flag.String("vault-key", "", "AES-256-GCM master key material for encrypting stored user credentials (required, distinct from -jwt-secret)")
	oidcStateSecret := flag.String("oidc-state-secret", "", "HMAC key for OIDC/OAuth login state (required with OIDC, distinct from -jwt-secret)")
	allowPrivateMCP := flag.Bool("allow-private-mcp", false, "Allow private/internal IPs for self-hosted Gitea/MCP in trusted networks")
	vcoderCloudURL := flag.String("vcoder-cloud-url", "", "VCoder Cloud SWE control-plane URL (e.g. http://vcoder-cloudd.vbot-system.svc.cluster.local:8788)")
	vcoderServiceToken := flag.String("vcoder-service-token", "", "Shared service token between controld and vcoder-cloudd")
	trustedCoderURL := flag.String("coder-url", "", "Trusted cluster K8s Coder base URL (e.g. http://coder.coder.svc.cluster.local)")
	shutdownDrainDelay := flag.Duration("shutdown-drain-delay", 0, "Optional delay after marking /readyz unready before closing HTTP listeners (env VBOT_SHUTDOWN_DRAIN_DELAY)")
	flag.Parse()

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	getenv, loadedEnvPath := service.MakeLayeredGetenv(*envFile)
	applyEnvString := func(flagName string, dst *string, keys ...string) {
		if explicit[flagName] {
			return
		}
		for _, k := range keys {
			if v := strings.TrimSpace(getenv(k)); v != "" {
				*dst = v
				return
			}
		}
	}
	applyEnvBool := func(flagName string, dst *bool, keys ...string) {
		if explicit[flagName] {
			return
		}
		for _, k := range keys {
			v := strings.ToLower(strings.TrimSpace(getenv(k)))
			if v == "1" || v == "true" || v == "yes" {
				*dst = true
				return
			}
		}
	}

	applyEnvDuration := func(flagName string, dst *time.Duration, keys ...string) {
		if explicit[flagName] {
			return
		}
		for _, k := range keys {
			if raw := strings.TrimSpace(getenv(k)); raw != "" {
				if d, err := time.ParseDuration(raw); err == nil {
					*dst = d
					return
				}
			}
		}
	}

	quotaLimit := func(name, key string, dst *int) {
		if raw := strings.TrimSpace(getenv(key)); !explicit[name] && raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				slog.Error("invalid quota env", "key", key, "error", err)
				os.Exit(1)
			}
			*dst = n
		}
		if *dst <= 0 {
			slog.Error("quota flag must be positive", "flag", name)
			os.Exit(1)
		}
	}
	quotaLimit("max-turns-per-user", "VBOT_MAX_TURNS_PER_USER", maxTurns)
	quotaLimit("max-tpm-per-user", "VBOT_MAX_TPM_PER_USER", maxUserTPM)
	quotaLimit("max-tpm-global", "VBOT_MAX_TPM_GLOBAL", maxGlobalTPM)

	applyEnvString("pg-dsn", pgDSN, "VBOT_PG_DSN")
	applyEnvString("db", dbPath, "VBOT_DB_PATH")
	applyEnvString("redis-addr", redisAddr, "VBOT_REDIS_ADDR")
	applyEnvString("redis-pass", redisPass, "VBOT_REDIS_PASS")
	applyEnvString("pod-id", podID, "POD_NAME")
	applyEnvString("pod-peer-url", podPeerURL, "VBOT_POD_PEER_URL")
	applyEnvString("jwt-secret", jwtSecret, "VBOT_JWT_SECRET")
	applyEnvString("oidc-state-secret", oidcStateSecret, "VBOT_OIDC_STATE_SECRET")
	applyEnvString("internal-secret", internalSecret, "VBOT_INTERNAL_SECRET")
	applyEnvString("runner-token", runnerToken, "VBOT_RUNNER_TOKEN")
	applyEnvString("llm-base-url", baseURL, "VBOT_LLM_BASE_URL")
	providerChosen := explicit["provider"] || strings.TrimSpace(getenv("VBOT_LLM_PROVIDER")) != ""
	applyEnvString("provider", providerKind, "VBOT_LLM_PROVIDER")
	applyEnvDuration("access-token-ttl", accessTokenTTL, "VBOT_ACCESS_TOKEN_TTL")
	applyEnvDuration("refresh-token-ttl", refreshTokenTTL, "VBOT_REFRESH_TOKEN_TTL")
	applyEnvString("oidc-issuer", oidcIssuer, "VBOT_OIDC_ISSUER", "OIDC_ISSUER", "OIDC_ISSUER_URL")
	applyEnvString("oidc-client-id", oidcClientID, "VBOT_OIDC_CLIENT_ID", "OIDC_CLIENT_ID")
	applyEnvString("oidc-client-secret", oidcClientSecret, "VBOT_OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET")
	applyEnvString("oidc-redirect-url", oidcRedirectURL, "VBOT_OIDC_REDIRECT_URL", "OIDC_REDIRECT_URL", "OIDC_REDIRECT_URI")
	applyEnvString("oidc-provider-name", oidcProviderName, "VBOT_OIDC_PROVIDER_NAME", "OIDC_PROVIDER_NAME")
	applyEnvString("oidc-auth-url", oidcAuthURL, "VBOT_OIDC_AUTH_URL", "OIDC_AUTH_URL")
	applyEnvString("oidc-token-url", oidcTokenURL, "VBOT_OIDC_TOKEN_URL", "OIDC_TOKEN_URL")
	applyEnvString("oidc-userinfo-url", oidcUserinfoURL, "VBOT_OIDC_USERINFO_URL", "OIDC_USERINFO_URL")
	applyEnvString("oidc-jwks-url", oidcJWKSURL, "VBOT_OIDC_JWKS_URL", "OIDC_JWKS_URL")
	applyEnvString("oidc-scopes", oidcScopes, "VBOT_OIDC_SCOPES", "OIDC_SCOPES")
	applyEnvString("oidc-token-auth-method", oidcTokenAuth, "VBOT_OIDC_TOKEN_AUTH_METHOD", "OIDC_TOKEN_AUTH_METHOD")
	applyEnvString("oidc-token-body-format", oidcTokenBodyFormat, "VBOT_OIDC_TOKEN_BODY_FORMAT", "OIDC_TOKEN_BODY_FORMAT")
	applyEnvString("oidc-user-claim", oidcUserClaim, "VBOT_OIDC_USER_CLAIM", "OIDC_USER_CLAIM")
	applyEnvBool("oidc-disable-pkce", oidcDisablePKCE, "VBOT_OIDC_DISABLE_PKCE", "OIDC_DISABLE_PKCE")
	applyEnvBool("oidc-skip-issuer-check", oidcSkipIssuerCheck, "VBOT_OIDC_SKIP_ISSUER_CHECK", "OIDC_SKIP_ISSUER_CHECK")
	applyEnvBool("oidc-skip-aud-check", oidcSkipAudCheck, "VBOT_OIDC_SKIP_AUD_CHECK", "OIDC_SKIP_AUD_CHECK")
	applyEnvString("oidc-ca-cert", oidcCACert, "VBOT_OIDC_CA_CERT", "OIDC_CA_CERT")
	applyEnvBool("oidc-insecure-skip-verify", oidcInsecureTLS, "VBOT_OIDC_INSECURE_SKIP_VERIFY", "OIDC_INSECURE_SKIP_VERIFY")
	applyEnvString("allowed-origins", allowedOriginsFlag, "VBOT_ALLOWED_ORIGINS")
	applyEnvString("sandbox-driver", sandboxDriverName, "VBOT_SANDBOX_DRIVER")
	applyEnvString("sandbox-runner-image", sandboxRunnerImage, "VBOT_SANDBOX_IMAGE")
	applyEnvString("provisioner-url", provisionerURL, "VBOT_PROVISIONER_URL")
	applyEnvString("provisioner-token", provisionerToken, "VBOT_PROVISIONER_TOKEN")
	applyEnvString("sandbox-ws-url", sandboxWSURL, "VBOT_SANDBOX_WS_URL")
	applyEnvDuration("sandbox-idle-ttl", sandboxIdleTTL, "VBOT_SANDBOX_IDLE_TTL")
	applyEnvDuration("sandbox-ready-timeout", sandboxReadyTimeout, "VBOT_SANDBOX_READY_TIMEOUT")
	applyEnvString("websearch-backend", webSearchBackend, "VBOT_WEBSEARCH_BACKEND")
	applyEnvString("websearch-base-url", webSearchBaseURL, "VBOT_WEBSEARCH_BASE_URL")
	applyEnvString("websearch-model", webSearchModel, "VBOT_WEBSEARCH_MODEL")
	applyEnvString("vault-key", vaultMasterKey, "VBOT_VAULT_KEY")
	applyEnvString("vcoder-cloud-url", vcoderCloudURL, "VBOT_VCODER_CLOUD_URL")
	applyEnvString("vcoder-service-token", vcoderServiceToken, "VBOT_VCODER_SERVICE_TOKEN")
	applyEnvString("coder-url", trustedCoderURL, "VBOT_CODER_URL")
	applyEnvBool("allow-private-mcp", allowPrivateMCP, "VBOT_ALLOW_PRIVATE_MCP")
	applyEnvDuration("shutdown-drain-delay", shutdownDrainDelay, "VBOT_SHUTDOWN_DRAIN_DELAY")

	appCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	telCfg := telemetry.ConfigFromEnv("controld")
	if telCfg.PodID == "" && strings.TrimSpace(*podID) != "" {
		telCfg.PodID = strings.TrimSpace(*podID)
	}
	shutdownTelemetry, err := telemetry.Init(appCtx, telCfg)
	if err != nil {
		slog.Error("init telemetry failed", "error", err)
		os.Exit(1)
	}

	var hotBus cluster.EventBus
	var dir cluster.RunnerDirectory
	if *redisAddr != "" {
		redisPrefix := strings.TrimSpace(getenv("VBOT_REDIS_PREFIX"))
		if redisPrefix == "" {
			redisPrefix = "vbot:"
		}
		rc := clusterredis.NewBackendWithOptions(clusterredis.Options{
			Addr:      *redisAddr,
			Password:  *redisPass,
			KeyPrefix: redisPrefix,
		})
		hotBus = rc
		dir = rc
	} else {
		hotBus = cluster.NewMemoryEventBus(2048)
		dir = cluster.NewMemoryRunnerDirectory()
	}

	dsn := strings.TrimSpace(*pgDSN)
	if dsn == "" {
		dsn = *dbPath
	}
	gdb, rawDB, _, err := controldb.Open(appCtx, controldb.Config{DSN: dsn})
	if err != nil {
		slog.Error("open database failed", "error", err)
		os.Exit(1)
	}
	defer rawDB.Close()

	store, err := agent.NewStore(gdb, hotBus)
	if err != nil {
		slog.Error("init agent store failed", "error", err)
		os.Exit(1)
	}

	llmAuthToken := strings.TrimSpace(getenv("VBOT_AUTH_TOKEN"))
	llmAPIKey := strings.TrimSpace(getenv("VBOT_API_KEY"))
	llmCred := llmAuthToken
	if llmCred == "" {
		llmCred = llmAPIKey
	}
	resolvedBaseURL := strings.TrimSpace(*baseURL)
	if !providerChosen && getenv("OPENAI_API_KEY") != "" && getenv("ANTHROPIC_API_KEY") == "" && getenv("ANTHROPIC_AUTH_TOKEN") == "" {
		*providerKind = "openai"
	}

	var modelProvider llm.Provider
	*providerKind = strings.ToLower(strings.TrimSpace(*providerKind))
	switch *providerKind {
	case "openai":
		apiKey := llmCred
		if apiKey == "" {
			apiKey = strings.TrimSpace(getenv("OPENAI_API_KEY"))
		}
		if resolvedBaseURL == "" {
			resolvedBaseURL = strings.TrimSpace(getenv("OPENAI_BASE_URL"))
		}
		modelProvider = llm.NewOpenAI(resolvedBaseURL, apiKey)
	case "anthropic":
		apiKey := llmCred
		useBearer := llmAuthToken != ""
		if apiKey == "" {
			if tok := strings.TrimSpace(getenv("ANTHROPIC_AUTH_TOKEN")); tok != "" {
				apiKey = tok
				useBearer = true
			} else {
				apiKey = strings.TrimSpace(getenv("ANTHROPIC_API_KEY"))
			}
		}
		if resolvedBaseURL == "" {
			resolvedBaseURL = strings.TrimSpace(getenv("ANTHROPIC_BASE_URL"))
		}
		prov := llm.NewAnthropic(resolvedBaseURL, apiKey)
		prov.BearerAuth = useBearer
		modelProvider = prov
	default:
		slog.Error("unknown LLM provider", "provider", *providerKind, "want", "anthropic or openai")
		os.Exit(1)
	}

	var allowedOrigins []string
	for _, part := range strings.Split(*allowedOriginsFlag, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			allowedOrigins = append(allowedOrigins, trimmed)
		}
	}
	var adminUsers []string
	for _, part := range strings.Split(getenv("VBOT_ADMIN_USERS"), ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			adminUsers = append(adminUsers, trimmed)
		}
	}

	oidcConfigured := *oidcClientID != "" && (*oidcIssuer != "" || (*oidcAuthURL != "" && *oidcTokenURL != ""))
	if err := service.CheckServerSecrets(*jwtSecret, *vaultMasterKey, *oidcStateSecret, oidcConfigured); err != nil {
		slog.Error("invalid server secrets", "error", err)
		os.Exit(1)
	}
	minClientContract := strings.TrimSpace(getenv("VBOT_MIN_CLIENT_CONTRACT"))
	maxClientContract := strings.TrimSpace(getenv("VBOT_MAX_CLIENT_CONTRACT"))
	if err := service.CheckClientContractBounds(minClientContract, maxClientContract); err != nil {
		slog.Error("invalid client contract bounds", "error", err)
		os.Exit(1)
	}
	authn := auth.NewAuthenticator(*jwtSecret)
	var oidcProv *sso.OIDCProvider
	if oidcConfigured {
		var parsedScopes []string
		for _, sc := range strings.FieldsFunc(*oidcScopes, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			if trimmed := strings.TrimSpace(sc); trimmed != "" {
				parsedScopes = append(parsedScopes, trimmed)
			}
		}
		oidcProv = sso.NewOIDCProvider(sso.OIDCConfig{
			ProviderName:       *oidcProviderName,
			IssuerURL:          *oidcIssuer,
			ClientID:           *oidcClientID,
			ClientSecret:       *oidcClientSecret,
			RedirectURL:        *oidcRedirectURL,
			AuthEndpoint:       *oidcAuthURL,
			TokenEndpoint:      *oidcTokenURL,
			UserinfoEndpoint:   *oidcUserinfoURL,
			JWKSURL:            *oidcJWKSURL,
			TokenAuthMethod:    *oidcTokenAuth,
			TokenBodyFormat:    *oidcTokenBodyFormat,
			UserClaim:          *oidcUserClaim,
			Scopes:             parsedScopes,
			AllowedOrigins:     allowedOrigins,
			DisablePKCE:        *oidcDisablePKCE,
			SkipIssuerCheck:    *oidcSkipIssuerCheck,
			SkipAudienceCheck:  *oidcSkipAudCheck,
			CACertPath:         *oidcCACert,
			InsecureSkipVerify: *oidcInsecureTLS,
			StateSecret:        *oidcStateSecret,
		})
		oidcProv.AttachStore(gdb)
	}

	hub := runner.NewClusterHub(*runnerToken, runner.HubOptions{
		PodID:          *podID,
		PodPeerURL:     *podPeerURL,
		Directory:      dir,
		Authenticator:  authn,
		InternalSecret: *internalSecret,
	})

	var sandboxMgr *providersvc.Manager
	wsTarget := strings.TrimRight(strings.TrimSpace(*sandboxWSURL), "/")
	if wsTarget == "" {
		hostAddr := strings.TrimSpace(*addr)
		if strings.HasPrefix(hostAddr, ":") {
			hostAddr = "127.0.0.1" + hostAddr
		}
		wsTarget = "ws://" + hostAddr
	}
	var drv providermodel.Driver
	switch strings.ToLower(strings.TrimSpace(*sandboxDriverName)) {
	case "", "none":
		// Cloud sandboxes disabled.
	case "provisioner", "provisionerd":
		if strings.TrimSpace(*provisionerURL) == "" {
			slog.Error("provisioner driver requires -provisioner-url / VBOT_PROVISIONER_URL")
			os.Exit(1)
		}
		drv = providerclient.New(*provisionerURL, *provisionerToken, nil)
	default:
		slog.Error("unsupported sandbox-driver for controld (use standalone vbot-provisionerd via -sandbox-driver=provisioner)", "driver", *sandboxDriverName)
		os.Exit(1)
	}
	if drv != nil {
		sandboxMgr = providersvc.NewManager(drv, authn, hub, providersvc.ManagerConfig{
			ControlPlaneWSURL:   wsTarget,
			DefaultRunnerImage:  *sandboxRunnerImage,
			IdleTTL:             *sandboxIdleTTL,
			ReadyTimeout:        *sandboxReadyTimeout,
			WaitForRunnerOnline: true,
		})
		metaSt, merr := providerdb.NewFromGORM(appCtx, gdb)
		if merr != nil {
			slog.Error("migrate sandbox metadata store failed", "error", merr)
			os.Exit(1)
		}
		sandboxMgr.AttachMetadataStore(metaSt)
		sandboxMgr.SetActivityGuard(store.HasRunningTaskOnRunner)
		sandboxMgr.StartReaper(appCtx, time.Minute)
		hub.SetDeviceTokenGuard(sandboxMgr.VerifyDeviceToken)
	}

	webSearchMgr := websearch.FromEnv(getenv, websearch.Config{
		Backend:    *webSearchBackend,
		BaseURL:    *webSearchBaseURL,
		Model:      *webSearchModel,
		MaxResults: *webSearchMaxResults,
	})

	catalog, defaultModel := service.LoadPlatformCatalogFromEnv(getenv)
	rt := agent.New(store, nil, hub, agent.Config{Owner: *podID, MaxTurnsPerUser: *maxTurns})
	cp := service.NewAuthenticatedControlPlane(rt, hub, modelProvider, authn)
	cp.WebSearch = webSearchMgr
	cp.Catalog = catalog
	cp.DefaultModel = defaultModel
	cp.CompactModel = strings.TrimSpace(getenv("VBOT_COMPACT_MODEL"))
	cp.MemoryModel = strings.TrimSpace(getenv("VBOT_MEMORY_MODEL"))
	cp.TokenLimits.Global = *maxGlobalTPM
	cp.TokenLimits.PerUser = *maxUserTPM
	cp.OIDC = oidcProv
	cp.MinClientContract = minClientContract
	cp.MaxClientContract = maxClientContract
	cp.AccessTokenTTL = *accessTokenTTL
	cp.RefreshTokenTTL = *refreshTokenTTL
	cp.AdminUsers = adminUsers
	cp.AllowedOrigins = allowedOrigins
	cp.Sandboxes = sandboxMgr
	cp.AllowPrivateEndpoints = *allowPrivateMCP
	cp.RedisEnabled = strings.TrimSpace(*redisAddr) != ""
	cp.ProviderKind = strings.TrimSpace(*providerKind)
	cp.LLMBaseURL = resolvedBaseURL
	cp.OIDCProviderName = strings.TrimSpace(*oidcProviderName)
	cp.VCoderCloudURL = strings.TrimSpace(*vcoderCloudURL)
	cp.VCoderServiceToken = strings.TrimSpace(*vcoderServiceToken)
	cp.TrustedCoderURL = strings.TrimSpace(*trustedCoderURL)
	cp.GitHubDeviceClientID = strings.TrimSpace(getenv("VBOT_GITHUB_OAUTH_CLIENT_ID"))
	cp.SetVault(vault.New(strings.TrimSpace(*vaultMasterKey)))
	if err := cp.LoadPlatformSettings(appCtx); err != nil {
		slog.Warn("load platform settings failed", "error", err)
	}
	if created, berr := cp.EnsureInitialAdmin(appCtx); berr != nil {
		slog.Error("ensure initial admin failed", "error", berr)
		os.Exit(1)
	} else if created {
		slog.Warn("created built-in initial admin account; change its password after first login", "username", localauth.InitialAdminUsername)
	}
	if err := cp.ConfigureVCoderWebhook(getenv("VBOT_VCODER_WEBHOOK_URL"), getenv("VBOT_VCODER_WEBHOOK_SECRET")); err != nil {
		slog.Error("configure vcoder webhook failed", "error", err)
		os.Exit(1)
	}
	// hub 仓库、分支、间隔都在管理后台配置（docs/design/hub-remote-sync.md）。
	cp.StartHubSync(appCtx)
	cp.StartScheduler(appCtx, 15*time.Second)
	cp.StartAuthCleanup(appCtx, time.Hour)

	if *pgDSN == "" && *dbPath == ":memory:" {
		slog.Warn("using ephemeral in-memory SQLite; pass -db ./data/vbot.sqlite to persist state")
	}
	if loadedEnvPath != "" {
		slog.Info("loaded env defaults", "path", loadedEnvPath)
	}
	slog.Info("controld listening",
		"addr", *addr,
		"provider", *providerKind,
		"pg", *pgDSN != "",
		"redis", *redisAddr != "",
		"auth", authn.Enabled(),
		"oidc", oidcProv != nil && oidcProv.Enabled(),
		"websearch", webSearchMgr.Enabled(),
		"sandbox", *sandboxDriverName,
	)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           controlhttp.NewServer(cp).Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-appCtx.Done()
		slog.Info("controld received shutdown signal; marking not ready")
		cp.SetDraining(true)
		if *shutdownDrainDelay > 0 {
			slog.Info("waiting for shutdown drain delay", "delay", shutdownDrainDelay.String())
			time.Sleep(*shutdownDrainDelay)
		}
		cp.CloseStreams()
		shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			slog.Warn("http server graceful shutdown incomplete", "error", err)
		}
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("controld server exited", "error", err)
		os.Exit(1)
	}
	rtShutCtx, rtShutCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer rtShutCancel()
	if err := rt.Shutdown(rtShutCtx); err != nil {
		slog.Warn("agent runtime shutdown incomplete", "error", err)
	}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	_ = shutdownTelemetry(flushCtx)
	slog.Info("controld shutdown complete")
}
