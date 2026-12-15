package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/websearch"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/managedmcp/stdio"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	sessionpg "github.com/curu-labs/vbot-controld/control/storage/postgres"
	clusterredis "github.com/curu-labs/vbot-controld/control/storage/redis"
	sessionsqlite "github.com/curu-labs/vbot-controld/control/storage/sqlite"
	"github.com/curu-labs/vbot-controld/control/transport"
	"github.com/curu-labs/vbot-controld/control/vault"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/sandbox-provider/docker"
	"github.com/curu-labs/vbot-controld/sandbox-provider/kubernetes"
	"github.com/curu-labs/vbot-controld/sandbox-provider/local"
	"github.com/curu-labs/vbot-controld/tenant"
)

func main() {
	// The child never loads .env, opens a database or starts the control plane.
	if len(os.Args) == 2 && os.Args[1] == stdio.WorkerArg {
		if stdio.Worker() != nil {
			os.Exit(1)
		}
		return
	}
	envFile := flag.String("env-file", "", "Optional .env file path (defaults to ./.env or ../.env when present)")
	addr := flag.String("addr", ":8787", "HTTP/WebSocket listen address")
	pgDSN := flag.String("pg-dsn", "", "PostgreSQL DSN for multi-pod production clusters")
	dbPath := flag.String("db", ":memory:", "SQLite database path when -pg-dsn is unset")
	redisAddr := flag.String("redis-addr", "", "Optional Redis host:port for cross-pod routing & hot streams")
	redisPass := flag.String("redis-pass", "", "Optional Redis password")
	podID := flag.String("pod-id", "", "Unique pod identifier in K8s cluster")
	podPeerURL := flag.String("pod-peer-url", "", "Internal HTTP URL reachable by peer pods")
	jwtSecret := flag.String("jwt-secret", "", "HMAC-SHA256 JWT secret for multi-tenant auth")
	internalSecret := flag.String("internal-secret", "", "Shared secret for /internal/runner-rpc")
	runnerToken := flag.String("runner-token", "", "Static runner token (when jwt-secret is unset)")
	providerKind := flag.String("provider", "anthropic", "LLM provider: anthropic | openai (env VBOT_LLM_PROVIDER)")
	baseURL := flag.String("llm-base-url", "", "LLM gateway base URL")
	webDist := flag.String("web-dist", "", "Optional Web Bot static dist directory to serve at /")

	// Enterprise Single-Org Identity & OIDC / IAM flags
	enterpriseOrgID := flag.String("org-id", "", "Fixed single-enterprise organization ID for private deployment (env VBOT_ORG_ID, default: default)")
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
	oidcDefaultOrg := flag.String("oidc-default-org", "", "Legacy alias for -org-id in single-enterprise deployments")
	oidcUserClaim := flag.String("oidc-user-claim", "", "Optional priority claim key for UserID (supports dotted paths e.g. emp_id, data.empNo)")
	oidcOrgClaim := flag.String("oidc-org-claim", "", "Legacy org claim key (stored as department attribute in single-enterprise mode)")
	oidcDeptClaim := flag.String("oidc-dept-claim", "", "Optional priority claim key for user department attribute (e.g. dept_id, department)")
	oidcDisablePKCE := flag.Bool("oidc-disable-pkce", false, "Disable PKCE code_challenge for legacy OIDC/OAuth2 providers")
	oidcSkipIssuerCheck := flag.Bool("oidc-skip-issuer-check", false, "Skip strict iss claim matching for split-horizon internal/external IdP URLs")
	oidcSkipAudCheck := flag.Bool("oidc-skip-aud-check", false, "Skip strict aud==client_id check for internal IAM ID tokens")
	oidcCACert := flag.String("oidc-ca-cert", "", "Optional PEM CA certificate path for internal enterprise OIDC TLS")
	oidcInsecureTLS := flag.Bool("oidc-insecure-skip-verify", false, "Skip TLS certificate verification for internal OIDC endpoints (dev/testing only)")
	allowedOriginsFlag := flag.String("allowed-origins", "", "Comma-separated allowed return origins for /auth/login redirects")
	devSSO := flag.Bool("dev-sso", false, "Enable local developer SSO login redirect (/auth/login)")
	disableLocalLogin := flag.Bool("disable-local-login", false, "Disable local password and developer logins, allowing configured enterprise SSO only (VBOT_DISABLE_LOCAL_LOGIN)")
	adminUsername := flag.String("admin-username", "", "Bootstrap local admin username (ADMIN_USERNAME)")
	adminPassword := flag.String("admin-password", "", "Bootstrap local admin password (ADMIN_PASSWORD)")

	// Cloud Sandbox VM Pool flags
	sandboxDriverName := flag.String("sandbox-driver", "", "Cloud sandbox VM driver: local | provisioner | k8s | none")
	sandboxK8sNS := flag.String("sandbox-k8s-ns", "", "Kubernetes namespace for sandbox runner Pods")
	sandboxRuntimeClass := flag.String("sandbox-runtime-class", "", "K8s RuntimeClassName (e.g. kata | gvisor)")
	sandboxStorageClass := flag.String("sandbox-storage-class", "", "Kubernetes StorageClass for new workspace PVCs (empty uses the cluster default)")
	sandboxReadyTimeout := flag.Duration("sandbox-ready-timeout", 3*time.Minute, "Kubernetes runner registration timeout including image pull and PVC binding")
	sandboxRunnerImage := flag.String("sandbox-runner-image", "", "Container image for Cloud VM vbot-runner")
	sandboxRunnerBin := flag.String("sandbox-runner-bin", "", "Local vbot-runner binary path when -sandbox-driver=local")
	provisionerURL := flag.String("provisioner-url", "", "HTTP base URL of standalone provisionerd when -sandbox-driver=provisioner")
	provisionerToken := flag.String("provisioner-token", "", "Bearer secret for standalone provisionerd")
	sandboxWSURL := flag.String("sandbox-ws-url", "", "Control plane /ws/runner URL injected into sandbox VMs")
	maxTurns := flag.Int("max-turns-per-user", 5, "Active employee loops per user")
	disableMCPSearch := flag.Bool("disable-mcp-search", false, "Disable public MCP and OpenAPI discovery")
	disableMCPBuild := flag.Bool("disable-mcp-build", false, "Disable authoring managed MCP programs")
	disableMCPDeploy := flag.Bool("disable-mcp-deploy", false, "Disable deploying managed MCP versions")
	disableMCPRun := flag.Bool("disable-mcp-run", false, "Disable mounting and invoking managed MCP versions")
	disableComponents := flag.Bool("disable-components", false, "Disable employee-created data components")
	maxUserTPM := flag.Int("max-tpm-per-user", 250000, "Model tokens per user per UTC minute")
	maxOrgTPM := flag.Int("max-tpm-per-org", 2500000, "Model tokens per organization per UTC minute")
	maxSandboxesPerUser := flag.Int("max-sandboxes-per-user", 3, "Maximum concurrent Cloud Sandbox VMs per user")
	sandboxIdleTTL := flag.Duration("sandbox-idle-ttl", 30*time.Minute, "Idle TTL before Cloud Sandbox VMs are reaped")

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
	hubDir := flag.String("hub-dir", "", "Optional external vbot-hub root directory containing bots/, skills/, mcp/ (hot-reloaded at runtime)")
	hubMCPDir := flag.String("hub-mcp-dir", "", "Optional legacy directory override for declarative MCP/app JSON definitions")
	hubSyncInterval := flag.Duration("hub-sync-interval", 30*time.Second, "Hot-reload polling interval for external vbot-hub directory changes (0 to disable polling)")
	flag.Parse()

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	getenv, loadedEnvPath := makeLayeredGetenv(*envFile)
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
				log.Fatalf("%s must be a positive integer", key)
			}
			*dst = n
		}
		if *dst <= 0 {
			log.Fatalf("-%s must be positive", name)
		}
	}
	quotaLimit("max-turns-per-user", "VBOT_MAX_TURNS_PER_USER", maxTurns)
	quotaLimit("max-tpm-per-user", "VBOT_MAX_TPM_PER_USER", maxUserTPM)
	quotaLimit("max-tpm-per-org", "VBOT_MAX_TPM_PER_ORG", maxOrgTPM)

	applyEnvString("pg-dsn", pgDSN, "VBOT_PG_DSN", "VCODER_PG_DSN")
	applyEnvString("db", dbPath, "VBOT_DB_PATH", "VCODER_DB_PATH")
	applyEnvString("redis-addr", redisAddr, "VBOT_REDIS_ADDR", "VCODER_REDIS_ADDR")
	applyEnvString("redis-pass", redisPass, "VBOT_REDIS_PASS", "VCODER_REDIS_PASS")
	applyEnvString("pod-id", podID, "POD_NAME")
	applyEnvString("pod-peer-url", podPeerURL, "VBOT_POD_PEER_URL", "VCODER_POD_PEER_URL")
	applyEnvString("jwt-secret", jwtSecret, "VBOT_JWT_SECRET", "VCODER_JWT_SECRET")
	applyEnvString("oidc-state-secret", oidcStateSecret, "VBOT_OIDC_STATE_SECRET")
	applyEnvString("internal-secret", internalSecret, "VBOT_INTERNAL_SECRET", "VCODER_INTERNAL_SECRET")
	applyEnvString("runner-token", runnerToken, "VBOT_RUNNER_TOKEN", "VCODER_RUNNER_TOKEN")
	applyEnvString("llm-base-url", baseURL, "VBOT_LLM_BASE_URL", "VCODER_LLM_BASE_URL")
	providerChosen := explicit["provider"] || strings.TrimSpace(getenv("VBOT_LLM_PROVIDER")) != ""
	applyEnvString("provider", providerKind, "VBOT_LLM_PROVIDER")
	applyEnvString("web-dist", webDist, "VBOT_WEB_DIST", "VCODER_WEB_DIST")
	applyEnvString("org-id", enterpriseOrgID, "VBOT_ORG_ID", "VBOT_OIDC_DEFAULT_ORG", "VCODER_OIDC_DEFAULT_ORG", "OIDC_DEFAULT_ORG")
	applyEnvDuration("access-token-ttl", accessTokenTTL, "VBOT_ACCESS_TOKEN_TTL")
	applyEnvDuration("refresh-token-ttl", refreshTokenTTL, "VBOT_REFRESH_TOKEN_TTL")
	applyEnvString("oidc-issuer", oidcIssuer, "VBOT_OIDC_ISSUER", "VCODER_OIDC_ISSUER", "OIDC_ISSUER", "OIDC_ISSUER_URL")
	applyEnvString("oidc-client-id", oidcClientID, "VBOT_OIDC_CLIENT_ID", "VCODER_OIDC_CLIENT_ID", "OIDC_CLIENT_ID")
	applyEnvString("oidc-client-secret", oidcClientSecret, "VBOT_OIDC_CLIENT_SECRET", "VCODER_OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET")
	applyEnvString("oidc-redirect-url", oidcRedirectURL, "VBOT_OIDC_REDIRECT_URL", "VCODER_OIDC_REDIRECT_URL", "OIDC_REDIRECT_URL", "OIDC_REDIRECT_URI")
	applyEnvString("oidc-provider-name", oidcProviderName, "VBOT_OIDC_PROVIDER_NAME", "VCODER_OIDC_PROVIDER_NAME", "OIDC_PROVIDER_NAME")
	applyEnvString("oidc-auth-url", oidcAuthURL, "VBOT_OIDC_AUTH_URL", "VCODER_OIDC_AUTH_URL", "OIDC_AUTH_URL")
	applyEnvString("oidc-token-url", oidcTokenURL, "VBOT_OIDC_TOKEN_URL", "VCODER_OIDC_TOKEN_URL", "OIDC_TOKEN_URL")
	applyEnvString("oidc-userinfo-url", oidcUserinfoURL, "VBOT_OIDC_USERINFO_URL", "VCODER_OIDC_USERINFO_URL", "OIDC_USERINFO_URL")
	applyEnvString("oidc-jwks-url", oidcJWKSURL, "VBOT_OIDC_JWKS_URL", "VCODER_OIDC_JWKS_URL", "OIDC_JWKS_URL")
	applyEnvString("oidc-scopes", oidcScopes, "VBOT_OIDC_SCOPES", "VCODER_OIDC_SCOPES", "OIDC_SCOPES")
	applyEnvString("oidc-token-auth-method", oidcTokenAuth, "VBOT_OIDC_TOKEN_AUTH_METHOD", "VCODER_OIDC_TOKEN_AUTH_METHOD", "OIDC_TOKEN_AUTH_METHOD")
	applyEnvString("oidc-token-body-format", oidcTokenBodyFormat, "VBOT_OIDC_TOKEN_BODY_FORMAT", "VCODER_OIDC_TOKEN_BODY_FORMAT", "OIDC_TOKEN_BODY_FORMAT")
	applyEnvString("oidc-default-org", oidcDefaultOrg, "VBOT_OIDC_DEFAULT_ORG", "VCODER_OIDC_DEFAULT_ORG", "OIDC_DEFAULT_ORG")
	applyEnvString("oidc-user-claim", oidcUserClaim, "VBOT_OIDC_USER_CLAIM", "VCODER_OIDC_USER_CLAIM", "OIDC_USER_CLAIM")
	applyEnvString("oidc-org-claim", oidcOrgClaim, "VBOT_OIDC_ORG_CLAIM", "VCODER_OIDC_ORG_CLAIM", "OIDC_ORG_CLAIM")
	applyEnvString("oidc-dept-claim", oidcDeptClaim, "VBOT_OIDC_DEPT_CLAIM", "VCODER_OIDC_DEPT_CLAIM", "OIDC_DEPT_CLAIM")
	applyEnvBool("oidc-disable-pkce", oidcDisablePKCE, "VBOT_OIDC_DISABLE_PKCE", "VCODER_OIDC_DISABLE_PKCE", "OIDC_DISABLE_PKCE")
	applyEnvBool("oidc-skip-issuer-check", oidcSkipIssuerCheck, "VBOT_OIDC_SKIP_ISSUER_CHECK", "VCODER_OIDC_SKIP_ISSUER_CHECK", "OIDC_SKIP_ISSUER_CHECK")
	applyEnvBool("oidc-skip-aud-check", oidcSkipAudCheck, "VBOT_OIDC_SKIP_AUD_CHECK", "VCODER_OIDC_SKIP_AUD_CHECK", "OIDC_SKIP_AUD_CHECK")
	applyEnvString("oidc-ca-cert", oidcCACert, "VBOT_OIDC_CA_CERT", "VCODER_OIDC_CA_CERT", "OIDC_CA_CERT")
	applyEnvBool("oidc-insecure-skip-verify", oidcInsecureTLS, "VBOT_OIDC_INSECURE_SKIP_VERIFY", "VCODER_OIDC_INSECURE_SKIP_VERIFY", "OIDC_INSECURE_SKIP_VERIFY")
	applyEnvString("allowed-origins", allowedOriginsFlag, "VBOT_ALLOWED_ORIGINS", "VCODER_ALLOWED_ORIGINS")
	applyEnvBool("dev-sso", devSSO, "VBOT_DEV_SSO", "VCODER_DEV_SSO")
	applyEnvBool("disable-local-login", disableLocalLogin, "VBOT_DISABLE_LOCAL_LOGIN")
	if *disableLocalLogin && *devSSO {
		log.Print("[controld] developer login suppressed by -disable-local-login")
		*devSSO = false
	}
	if *devSSO {
		if !devSSOBuilt {
			log.Fatalf("[controld] -dev-sso / VBOT_DEV_SSO needs a build with `-tags devsso`: it signs a JWT for any org/user without authentication")
		}
		log.Printf("[controld] WARNING: dev SSO is on — /auth/login issues a token for any org/user; never expose this server")
	}
	applyEnvString("admin-username", adminUsername, "ADMIN_USERNAME", "VBOT_ADMIN_USERNAME")
	applyEnvString("admin-password", adminPassword, "ADMIN_PASSWORD", "VBOT_ADMIN_PASSWORD")
	applyEnvString("sandbox-driver", sandboxDriverName, "VBOT_SANDBOX_DRIVER", "VCODER_SANDBOX_DRIVER")
	applyEnvString("sandbox-k8s-ns", sandboxK8sNS, "VBOT_SANDBOX_K8S_NS", "VCODER_SANDBOX_K8S_NS")
	applyEnvString("sandbox-runtime-class", sandboxRuntimeClass, "VBOT_SANDBOX_RUNTIME_CLASS", "VCODER_SANDBOX_RUNTIME_CLASS")
	applyEnvString("sandbox-storage-class", sandboxStorageClass, "VBOT_SANDBOX_STORAGE_CLASS")
	applyEnvDuration("sandbox-ready-timeout", sandboxReadyTimeout, "VBOT_SANDBOX_READY_TIMEOUT")
	applyEnvString("sandbox-runner-image", sandboxRunnerImage, "VBOT_SANDBOX_IMAGE", "VCODER_SANDBOX_IMAGE")
	applyEnvString("sandbox-runner-bin", sandboxRunnerBin, "VBOT_SANDBOX_RUNNER_BIN", "VCODER_SANDBOX_RUNNER_BIN")
	applyEnvString("provisioner-url", provisionerURL, "VBOT_PROVISIONER_URL", "VCODER_PROVISIONER_URL")
	applyEnvString("provisioner-token", provisionerToken, "VBOT_PROVISIONER_TOKEN", "VCODER_PROVISIONER_TOKEN")
	applyEnvString("sandbox-ws-url", sandboxWSURL, "VBOT_SANDBOX_WS_URL", "VCODER_SANDBOX_WS_URL")
	applyEnvString("websearch-backend", webSearchBackend, "VBOT_WEBSEARCH_BACKEND", "VCODER_WEBSEARCH_BACKEND")
	applyEnvString("websearch-base-url", webSearchBaseURL, "VBOT_WEBSEARCH_BASE_URL", "VCODER_WEBSEARCH_BASE_URL")
	applyEnvString("websearch-model", webSearchModel, "VBOT_WEBSEARCH_MODEL", "VCODER_WEBSEARCH_MODEL")
	applyEnvString("vault-key", vaultMasterKey, "VBOT_VAULT_KEY", "VCODER_MASTER_KEY")
	applyEnvString("vcoder-cloud-url", vcoderCloudURL, "VBOT_VCODER_CLOUD_URL")
	applyEnvString("vcoder-service-token", vcoderServiceToken, "VBOT_VCODER_SERVICE_TOKEN", "VCODER_SERVICE_TOKEN")
	applyEnvString("coder-url", trustedCoderURL, "VBOT_CODER_URL", "VCODER_CODER_URL")
	applyEnvString("hub-dir", hubDir, "VBOT_HUB_DIR")
	applyEnvString("hub-mcp-dir", hubMCPDir, "VBOT_HUB_MCP_DIR")
	applyEnvDuration("hub-sync-interval", hubSyncInterval, "VBOT_HUB_SYNC_INTERVAL")
	applyEnvBool("allow-private-mcp", allowPrivateMCP, "VBOT_ALLOW_PRIVATE_MCP", "VCODER_ALLOW_PRIVATE_MCP")
	applyEnvBool("disable-mcp-search", disableMCPSearch, "VBOT_DISABLE_MCP_SEARCH")
	applyEnvBool("disable-mcp-build", disableMCPBuild, "VBOT_DISABLE_MCP_BUILD")
	applyEnvBool("disable-mcp-deploy", disableMCPDeploy, "VBOT_DISABLE_MCP_DEPLOY")
	applyEnvBool("disable-mcp-run", disableMCPRun, "VBOT_DISABLE_MCP_RUN")
	applyEnvBool("disable-components", disableComponents, "VBOT_DISABLE_COMPONENTS")

	modelProxy, err := ssrf.ParseModelProxy(getenv("VBOT_LLM_FAKE_IP_PROXY"), getenv("VBOT_LLM_FAKE_IP_HOSTS"))
	if err != nil {
		log.Fatal(err)
	}

	appCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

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

	var rawDB *sql.DB
	var isPostgres bool
	if *pgDSN != "" {
		rawDB, err = sessionpg.OpenDB(*pgDSN)
		isPostgres = true
	} else {
		rawDB, err = sessionsqlite.OpenDB(*dbPath)
	}
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer rawDB.Close()

	store, err := agent.NewStore(rawDB, isPostgres, hotBus)
	if err != nil {
		log.Fatalf("init agent store: %v", err)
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
		log.Fatalf("unknown LLM provider %q (VBOT_LLM_PROVIDER / -provider): want anthropic or openai", *providerKind)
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

	resolvedOrgID := strings.TrimSpace(*enterpriseOrgID)
	if resolvedOrgID == "" {
		resolvedOrgID = strings.TrimSpace(*oidcDefaultOrg)
	}
	if resolvedOrgID == "" {
		resolvedOrgID = "default"
	}

	if err := checkSecrets(*jwtSecret, *vaultMasterKey, *oidcStateSecret, *oidcClientID != ""); err != nil {
		log.Fatalf("[controld] %v", err)
	}
	authn := tenant.NewAuthenticator(*jwtSecret)
	var oidcProv *sso.OIDCProvider
	if *oidcClientID != "" && (*oidcIssuer != "" || (*oidcAuthURL != "" && *oidcTokenURL != "")) {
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
			FixedOrgID:         resolvedOrgID,
			DefaultOrgID:       resolvedOrgID,
			UserClaim:          *oidcUserClaim,
			OrgClaim:           *oidcOrgClaim,
			DeptClaim:          *oidcDeptClaim,
			Scopes:             parsedScopes,
			AllowedOrigins:     allowedOrigins,
			DisablePKCE:        *oidcDisablePKCE,
			SkipIssuerCheck:    *oidcSkipIssuerCheck,
			SkipAudienceCheck:  *oidcSkipAudCheck,
			CACertPath:         *oidcCACert,
			InsecureSkipVerify: *oidcInsecureTLS,
			StateSecret:        *oidcStateSecret,
			SessionTTL:         *accessTokenTTL,
		}, authn)
		oidcProv.AttachSQLStore(rawDB, isPostgres)
	}

	hub := runner.NewClusterHub(*runnerToken, runner.HubOptions{
		PodID:          *podID,
		PodPeerURL:     *podPeerURL,
		Directory:      dir,
		Authenticator:  authn,
		InternalSecret: *internalSecret,
	})

	var sandboxMgr *sandboxprovider.Manager
	var localDrv *local.Driver
	wsTarget := *sandboxWSURL
	if wsTarget == "" {
		hostAddr := strings.TrimSpace(*addr)
		if strings.HasPrefix(hostAddr, ":") {
			hostAddr = "127.0.0.1" + hostAddr
		}
		wsTarget = "ws://" + hostAddr + "/ws/runner"
	}
	var drv sandboxprovider.Driver
	var readyTimeout time.Duration
	switch *sandboxDriverName {
	case "k8s", "kubernetes":
		if *sandboxReadyTimeout <= 0 {
			log.Fatal("-sandbox-ready-timeout must be positive")
		}
		readyTimeout = *sandboxReadyTimeout
		drv = kubernetes.NewDriver(kubernetes.Config{
			Namespace:        *sandboxK8sNS,
			RuntimeClassName: *sandboxRuntimeClass,
			StorageClassName: *sandboxStorageClass,
		})
	case "local":
		localDrv = local.NewDriver(*sandboxRunnerBin, "")
		drv = localDrv
	case "provisioner", "provisionerd":
		drv = docker.NewClient(*provisionerURL, *provisionerToken, nil)
	}
	if localDrv != nil {
		defer localDrv.Close()
	}
	if drv != nil {
		sandboxMgr = sandboxprovider.NewManager(drv, authn, hub, sandboxprovider.ManagerConfig{
			ControlPlaneWSURL:   wsTarget,
			DefaultRunnerImage:  *sandboxRunnerImage,
			MaxSandboxesPerUser: *maxSandboxesPerUser,
			IdleTTL:             *sandboxIdleTTL,
			ReadyTimeout:        readyTimeout,
			WaitForRunnerOnline: localDrv == nil || *sandboxRunnerBin != "",
		})
		sandboxMgr.AttachSQLStore(rawDB, isPostgres)
		sandboxMgr.StartReaper(appCtx, time.Minute)
	}

	webSearchMgr := websearch.FromEnv(getenv, websearch.Config{
		Backend:    *webSearchBackend,
		BaseURL:    *webSearchBaseURL,
		Model:      *webSearchModel,
		MaxResults: *webSearchMaxResults,
	})

	catalog, defaultModel := transport.LoadPlatformCatalogFromEnv(getenv)
	rt := agent.New(store, nil, hub, agent.Config{Owner: *podID, MaxTurnsPerUser: *maxTurns, DisableComponents: *disableComponents,
		DisableMCPSearch: *disableMCPSearch, DisableMCPBuild: *disableMCPBuild,
		DisableMCPDeploy: *disableMCPDeploy, DisableMCPRun: *disableMCPRun,
	})
	cp := transport.NewAuthenticatedControlPlane(rt, hub, modelProvider, authn)
	cp.ModelProxy = modelProxy
	cp.WebSearch = webSearchMgr
	cp.Catalog = catalog
	cp.DefaultModel = defaultModel
	cp.CompactModel = strings.TrimSpace(getenv("VBOT_COMPACT_MODEL"))
	cp.MemoryModel = strings.TrimSpace(getenv("VBOT_MEMORY_MODEL"))
	cp.TokenLimits.PerOrg = *maxOrgTPM
	cp.TokenLimits.PerUser = *maxUserTPM
	cp.OIDC = oidcProv
	cp.DevSSO = *devSSO
	cp.DisableLocalLogin = *disableLocalLogin
	cp.SingleOrgID = resolvedOrgID
	cp.DefaultLocalOrg = resolvedOrgID
	cp.AccessTokenTTL = *accessTokenTTL
	cp.RefreshTokenTTL = *refreshTokenTTL
	cp.AdminUsers = adminUsers
	cp.AllowedOrigins = allowedOrigins
	cp.Sandboxes = sandboxMgr
	cp.SandboxDriver = strings.TrimSpace(*sandboxDriverName)
	cp.SandboxIdleTTL = *sandboxIdleTTL
	cp.MaxSandboxesPerUser = *maxSandboxesPerUser
	cp.ProviderKind = *providerKind
	cp.LLMBaseURL = resolvedBaseURL
	cp.RedisEnabled = *redisAddr != ""
	cp.WebDistDir = *webDist
	cp.SetVault(vault.New(strings.TrimSpace(*vaultMasterKey)))
	if strings.TrimSpace(*adminUsername) != "" && *adminPassword != "" {
		if created, berr := cp.BootstrapAdminFromEnv(appCtx, *adminUsername, *adminPassword); berr != nil {
			log.Printf("[controld] warning: bootstrap local admin %q failed: %v", *adminUsername, berr)
		} else if created {
			log.Printf("[controld] bootstrapped initial local admin account %q in org %q", *adminUsername, cp.DefaultLocalOrg)
		}
	}
	cp.AllowPrivateEndpoints = *allowPrivateMCP
	cp.LoadPlatformSettings(appCtx)
	cp.VCoderCloudURL = strings.TrimSpace(*vcoderCloudURL)
	cp.VCoderServiceToken = strings.TrimSpace(*vcoderServiceToken)
	if err := cp.ConfigureVCoderWebhook(getenv("VBOT_VCODER_WEBHOOK_URL"), getenv("VBOT_VCODER_WEBHOOK_SECRET")); err != nil {
		log.Fatal(err)
	}
	cp.TrustedCoderURL = strings.TrimSpace(*trustedCoderURL)
	cp.HubDir = strings.TrimSpace(*hubDir)
	cp.HubMCPDir = strings.TrimSpace(*hubMCPDir)
	cp.StartHubSync(appCtx, *hubSyncInterval)
	cp.StartScheduler(appCtx, 15*time.Second)

	if *pgDSN == "" && *dbPath == ":memory:" {
		log.Printf("[controld] note: using ephemeral in-memory SQLite (-db :memory:); pass -db ./data/vbot.sqlite to persist state")
	}
	if loadedEnvPath != "" {
		log.Printf("[controld] loaded defaults from %s", loadedEnvPath)
	}
	log.Printf("[controld] listening on %s (provider=%s, pg=%t, redis=%t, auth=%t, oidc=%t, websearch=%t, sandbox=%q, web=%q)",
		*addr, *providerKind, *pgDSN != "", *redisAddr != "", authn.Enabled(), oidcProv != nil && oidcProv.Enabled(), webSearchMgr.Enabled(), *sandboxDriverName, *webDist)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           cp.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-appCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server exited: %v", err)
	}
	log.Printf("[controld] shutdown complete")
}

func makeLayeredGetenv(explicitEnvFile string) (func(string) string, string) {
	dotEnv, loadedPath := loadDefaultDotEnv(explicitEnvFile)
	var fileEnv map[string]string
	home := os.Getenv("VCODER_HOME")
	if home == "" && dotEnv != nil {
		home = dotEnv["VCODER_HOME"]
	}
	if home == "" {
		if userHome, err := os.UserHomeDir(); err == nil && userHome != "" {
			home = filepath.Join(userHome, ".vcoder")
		}
	}
	if home != "" {
		if raw, err := os.ReadFile(filepath.Join(home, "settings.json")); err == nil {
			var parsed struct {
				Env map[string]string `json:"env"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				fileEnv = parsed.Env
			}
		}
	}
	return func(key string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		if dotEnv != nil {
			if v := dotEnv[key]; v != "" {
				return v
			}
		}
		if fileEnv != nil {
			return fileEnv[key]
		}
		return ""
	}, loadedPath
}

func loadDefaultDotEnv(explicitPath string) (map[string]string, string) {
	var candidates []string
	if strings.TrimSpace(explicitPath) != "" {
		candidates = []string{strings.TrimSpace(explicitPath)}
	} else {
		candidates = []string{".env", filepath.Join("..", ".env")}
	}
	for _, cand := range candidates {
		vals, err := parseDotEnvFile(cand)
		if err == nil {
			return vals, cand
		}
	}
	return nil, ""
}

func parseDotEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "export "); ok {
			line = strings.TrimSpace(after)
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			quote := val[0]
			val = val[1 : len(val)-1]
			if quote == '"' {
				val = strings.NewReplacer(`\"`, `"`, `\n`, "\n", `\\`, `\`).Replace(val)
			}
		} else if hash := strings.Index(val, " #"); hash >= 0 {
			val = strings.TrimSpace(val[:hash])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out, scanner.Err()
}

// minSecretBytes is the shortest accepted JWT, vault or state secret.
const minSecretBytes = 32

// checkSecrets fails closed: the server does not start without its secrets,
// and each secret protects one thing only (JWTs, the credential vault, login
// state), so one leak does not open the others.
func checkSecrets(jwtSecret, vaultKey, stateSecret string, oidc bool) error {
	jwtSecret, vaultKey, stateSecret = strings.TrimSpace(jwtSecret), strings.TrimSpace(vaultKey), strings.TrimSpace(stateSecret)
	if len(jwtSecret) < minSecretBytes {
		return fmt.Errorf("-jwt-secret (VBOT_JWT_SECRET) must be at least %d bytes", minSecretBytes)
	}
	if len(vaultKey) < minSecretBytes {
		return fmt.Errorf("-vault-key (VBOT_VAULT_KEY) must be at least %d bytes", minSecretBytes)
	}
	if vaultKey == jwtSecret {
		return errors.New("-vault-key must differ from -jwt-secret")
	}
	if oidc {
		if len(stateSecret) < minSecretBytes {
			return fmt.Errorf("-oidc-state-secret (VBOT_OIDC_STATE_SECRET) must be at least %d bytes when OIDC is configured", minSecretBytes)
		}
		if stateSecret == jwtSecret || stateSecret == vaultKey {
			return errors.New("-oidc-state-secret must differ from -jwt-secret and -vault-key")
		}
	}
	return nil
}
