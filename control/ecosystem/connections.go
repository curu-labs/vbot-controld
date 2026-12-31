package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	ConnKindMCPHTTP = "mcp_http"
	ConnKindHTTPAPI = "http_api"
	// legacyConnKindWorkspaceAPI is normalized to ConnKindHTTPAPI on read/write for rolling upgrades.
	legacyConnKindWorkspaceAPI = "coder"

	ScopeUser     = "user"
	ScopePlatform = "platform"

	PermModeDefault = ""
	PermModeAllow   = "allow"
	PermModeAsk     = "ask"
	PermModeDeny    = "deny"

	mcpProtocolVersion = "2025-03-26"
	maxMcpBodyBytes    = 16 << 20
	mcpToolCacheTTL    = 30 * time.Minute

	// DirectMcpToolLimit and DirectMcpServerToolLimit bound how many MCP tools are
	// exposed directly as `mcp__<slug>__<tool>` specs in LLM requests. Larger servers
	// (e.g. GitHub MCP with 40-80+ tools) or overflow servers are resolved on demand
	// via `mcp_discover_tools` / `mcp_call_tool` to keep context windows lean.
	DirectMcpToolLimit       = 16
	DirectMcpServerToolLimit = 12
)

var (
	ErrConnectionNotFound = errors.New("app connection not found")
	errMcpUnauthorized    = errors.New("mcp endpoint returned 401 unauthorized")
	errMcpSessionExpired  = errors.New("mcp session expired")

	reservedHeaders = map[string]bool{
		"host":              true,
		"content-length":    true,
		"transfer-encoding": true,
		"connection":        true,
		"mcp-session-id":    true,
	}
	nonIdentChars = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
)

func IsReservedHeader(name string) bool {
	return reservedHeaders[strings.ToLower(strings.TrimSpace(name))]
}

// ValidationError represents a user-facing validation or handshake error (`CodeInvalidParams`).
type ValidationError struct {
	Msg string
}

func (e ValidationError) Error() string {
	return e.Msg
}

func IsValidationError(err error) bool {
	var ve ValidationError
	return errors.As(err, &ve)
}

func isPlaceholderEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "example.com" ||
		strings.HasSuffix(host, ".example.com") ||
		strings.HasSuffix(host, ".invalid") ||
		strings.HasSuffix(host, ".test")
}

// isCatalogEndpointReady reports whether a catalog entry's endpoint URL is ready for end-user
// one-click connection without requiring the user to supply a custom instance URL first.
// Un-customized hub defaults using bare single-label container hostnames (e.g. http://jira-mcp/mcp)
// return false until an enterprise administrator saves a real endpoint in /admin.
func isCatalogEndpointReady(endpoint, source string) bool {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" || isPlaceholderEndpoint(trimmed) {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if isHubCatalogSource(source) && !strings.Contains(host, ".") && host != "localhost" && net.ParseIP(host) == nil {
		return false
	}
	return true
}

func normalizeConnKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ConnKindMCPHTTP:
		return ConnKindMCPHTTP
	case ConnKindHTTPAPI, legacyConnKindWorkspaceAPI:
		return ConnKindHTTPAPI
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isSupportedConnKind(kind string) bool {
	switch normalizeConnKind(kind) {
	case ConnKindMCPHTTP, ConnKindHTTPAPI:
		return true
	default:
		return false
	}
}

func resolveAuthHeaderAndPrefix(_ string, rawHeader string, rawPrefix *string) (header, prefix string) {
	header = strings.TrimSpace(rawHeader)
	if header == "" {
		header = "Authorization"
	}
	prefix = "Bearer "
	if rawPrefix != nil {
		prefix = *rawPrefix
	}
	return header, prefix
}

type ProbeResult struct {
	OK      bool   `json:"ok"`
	Tools   int    `json:"tools"`
	Writes  int    `json:"writes"`
	Message string `json:"message,omitempty"`
}

// AppConnection represents a user's encrypted credential & endpoint binding
// (`mcp_http` or `http_api`) stored strictly inside the Control Plane.
type AppConnection struct {
	ConnectionID            string            `json:"connection_id"`
	UserID                  string            `json:"user_id"`
	Name                    string            `json:"name"`
	Slug                    string            `json:"slug"`
	Kind                    string            `json:"kind"` // mcp_http | http_api
	EndpointURL             string            `json:"endpoint_url"`
	AuthHeader              string            `json:"auth_header"`
	AuthPrefix              string            `json:"auth_prefix"`
	Headers                 map[string]string `json:"headers,omitempty"`
	HasSecret               bool              `json:"has_secret"`
	SecretMask              string            `json:"secret_mask,omitempty"`
	Status                  string            `json:"status"` // ok | expired | error
	CreatedAtMs             int64             `json:"created_at_ms"`
	UpdatedAtMs             int64             `json:"updated_at_ms"`
	secretCipher            string
	refreshTokenCipher      string
	tokenExpiresAtMs        int64
	oauthTokenURL           string
	oauthTokenBody          string
	oauthClientID           string
	oauthClientSecretCipher string
}

type SaveConnectionInput struct {
	ConnectionID string            `json:"connection_id,omitempty"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug,omitempty"`
	Kind         string            `json:"kind"`
	EndpointURL  string            `json:"endpoint_url"`
	ProbePath    string            `json:"probe_path,omitempty"`
	AuthHeader   string            `json:"auth_header,omitempty"`
	AuthPrefix   *string           `json:"auth_prefix,omitempty"`
	Secret       *string           `json:"secret,omitempty"` // nil = preserve existing secret on update
	Headers      map[string]string `json:"headers,omitempty"`
}

type BotConnectionGrant struct {
	BotID        string            `json:"bot_id"`
	ConnectionID string            `json:"connection_id"`
	Enabled      bool              `json:"enabled"`
	ToolPerms    map[string]string `json:"tool_perms,omitempty"` // toolName -> allow | ask | deny
	UpdatedAtMs  int64             `json:"updated_at_ms"`
}

type RemoteMcpTool struct {
	Name            string          `json:"name"`
	ExposedName     string          `json:"exposed_name"`
	Description     string          `json:"description"`
	InputSchema     json.RawMessage `json:"inputSchema,omitempty"`
	ReadOnlyHint    bool            `json:"read_only"`
	DestructiveHint bool            `json:"destructive,omitempty"`
	Effective       string          `json:"effective_mode"` // allow | ask | deny
}

// ResolvedMcpRoute maps an exposed LLM tool (`mcp__<slug>__<tool>`) or meta-tool target
// (`mcp_call_tool`) back to the user's or platform's encrypted connection.
type ResolvedMcpRoute struct {
	ExposedName    string
	ConnectionID   string
	ServerSlug     string
	ServerName     string
	RemoteTool     string
	Description    string // the remote tool's own description, shown on the approval card
	InputSchema    json.RawMessage
	Write          bool
	Destructive    bool   // remote tool explicitly declared annotations.destructiveHint=true
	Mode           string // allow | ask
	AlwaysConfirm  bool   // catalog `always_confirm` or `destructiveHint=true` — cannot be bypassed by standing allow
	PlatformShared bool   // true when backed by an admin-configured platform-shared catalog MCP
	Deferred       bool   // true when omitted from direct LLM tool specs and invoked via mcp_discover_tools / mcp_call_tool
}

// McpServerSummary describes one ready MCP server granted to a Bot (or platform-shared).
type McpServerSummary struct {
	ConnectionID   string
	Slug           string
	Name           string
	PlatformShared bool
	Provides       []string
	ToolCount      int
	Deferred       bool
	Routes         []ResolvedMcpRoute
}

// AppStore manages multi-user encrypted connections, per-Bot grants, and Streamable HTTP MCP sessions.
type AppStore struct {
	gdb                 *gorm.DB
	vault               *vault.Vault
	allowPrivate        bool
	trustedInternalURLs []string
	httpClient          *http.Client

	mu           sync.Mutex
	nextMcpReqID atomic.Int64
	oauth        oauthRuntimeState
}

// SetTrustedInternalURLs registers cluster-internal endpoint base URLs explicitly trusted by
// the operator even when global private-network MCP access is disabled.
func (s *AppStore) SetTrustedInternalURLs(urls ...string) {
	if s == nil {
		return
	}
	var clean []string
	for _, raw := range urls {
		if u := strings.TrimRight(strings.TrimSpace(raw), "/"); u != "" {
			clean = append(clean, u)
		}
	}
	s.mu.Lock()
	s.trustedInternalURLs = clean
	s.mu.Unlock()
}

// SetAllowPrivate updates the private-network MCP endpoint policy at runtime.
func (s *AppStore) SetAllowPrivate(allow bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allowPrivate == allow {
		return
	}
	s.allowPrivate = allow
	s.httpClient = ssrf.NewSafeHTTPClient(45*time.Second, allow)
}

func (s *AppStore) allowPrivateForEndpoint(_ string, endpoint string) bool {
	s.mu.Lock()
	allow := s.allowPrivate
	trusted := s.trustedInternalURLs
	s.mu.Unlock()
	if allow {
		return true
	}
	clean := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	for _, t := range trusted {
		if strings.EqualFold(clean, t) {
			return true
		}
	}
	return false
}

type streamableMcpSession struct {
	mu           sync.Mutex
	connectionID string
	url          string
	sessionID    string
	ready        bool
}

// WithTx returns a view of the store whose queries all run inside tx (see bot.SQLStore.WithTx).
func (s *AppStore) WithTx(tx *gorm.DB) *AppStore {
	s.mu.Lock()
	trusted := append([]string(nil), s.trustedInternalURLs...)
	allow := s.allowPrivate
	hc := s.httpClient
	s.mu.Unlock()
	return &AppStore{
		gdb: tx, vault: s.vault, allowPrivate: allow, trustedInternalURLs: trusted,
		httpClient: hc,
	}
}

// NewAppStore constructs an AppStore backed directly by a migrated `*gorm.DB`.
func NewAppStore(gdb *gorm.DB, v *vault.Vault, allowPrivate bool) (*AppStore, error) {
	if gdb == nil {
		return nil, errors.New("app store requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	return &AppStore{
		gdb:          gdb,
		vault:        v,
		allowPrivate: allowPrivate,
		httpClient:   ssrf.NewSafeHTTPClient(45*time.Second, allowPrivate),
	}, nil
}

func normalizeSlug(raw, fallback string) string {
	base := strings.ToLower(strings.TrimSpace(raw))
	if base == "" {
		base = strings.ToLower(strings.TrimSpace(fallback))
	}
	clean := nonIdentChars.ReplaceAllString(base, "_")
	clean = strings.Trim(clean, "_-")
	if clean == "" {
		clean = "app"
	}
	if len(clean) > 24 {
		clean = clean[:24]
	}
	return clean
}

func ExposedMcpToolName(slug, tool string) string {
	n := "mcp__" + nonIdentChars.ReplaceAllString(slug, "_") + "__" + nonIdentChars.ReplaceAllString(tool, "_")
	if len(n) > 64 {
		n = n[:64]
	}
	return n
}

func fromDBAppConnection(rec controldb.AppConnectionRecord) AppConnection {
	c := AppConnection{
		ConnectionID:            rec.ConnectionID,
		UserID:                  rec.UserID,
		Name:                    rec.Name,
		Slug:                    rec.Slug,
		Kind:                    normalizeConnKind(rec.Kind),
		EndpointURL:             rec.EndpointURL,
		AuthHeader:              rec.AuthHeader,
		AuthPrefix:              rec.AuthPrefix,
		HasSecret:               rec.SecretCipher != "",
		SecretMask:              rec.SecretMask,
		Status:                  rec.Status,
		CreatedAtMs:             rec.CreatedAtMs,
		UpdatedAtMs:             rec.UpdatedAtMs,
		secretCipher:            rec.SecretCipher,
		refreshTokenCipher:      rec.RefreshTokenCipher,
		tokenExpiresAtMs:        rec.TokenExpiresAtMs,
		oauthTokenURL:           rec.OAuthTokenURL,
		oauthTokenBody:          rec.OAuthTokenBody,
		oauthClientID:           rec.OAuthClientID,
		oauthClientSecretCipher: rec.OAuthClientSecretCipher,
	}
	_ = json.Unmarshal([]byte(rec.HeadersJSON), &c.Headers)
	return c
}

func (s *AppStore) SaveConnection(ctx context.Context, caller auth.Principal, in SaveConnectionInput) (AppConnection, error) {
	kind := normalizeConnKind(in.Kind)
	if !isSupportedConnKind(kind) {
		return AppConnection{}, fmt.Errorf("unsupported connection kind %q (expected mcp_http or http_api)", in.Kind)
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		return AppConnection{}, errors.New("connection name is required")
	}

	endpoint := strings.TrimSpace(in.EndpointURL)
	validURL, err := ssrf.ValidateExternalEndpoint(endpoint, s.allowPrivateForEndpoint(kind, endpoint))
	if err != nil {
		return AppConnection{}, err
	}
	validURL = strings.TrimRight(validURL, "/")

	rawHeader := strings.TrimSpace(in.AuthHeader)
	rawPrefix := in.AuthPrefix
	if rawHeader == "" && strings.TrimSpace(in.Slug) != "" {
		if cat, cerr := s.GetCatalogApp(ctx, in.Slug); cerr == nil {
			if strings.TrimSpace(cat.TokenHeader) != "" {
				rawHeader = strings.TrimSpace(cat.TokenHeader)
			}
			if rawPrefix == nil {
				p := cat.TokenPrefix
				rawPrefix = &p
			}
		}
	}
	authHeader, authPrefix := resolveAuthHeaderAndPrefix(kind, rawHeader, rawPrefix)
	if IsReservedHeader(authHeader) {
		return AppConnection{}, fmt.Errorf("header %q is reserved and cannot be overridden", authHeader)
	}

	cleanHeaders := make(map[string]string)
	for k, v := range in.Headers {
		tk := strings.TrimSpace(k)
		if tk == "" || IsReservedHeader(tk) {
			continue
		}
		cleanHeaders[tk] = strings.TrimSpace(v)
	}
	headersBytes, _ := json.Marshal(cleanHeaders)

	nowMs := time.Now().UnixMilli()
	var existing *AppConnection
	if in.ConnectionID != "" {
		cur, gerr := s.GetConnection(ctx, caller, in.ConnectionID)
		if gerr != nil {
			return AppConnection{}, gerr
		}
		existing = &cur
	}

	connID := in.ConnectionID
	createdAt := nowMs
	secretCipher := ""
	secretMask := ""
	if existing != nil {
		createdAt = existing.CreatedAtMs
		secretCipher = existing.secretCipher
		secretMask = existing.SecretMask
	} else {
		connID = "conn_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	}

	if in.Secret != nil {
		trimmedSecret := strings.TrimSpace(*in.Secret)
		if trimmedSecret == "" {
			secretCipher = ""
			secretMask = ""
		} else {
			enc, eerr := s.vault.Encrypt(trimmedSecret)
			if eerr != nil {
				return AppConnection{}, eerr
			}
			secretCipher = enc
			secretMask = vault.MaskSecret(trimmedSecret)
		}
	}

	conn := AppConnection{
		ConnectionID: connID,
		UserID:       caller.UserID,
		Name:         name,
		Slug:         normalizeSlug(in.Slug, name),
		Kind:         kind,
		EndpointURL:  validURL,
		AuthHeader:   authHeader,
		AuthPrefix:   authPrefix,
		Headers:      cleanHeaders,
		HasSecret:    secretCipher != "",
		SecretMask:   secretMask,
		Status:       "ok",
		CreatedAtMs:  createdAt,
		UpdatedAtMs:  nowMs,
		secretCipher: secretCipher,
	}

	if existing != nil {
		updates := map[string]any{
			"name":          conn.Name,
			"slug":          conn.Slug,
			"kind":          conn.Kind,
			"endpoint_url":  conn.EndpointURL,
			"auth_header":   conn.AuthHeader,
			"auth_prefix":   conn.AuthPrefix,
			"headers_json":  string(headersBytes),
			"secret_cipher": conn.secretCipher,
			"secret_mask":   conn.SecretMask,
			"status":        "ok",
			"updated_at_ms": conn.UpdatedAtMs,
		}
		if in.Secret != nil {
			// Manual secret replacement invalidates any prior OAuth refresh session.
			updates["refresh_token_cipher"] = ""
			updates["token_expires_at_ms"] = int64(0)
			updates["oauth_token_url"] = ""
			updates["oauth_token_body"] = ""
			updates["oauth_client_id"] = ""
			updates["oauth_client_secret_cipher"] = ""
		}
		err = s.gdb.WithContext(ctx).
			Model(&controldb.AppConnectionRecord{}).
			Where("connection_id = ? AND user_id = ?", conn.ConnectionID, caller.UserID).
			Updates(updates).Error
	} else {
		rec := controldb.AppConnectionRecord{
			ConnectionID: conn.ConnectionID,
			UserID:       conn.UserID,
			Name:         conn.Name,
			Slug:         conn.Slug,
			Kind:         conn.Kind,
			EndpointURL:  conn.EndpointURL,
			AuthHeader:   conn.AuthHeader,
			AuthPrefix:   conn.AuthPrefix,
			HeadersJSON:  string(headersBytes),
			SecretCipher: conn.secretCipher,
			SecretMask:   conn.SecretMask,
			Status:       conn.Status,
			CreatedAtMs:  conn.CreatedAtMs,
			UpdatedAtMs:  conn.UpdatedAtMs,
		}
		err = s.gdb.WithContext(ctx).Select("*").Create(&rec).Error
	}
	if err != nil {
		return AppConnection{}, err
	}
	s.invalidateSession(conn.ConnectionID)
	return conn, nil
}

func (s *AppStore) GetConnection(ctx context.Context, caller auth.Principal, connID string) (AppConnection, error) {
	var rec controldb.AppConnectionRecord
	err := s.gdb.WithContext(ctx).
		Where("connection_id = ?", connID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AppConnection{}, ErrConnectionNotFound
	}
	if err != nil {
		return AppConnection{}, err
	}
	c := fromDBAppConnection(rec)
	if c.UserID != caller.UserID {
		return AppConnection{}, auth.ErrForbidden
	}
	return c, nil
}

// saveConnectionOAuthMetadata stores encrypted refresh token and OAuth token-refresh metadata
// alongside an existing connection (VBOT-84).
func (s *AppStore) saveConnectionOAuthMetadata(ctx context.Context, caller auth.Principal, connID string, bundle oauthTokenBundle) error {
	refreshCipher := ""
	if strings.TrimSpace(bundle.RefreshToken) != "" {
		enc, err := s.vault.Encrypt(strings.TrimSpace(bundle.RefreshToken))
		if err != nil {
			return err
		}
		refreshCipher = enc
	}
	clientSecretCipher := ""
	if strings.TrimSpace(bundle.ClientSecret) != "" {
		enc, err := s.vault.Encrypt(strings.TrimSpace(bundle.ClientSecret))
		if err != nil {
			return err
		}
		clientSecretCipher = enc
	}
	tokBody := strings.TrimSpace(bundle.TokenBody)
	if tokBody == "" {
		tokBody = "form"
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.AppConnectionRecord{}).
		Where("connection_id = ? AND user_id = ?", connID, caller.UserID).
		Updates(map[string]any{
			"refresh_token_cipher":       refreshCipher,
			"token_expires_at_ms":        bundle.ExpiresAtMs,
			"oauth_token_url":            strings.TrimSpace(bundle.TokenURL),
			"oauth_token_body":           tokBody,
			"oauth_client_id":            strings.TrimSpace(bundle.ClientID),
			"oauth_client_secret_cipher": clientSecretCipher,
			"updated_at_ms":              time.Now().UnixMilli(),
		}).Error
}

// DecryptConnectionSecret decrypts the stored secret strictly inside the Control Plane for an outbound
// Git Forge or MCP call. When an OAuth refresh_token is stored and the access token is within the
// refresh skew window, it transparently refreshes and rotates the credential before returning it.
// Plaintext is NEVER sent over RPC or into a Runner/Sandbox.
func (s *AppStore) DecryptConnectionSecret(ctx context.Context, caller auth.Principal, connID string) (AppConnection, string, error) {
	c, err := s.GetConnection(ctx, caller, connID)
	if err != nil {
		return AppConnection{}, "", err
	}
	nowMs := time.Now().UnixMilli()
	if shouldProactivelyRefresh(c, nowMs) {
		refreshed, plain, rerr := s.refreshConnectionToken(ctx, caller, c, false)
		if rerr == nil {
			return refreshed, plain, nil
		}
		slog.WarnContext(ctx, "proactive oauth token refresh failed",
			"connection_id", connID,
			"server_slug", c.Slug,
			"error", rerr,
		)
		if c.tokenExpiresAtMs > 0 && nowMs >= c.tokenExpiresAtMs {
			s.markConnectionExpired(ctx, connID)
			return AppConnection{}, "", fmt.Errorf("OAuth 令牌已过期且自动刷新失败，请重新授权连接「%s」：%w", c.Name, rerr)
		}
	}
	if c.secretCipher == "" {
		return c, "", nil
	}
	plain, err := s.vault.Decrypt(c.secretCipher)
	if err != nil {
		return AppConnection{}, "", err
	}
	return c, plain, nil
}

func (s *AppStore) ListConnections(ctx context.Context, caller auth.Principal) ([]AppConnection, error) {
	var rows []controldb.AppConnectionRecord
	if err := s.gdb.WithContext(ctx).
		Where("user_id = ?", caller.UserID).
		Order("created_at_ms ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]AppConnection, len(rows))
	for i := range rows {
		out[i] = fromDBAppConnection(rows[i])
	}
	return out, nil
}

func (s *AppStore) DeleteConnection(ctx context.Context, caller auth.Principal, connID string) error {
	if _, err := s.GetConnection(ctx, caller, connID); err != nil {
		return err
	}
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("connection_id = ? AND user_id = ?", connID, caller.UserID).
			Delete(&controldb.BotAppGrantRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("connection_id = ? AND user_id = ?", connID, caller.UserID).
			Delete(&controldb.AppConnectionRecord{}).Error; err != nil {
			return err
		}
		return s.clearConnectionScopes(tx, caller, connID, "")
	})
	if err != nil {
		return err
	}
	s.invalidateSession(connID)
	return nil
}
