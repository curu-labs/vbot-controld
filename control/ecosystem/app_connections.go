package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	ConnKindMCPHTTP = "mcp_http"
	ConnKindGitHub  = "github"
	ConnKindGitea   = "gitea"
	ConnKindCoder   = "coder"

	PermModeDefault = ""
	PermModeAllow   = "allow"
	PermModeAsk     = "ask"
	PermModeDeny    = "deny"

	mcpProtocolVersion = "2025-03-26"
	maxMcpBodyBytes    = 16 << 20
	mcpToolCacheTTL    = 30 * time.Minute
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
		host == "mock.rancher.mcp"
}

type ProbeResult struct {
	OK      bool   `json:"ok"`
	Tools   int    `json:"tools"`
	Writes  int    `json:"writes"`
	Message string `json:"message,omitempty"`
}

// AppConnection represents a tenant user's encrypted credential & endpoint binding
// (`mcp_http`, `github`, or `gitea`) stored strictly inside the Control Plane.
type AppConnection struct {
	ConnectionID string            `json:"connection_id"`
	OrgID        string            `json:"org_id"`
	UserID       string            `json:"user_id"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug"`
	Kind         string            `json:"kind"` // mcp_http | github | gitea | coder（github/gitea 填 MCP 地址时也提供 MCP 工具，见 HasMCP）
	EndpointURL  string            `json:"endpoint_url"`
	AuthHeader   string            `json:"auth_header"`
	AuthPrefix   string            `json:"auth_prefix"`
	Headers      map[string]string `json:"headers,omitempty"`
	HasSecret    bool              `json:"has_secret"`
	SecretMask   string            `json:"secret_mask,omitempty"`
	Status       string            `json:"status"` // ok | expired | error
	CreatedAtMs  int64             `json:"created_at_ms"`
	UpdatedAtMs  int64             `json:"updated_at_ms"`
	secretCipher string
}

// forgeMCPBase 判断 github/gitea 连接的地址是不是 MCP 服务（路径里有 "/mcp" 段，
// 如 https://api.githubcopilot.com/mcp/、https://gitea.example.com/mcp），是则返回 "/mcp" 之前的部分。
func forgeMCPBase(endpoint string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" {
		return "", false
	}
	p := strings.TrimRight(u.Path, "/")
	i := strings.Index(p+"/", "/mcp/")
	if i < 0 {
		return "", false
	}
	return u.Scheme + "://" + u.Host + p[:i], true
}

// HasMCP 表示这条连接能提供 MCP 工具：mcp_http 一定可以；github/gitea 的地址填的是 MCP 服务时也可以，
// 这样一条连接同时提供内置代码平台工具（走 REST）和该平台的 MCP 工具，令牌只填一次。
func (c AppConnection) HasMCP() bool {
	switch c.Kind {
	case ConnKindMCPHTTP:
		return true
	case ConnKindGitHub, ConnKindGitea:
		_, ok := forgeMCPBase(c.EndpointURL)
		return ok
	}
	return false
}

// ForgeEndpoint 返回 github/gitea 连接的平台地址（老格式的连接地址）：
// GitHub 的 MCP 地址对应 https://api.github.com；Gitea 的 MCP 地址去掉 "/mcp" 即站点地址。
func (c AppConnection) ForgeEndpoint() string {
	u := strings.TrimRight(strings.TrimSpace(c.EndpointURL), "/")
	if base, ok := forgeMCPBase(u); ok {
		if c.Kind == ConnKindGitHub {
			return "https://api.github.com"
		}
		return base
	}
	if u == "" && c.Kind == ConnKindGitHub {
		return "https://api.github.com"
	}
	return u
}

// ForgeAPIBase 返回内置代码平台工具使用的 REST API 根地址（Gitea 补上 /api/v1）。
func (c AppConnection) ForgeAPIBase() string {
	u := c.ForgeEndpoint()
	if c.Kind == ConnKindGitea && !strings.HasSuffix(u, "/api/v1") {
		return u + "/api/v1"
	}
	return u
}

type SaveConnectionInput struct {
	ConnectionID string            `json:"connection_id,omitempty"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug,omitempty"`
	Kind         string            `json:"kind"`
	EndpointURL  string            `json:"endpoint_url"`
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
	Name         string          `json:"name"`
	ExposedName  string          `json:"exposed_name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	ReadOnlyHint bool            `json:"read_only"`
	Effective    string          `json:"effective_mode"` // allow | ask | deny
}

// ResolvedMcpRoute maps an exposed LLM tool (`mcp__<slug>__<tool>`) back to the user's encrypted connection.
type ResolvedMcpRoute struct {
	ExposedName  string
	ConnectionID string
	ServerSlug   string
	ServerName   string
	RemoteTool   string
	Description  string // the remote tool's own description, shown on the approval card
	Write        bool
	Mode         string // allow | ask
}

// AppStore manages multi-user encrypted connections, per-Bot grants, and Streamable HTTP MCP sessions.
type AppStore struct {
	gdb             *gorm.DB
	vault           *vault.Vault
	allowPrivate    bool
	trustedCoderURL string
	httpClient      *http.Client

	mu              sync.Mutex
	nextMcpReqID    atomic.Int64
	oauth           oauthRuntimeState
	cursorEndpoints CursorEndpoints
}

func (s *AppStore) SetTrustedCoderURL(raw string) {
	s.trustedCoderURL = strings.TrimRight(strings.TrimSpace(raw), "/")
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

type streamableMcpSession struct {
	mu           sync.Mutex
	connectionID string
	url          string
	sessionID    string
	ready        bool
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
		ConnectionID: rec.ConnectionID,
		OrgID:        rec.OrgID,
		UserID:       rec.UserID,
		Name:         rec.Name,
		Slug:         rec.Slug,
		Kind:         rec.Kind,
		EndpointURL:  rec.EndpointURL,
		AuthHeader:   rec.AuthHeader,
		AuthPrefix:   rec.AuthPrefix,
		HasSecret:    rec.SecretCipher != "",
		SecretMask:   rec.SecretMask,
		Status:       rec.Status,
		CreatedAtMs:  rec.CreatedAtMs,
		UpdatedAtMs:  rec.UpdatedAtMs,
		secretCipher: rec.SecretCipher,
	}
	_ = json.Unmarshal([]byte(rec.HeadersJSON), &c.Headers)
	return c
}

func (s *AppStore) SaveConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput) (AppConnection, error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case ConnKindMCPHTTP, ConnKindGitHub, ConnKindGitea, ConnKindCoder:
	default:
		return AppConnection{}, fmt.Errorf("unsupported connection kind %q (expected mcp_http, github, gitea, or coder)", in.Kind)
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		switch kind {
		case ConnKindGitHub:
			name = "GitHub"
		case ConnKindGitea:
			name = "Gitea"
		case ConnKindCoder:
			name = "K8s Coder"
		default:
			return AppConnection{}, errors.New("connection name is required")
		}
	}

	endpoint := strings.TrimSpace(in.EndpointURL)
	if endpoint == "" && kind == ConnKindGitHub {
		endpoint = "https://api.github.com"
	}
	if endpoint == "" && kind == ConnKindCoder && s.trustedCoderURL != "" {
		endpoint = s.trustedCoderURL
	}
	allowPriv := s.allowPrivate || (kind == ConnKindCoder && s.trustedCoderURL != "" && strings.EqualFold(strings.TrimRight(endpoint, "/"), s.trustedCoderURL))
	validURL, err := ssrf.ValidateExternalEndpoint(endpoint, allowPriv)
	if err != nil {
		return AppConnection{}, err
	}
	validURL = strings.TrimRight(validURL, "/")

	authHeader := strings.TrimSpace(in.AuthHeader)
	if authHeader == "" {
		if kind == ConnKindCoder {
			authHeader = "Coder-Session-Token"
		} else {
			authHeader = "Authorization"
		}
	}
	if IsReservedHeader(authHeader) {
		return AppConnection{}, fmt.Errorf("header %q is reserved and cannot be overridden", authHeader)
	}
	authPrefix := "Bearer "
	if in.AuthPrefix != nil {
		authPrefix = *in.AuthPrefix
	} else if kind == ConnKindCoder {
		authPrefix = ""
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

	slug := normalizeSlug(in.Slug, name)
	conn := AppConnection{
		ConnectionID: connID,
		OrgID:        caller.OrgID,
		UserID:       caller.UserID,
		Name:         name,
		Slug:         slug,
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
		err = s.gdb.WithContext(ctx).
			Model(&controldb.AppConnectionRecord{}).
			Where("connection_id = ? AND org_id = ? AND user_id = ?", conn.ConnectionID, caller.OrgID, caller.UserID).
			Updates(map[string]any{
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
			}).Error
	} else {
		rec := controldb.AppConnectionRecord{
			ConnectionID: conn.ConnectionID,
			OrgID:        conn.OrgID,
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

// ProbeConnection validates connection fields and executes a live handshake against the remote MCP / Forge / Coder endpoint.
func (s *AppStore) ProbeConnection(ctx context.Context, in SaveConnectionInput, existingSecret string) (ProbeResult, error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case ConnKindMCPHTTP, ConnKindGitHub, ConnKindGitea, ConnKindCoder:
	default:
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("不支持的连接类型 %q", in.Kind)}
	}

	endpoint := strings.TrimSpace(in.EndpointURL)
	if endpoint == "" {
		return ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	if isPlaceholderEndpoint(endpoint) {
		return ProbeResult{}, ValidationError{Msg: "请填写实际可用的服务地址（当前为示例占位地址）"}
	}
	allowPriv := s.allowPrivate || (kind == ConnKindCoder && s.trustedCoderURL != "" && strings.EqualFold(strings.TrimRight(endpoint, "/"), s.trustedCoderURL))
	validURL, err := ssrf.ValidateExternalEndpoint(endpoint, allowPriv)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务地址不合法：" + err.Error()}
	}
	validURL = strings.TrimRight(validURL, "/")

	authHeader := strings.TrimSpace(in.AuthHeader)
	if authHeader == "" {
		if kind == ConnKindCoder {
			authHeader = "Coder-Session-Token"
		} else {
			authHeader = "Authorization"
		}
	}
	if IsReservedHeader(authHeader) {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("请求头 %q 为系统保留头，不可覆盖", authHeader)}
	}
	authPrefix := "Bearer "
	if in.AuthPrefix != nil {
		authPrefix = *in.AuthPrefix
	} else if kind == ConnKindCoder {
		authPrefix = ""
	}

	secret := strings.TrimSpace(existingSecret)
	if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
		secret = strings.TrimSpace(*in.Secret)
	}
	if (kind == ConnKindGitHub || kind == ConnKindGitea || kind == ConnKindCoder) && secret == "" {
		return ProbeResult{}, ValidationError{Msg: "请填写访问令牌 / API Key"}
	}

	cleanHeaders := make(map[string]string, len(in.Headers))
	for k, v := range in.Headers {
		tk := strings.TrimSpace(k)
		if tk == "" {
			continue
		}
		if IsReservedHeader(tk) {
			return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("请求头 %q 为系统保留头，不可设置", tk)}
		}
		if strings.ContainsAny(tk, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return ProbeResult{}, ValidationError{Msg: "请求头不能包含换行符"}
		}
		cleanHeaders[tk] = strings.TrimSpace(v)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	tempConn := AppConnection{
		Name:        strings.TrimSpace(in.Name),
		Slug:        normalizeSlug(in.Slug, in.Name),
		Kind:        kind,
		EndpointURL: validURL,
		AuthHeader:  authHeader,
		AuthPrefix:  authPrefix,
		Headers:     cleanHeaders,
	}
	headers := buildConnectionHeaders(tempConn, secret)

	// github/gitea 填 MCP 地址时，同一个令牌既要能列出 MCP 工具，也要能调 REST 接口，两边都校验。
	var mcpTools []RemoteMcpTool
	if tempConn.HasMCP() {
		sess := &streamableMcpSession{url: validURL}
		tools, terr := s.fetchAllTools(probeCtx, sess, headers, tempConn.Slug)
		if terr != nil {
			if errors.Is(terr, errMcpUnauthorized) {
				if secret == "" {
					return ProbeResult{}, ValidationError{Msg: "该 MCP 服务需要认证凭据（对方返回 401/403），请填写访问令牌"}
				}
				return ProbeResult{}, ValidationError{Msg: "访问令牌无效或无权限（对方返回 401/403）"}
			}
			return ProbeResult{}, ValidationError{Msg: "MCP 服务连通性校验失败：" + terr.Error()}
		}
		mcpTools = tools
	}
	if kind == ConnKindMCPHTTP {
		return mcpProbeResult(mcpTools), nil
	}

	var probeURL string
	switch kind {
	case ConnKindGitHub, ConnKindGitea:
		probeURL = tempConn.ForgeAPIBase() + "/user"
	case ConnKindCoder:
		probeURL = validURL + "/api/v2/users/me"
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "构建校验请求失败：" + err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		if !IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务连通性校验失败：" + err.Error()}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("访问令牌无效或无权限（HTTP %d）", resp.StatusCode)}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProbeResult{}, ValidationError{Msg: fmt.Sprintf("服务连接校验失败（HTTP %d）", resp.StatusCode)}
	}
	if tempConn.HasMCP() {
		return mcpProbeResult(mcpTools), nil
	}
	return ProbeResult{OK: true, Message: "凭据与服务连通性校验通过"}, nil
}

func mcpProbeResult(tools []RemoteMcpTool) ProbeResult {
	writes := 0
	for _, t := range tools {
		if !t.ReadOnlyHint {
			writes++
		}
	}
	return ProbeResult{
		OK:      true,
		Tools:   len(tools),
		Writes:  writes,
		Message: fmt.Sprintf("连接成功，发现 %d 个 MCP 工具", len(tools)),
	}
}

// SaveAndVerifyConnection validates required fields, probes the remote endpoint, and then encrypts & persists the connection.
func (s *AppStore) SaveAndVerifyConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput) (AppConnection, ProbeResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接名称"}
	}
	if strings.TrimSpace(in.EndpointURL) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	var existingSecret string
	if strings.TrimSpace(in.ConnectionID) != "" {
		_, plain, err := s.DecryptConnectionSecret(ctx, caller, in.ConnectionID)
		if err != nil {
			return AppConnection{}, ProbeResult{}, err
		}
		existingSecret = plain
		if in.Secret != nil && strings.TrimSpace(*in.Secret) == "" {
			// Preserve existing secret when edit form leaves token blank
			in.Secret = nil
		}
	}
	probeRes, err := s.ProbeConnection(ctx, in, existingSecret)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	conn, err := s.SaveConnection(ctx, caller, in)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	return conn, probeRes, nil
}

func (s *AppStore) GetConnection(ctx context.Context, caller tenant.Principal, connID string) (AppConnection, error) {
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
	if c.OrgID != caller.OrgID || c.UserID != caller.UserID {
		return AppConnection{}, tenant.ErrForbidden
	}
	return c, nil
}

// DecryptConnectionSecret decrypts the stored secret strictly inside the Control Plane for an outbound
// Git Forge or MCP call. Plaintext is NEVER sent over RPC or into a Runner/Sandbox.
func (s *AppStore) DecryptConnectionSecret(ctx context.Context, caller tenant.Principal, connID string) (AppConnection, string, error) {
	c, err := s.GetConnection(ctx, caller, connID)
	if err != nil {
		return AppConnection{}, "", err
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

func (s *AppStore) ListConnections(ctx context.Context, caller tenant.Principal) ([]AppConnection, error) {
	var rows []controldb.AppConnectionRecord
	if err := s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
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

func (s *AppStore) DeleteConnection(ctx context.Context, caller tenant.Principal, connID string) error {
	if _, err := s.GetConnection(ctx, caller, connID); err != nil {
		return err
	}
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("connection_id = ? AND org_id = ? AND user_id = ?", connID, caller.OrgID, caller.UserID).
			Delete(&controldb.BotAppGrantRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("connection_id = ? AND org_id = ? AND user_id = ?", connID, caller.OrgID, caller.UserID).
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

// Remove standing approvals with the grant. Reconnecting an app must not
// silently restore approvals granted before access was revoked.
func (s *AppStore) clearConnectionScopes(tx *gorm.DB, p tenant.Principal, connID, botID string) error {
	prefix := connID + ":"
	q := tx.Where("org_id = ? AND user_id = ? AND action_kind = 'mcp_call' AND substr(scope, 1, length(?)) = ?",
		p.OrgID, p.UserID, prefix, prefix)
	if botID != "" {
		q = q.Where("bot_id = ?", botID)
	}
	return q.Delete(&controldb.BotAuthorizationRecord{}).Error
}

func (s *AppStore) SaveBotGrant(ctx context.Context, caller tenant.Principal, grant BotConnectionGrant) error {
	if _, err := s.GetConnection(ctx, caller, grant.ConnectionID); err != nil {
		return err
	}
	cleanPerms := make(map[string]string)
	for k, v := range grant.ToolPerms {
		switch v {
		case PermModeAllow, PermModeAsk, PermModeDeny:
			cleanPerms[k] = v
		}
	}
	permsJSON, _ := json.Marshal(cleanPerms)
	enabledInt := 0
	if grant.Enabled {
		enabledInt = 1
	}
	nowMs := time.Now().UnixMilli()
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		rec := controldb.BotAppGrantRecord{
			BotID:         grant.BotID,
			ConnectionID:  grant.ConnectionID,
			OrgID:         caller.OrgID,
			UserID:        caller.UserID,
			Enabled:       enabledInt,
			ToolPermsJSON: string(permsJSON),
			UpdatedAtMs:   nowMs,
		}
		if err := tx.Select("*").Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "bot_id"}, {Name: "connection_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"enabled":         enabledInt,
				"tool_perms_json": string(permsJSON),
				"updated_at_ms":   nowMs,
			}),
		}).Create(&rec).Error; err != nil {
			return err
		}
		if !grant.Enabled {
			return s.clearConnectionScopes(tx, caller, grant.ConnectionID, grant.BotID)
		}
		for tool, mode := range cleanPerms {
			if mode == PermModeDeny {
				if err := tx.Where("org_id = ? AND user_id = ? AND bot_id = ? AND action_kind = 'mcp_call' AND scope = ?",
					caller.OrgID, caller.UserID, grant.BotID, grant.ConnectionID+":"+tool).
					Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *AppStore) ListBotGrants(ctx context.Context, caller tenant.Principal, botID string) ([]BotConnectionGrant, error) {
	var rows []controldb.BotAppGrantRecord
	if err := s.gdb.WithContext(ctx).
		Where("bot_id = ? AND org_id = ? AND user_id = ?", botID, caller.OrgID, caller.UserID).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]BotConnectionGrant, len(rows))
	for i, r := range rows {
		g := BotConnectionGrant{
			BotID:        r.BotID,
			ConnectionID: r.ConnectionID,
			Enabled:      r.Enabled != 0,
			UpdatedAtMs:  r.UpdatedAtMs,
		}
		_ = json.Unmarshal([]byte(r.ToolPermsJSON), &g.ToolPerms)
		out[i] = g
	}
	return out, nil
}

// LookupGrantedForgeConnection returns non-secret connection metadata for an enabled `github` or `gitea`
// connection granted to `botID` WITHOUT decrypting the stored credential from the Vault.
func (s *AppStore) LookupGrantedForgeConnection(ctx context.Context, caller tenant.Principal, botID, preferConnID string) (AppConnection, error) {
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return AppConnection{}, err
	}
	grantedSet := make(map[string]bool)
	for _, g := range grants {
		if g.Enabled {
			grantedSet[g.ConnectionID] = true
		}
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return AppConnection{}, err
	}
	for _, c := range conns {
		if c.Kind != ConnKindGitHub && c.Kind != ConnKindGitea {
			continue
		}
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if grantedSet[c.ConnectionID] {
			return c, nil
		}
	}
	return AppConnection{}, errors.New("no authorized GitHub/Gitea connection granted to this Bot (configure & grant in Connections tab)")
}

// WithGrantedForgeSecret scopes decrypted GitHub/Gitea credentials strictly to the outbound `fn` callback.
func (s *AppStore) WithGrantedForgeSecret(
	ctx context.Context,
	caller tenant.Principal,
	botID, preferConnID string,
	fn func(conn AppConnection, token string) error,
) error {
	conn, secret, err := s.FindGrantedForgeConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// FindGrantedForgeConnection finds an enabled `github` or `gitea` connection granted to `botID`
// and decrypts its credential for outbound execution.
func (s *AppStore) FindGrantedForgeConnection(ctx context.Context, caller tenant.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedForgeConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}

// LookupGrantedCoderConnection returns non-secret metadata for an enabled `coder` connection
// granted to `botID` (or user-scoped when `botID == ""`) WITHOUT decrypting the Vault ciphertext.
func (s *AppStore) LookupGrantedCoderConnection(ctx context.Context, caller tenant.Principal, botID, preferConnID string) (AppConnection, error) {
	grantedSet := make(map[string]bool)
	if strings.TrimSpace(botID) != "" {
		grants, err := s.ListBotGrants(ctx, caller, botID)
		if err != nil {
			return AppConnection{}, err
		}
		for _, g := range grants {
			if g.Enabled {
				grantedSet[g.ConnectionID] = true
			}
		}
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return AppConnection{}, err
	}
	for _, c := range conns {
		if c.Kind != ConnKindCoder {
			continue
		}
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if strings.TrimSpace(botID) == "" || grantedSet[c.ConnectionID] {
			return c, nil
		}
	}
	return AppConnection{}, errors.New("no authorized K8s Coder connection found (connect your personal Coder token in Connections tab)")
}

// WithGrantedCoderSecret scopes decrypted Coder credentials strictly to the outbound `fn` callback.
func (s *AppStore) WithGrantedCoderSecret(
	ctx context.Context,
	caller tenant.Principal,
	botID, preferConnID string,
	fn func(conn AppConnection, token string) error,
) error {
	conn, secret, err := s.FindGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// FindGrantedCoderConnection locates an enabled `coder` connection granted to `botID`
// (or falls back to the user's sole Coder connection when `botID == ""`).
func (s *AppStore) FindGrantedCoderConnection(ctx context.Context, caller tenant.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}
