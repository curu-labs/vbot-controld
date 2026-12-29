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

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// 内置连接类型只有这两种；其余类型（github、gitea……）都来自 hub 目录声明。
	ConnKindMCPHTTP = "mcp_http"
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

// AppConnection represents a user's encrypted credential & endpoint binding
// (`mcp_http`, `coder`, or a hub-declared kind such as `github`) stored strictly inside the Control Plane.
type AppConnection struct {
	ConnectionID string            `json:"connection_id"`
	UserID       string            `json:"user_id"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug"`
	Kind         string            `json:"kind"`         // mcp_http | coder | hub 声明的类型
	EndpointURL  string            `json:"endpoint_url"` // 平台真实地址（插件连接也存真实地址，工具服务地址单独存）
	AuthHeader   string            `json:"auth_header"`
	AuthPrefix   string            `json:"auth_prefix"`
	Headers      map[string]string `json:"headers,omitempty"`
	HasSecret    bool              `json:"has_secret"`
	SecretMask   string            `json:"secret_mask,omitempty"`
	Status       string            `json:"status"` // ok | expired | error
	CreatedAtMs  int64             `json:"created_at_ms"`
	UpdatedAtMs  int64             `json:"updated_at_ms"`
	// ToolServiceURL 是用户自己改过的插件 MCP 服务地址，为空表示用 hub 声明的默认地址。
	ToolServiceURL string `json:"tool_service_url,omitempty"`
	secretCipher   string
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
	// ToolServiceURL：nil 表示保持原值；空字符串表示改回 hub 声明的默认地址。只对插件连接有效。
	ToolServiceURL *string `json:"tool_service_url,omitempty"`
}

type BotConnectionGrant struct {
	BotID        string            `json:"bot_id"`
	ConnectionID string            `json:"connection_id"`
	Enabled      bool              `json:"enabled"`
	ToolPerms    map[string]string `json:"tool_perms,omitempty"` // toolName（或通配 "*"）-> allow | ask | deny | default
	UpdatedAtMs  int64             `json:"updated_at_ms"`
}

type RemoteMcpTool struct {
	Name         string          `json:"name"`
	ExposedName  string          `json:"exposed_name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	ReadOnlyHint bool            `json:"read_only"`
	// Destructive 是工具服务明确标注的 destructiveHint: true。
	Destructive bool   `json:"destructive,omitempty"`
	Effective   string `json:"effective_mode"` // allow | ask | deny
	// AlwaysConfirm：插件声明必须确认或工具标为危险操作，每次调用都要用户确认，不能自动放行或记住。
	AlwaysConfirm bool `json:"always_confirm,omitempty"`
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
	// AlwaysConfirm：每次调用都必须由用户确认，"自动"模式和常驻授权都绕不过去。
	AlwaysConfirm bool
	// Plugin 表示这是 hub 声明的插件工具服务（不是用户自己填的 MCP 直连）。
	Plugin bool
	// Choices 只有别名工具才有：同一别名下所有已授权的连接，按连接创建顺序排列，第一个是默认。
	Choices []ResolvedMcpRoute
}

// AppStore manages multi-user encrypted connections, per-Bot grants, and Streamable HTTP MCP sessions.
type AppStore struct {
	gdb             *gorm.DB
	vault           *vault.Vault
	allowPrivate    bool
	trustedCoderURL string
	httpClient      *http.Client
	// trustedToolClient 只用于访问 hub / 管理员声明的插件工具服务（见 resolveMcpTarget）。
	trustedToolClient *http.Client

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
	client       *http.Client // nil 时用 AppStore.httpClient（带 SSRF 防护）
	sessionID    string
	ready        bool
}

// NewAppStore constructs an AppStore backed directly by a migrated `*gorm.DB`.
// WithTx returns a view of the store whose queries all run inside tx (see bot.SQLStore.WithTx).
func (s *AppStore) WithTx(tx *gorm.DB) *AppStore {
	return &AppStore{
		gdb: tx, vault: s.vault, allowPrivate: s.allowPrivate, trustedCoderURL: s.trustedCoderURL,
		httpClient: s.httpClient, trustedToolClient: s.trustedToolClient, cursorEndpoints: s.cursorEndpoints,
	}
}

func NewAppStore(gdb *gorm.DB, v *vault.Vault, allowPrivate bool) (*AppStore, error) {
	if gdb == nil {
		return nil, errors.New("app store requires non-nil *gorm.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	return &AppStore{
		gdb:               gdb,
		vault:             v,
		allowPrivate:      allowPrivate,
		httpClient:        ssrf.NewSafeHTTPClient(45*time.Second, allowPrivate),
		trustedToolClient: newTrustedToolClient(),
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

		ToolServiceURL: rec.ToolServiceURL,
	}
	_ = json.Unmarshal([]byte(rec.HeadersJSON), &c.Headers)
	return c
}

// normalizedConnection 是校验并补齐默认值之后的连接字段。
// 默认值规则：内置的 mcp_http / coder 写在代码里，其余类型一律照 hub 目录声明办。
type normalizedConnection struct {
	kind       string
	name       string
	endpoint   string
	authHeader string
	authPrefix string
	decl       CatalogApp // hub 声明，declared 为 true 时有效
	declared   bool
}

func (s *AppStore) normalizeConnectionInput(ctx context.Context, in SaveConnectionInput) (normalizedConnection, error) {
	n := normalizedConnection{kind: strings.ToLower(strings.TrimSpace(in.Kind))}
	if !isBuiltinKind(n.kind) {
		n.decl, n.declared = s.declarationForKind(ctx, in.Slug, n.kind)
		if !n.declared {
			return n, ValidationError{Msg: fmt.Sprintf("不支持的连接类型 %q（应用目录里没有声明这种类型）", in.Kind)}
		}
	}

	n.name = strings.TrimSpace(in.Name)
	if n.name == "" {
		switch {
		case n.declared:
			n.name = n.decl.Title
		case n.kind == ConnKindCoder:
			n.name = "K8s Coder"
		}
	}

	n.endpoint = strings.TrimSpace(in.EndpointURL)
	if n.endpoint == "" {
		switch {
		case n.declared:
			n.endpoint = strings.TrimSpace(n.decl.EndpointURL)
		case n.kind == ConnKindCoder:
			n.endpoint = s.trustedCoderURL
		}
	}

	n.authHeader = strings.TrimSpace(in.AuthHeader)
	if n.authHeader == "" {
		switch {
		case n.kind == ConnKindCoder:
			n.authHeader = "Coder-Session-Token"
		case n.declared && strings.TrimSpace(n.decl.TokenHeader) != "":
			n.authHeader = strings.TrimSpace(n.decl.TokenHeader)
		default:
			n.authHeader = "Authorization"
		}
	}
	if IsReservedHeader(n.authHeader) {
		return n, ValidationError{Msg: fmt.Sprintf("请求头 %q 为系统保留头，不可覆盖", n.authHeader)}
	}

	switch {
	case in.AuthPrefix != nil:
		n.authPrefix = *in.AuthPrefix
	case n.declared:
		n.authPrefix = n.decl.TokenPrefix
	case n.kind == ConnKindCoder:
		n.authPrefix = ""
	default:
		n.authPrefix = "Bearer "
	}
	return n, nil
}

// allowPrivateFor 判断这个地址能否是内网地址：全局开关打开，或者就是平台配置的可信 Coder 地址。
func (s *AppStore) allowPrivateFor(kind, endpoint string) bool {
	return s.allowPrivate || (kind == ConnKindCoder && s.trustedCoderURL != "" && strings.EqualFold(strings.TrimRight(endpoint, "/"), s.trustedCoderURL))
}

// resolveToolServiceURL 算出要存的插件工具服务地址：与 hub 默认值相同时存空，以后跟着 hub 声明走。
func (s *AppStore) resolveToolServiceURL(n normalizedConnection, current string, in *string) (string, error) {
	if in == nil {
		return current, nil
	}
	v := strings.TrimRight(strings.TrimSpace(*in), "/")
	if v == "" {
		return "", nil
	}
	if !n.declared || n.decl.Plugin == nil {
		return "", ValidationError{Msg: "只有插件连接可以设置 MCP 服务地址"}
	}
	if v == strings.TrimRight(n.decl.Plugin.ToolServiceURL, "/") {
		return "", nil
	}
	valid, err := ssrf.ValidateExternalEndpoint(v, s.allowPrivate)
	if err != nil {
		return "", ValidationError{Msg: "MCP 服务地址不合法：" + err.Error()}
	}
	return strings.TrimRight(valid, "/"), nil
}

func (s *AppStore) SaveConnection(ctx context.Context, caller auth.Principal, in SaveConnectionInput) (AppConnection, error) {
	n, err := s.normalizeConnectionInput(ctx, in)
	if err != nil {
		return AppConnection{}, err
	}
	if n.name == "" {
		return AppConnection{}, errors.New("connection name is required")
	}
	validURL, err := ssrf.ValidateExternalEndpoint(n.endpoint, s.allowPrivateFor(n.kind, n.endpoint))
	if err != nil {
		return AppConnection{}, err
	}
	validURL = strings.TrimRight(validURL, "/")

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
	toolURL := ""
	if existing != nil {
		createdAt = existing.CreatedAtMs
		secretCipher = existing.secretCipher
		secretMask = existing.SecretMask
		toolURL = existing.ToolServiceURL
	} else {
		connID = "conn_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	}
	if toolURL, err = s.resolveToolServiceURL(n, toolURL, in.ToolServiceURL); err != nil {
		return AppConnection{}, err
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

	slug := normalizeSlug(in.Slug, n.name)
	conn := AppConnection{
		ConnectionID:   connID,
		UserID:         caller.UserID,
		Name:           n.name,
		Slug:           slug,
		Kind:           n.kind,
		EndpointURL:    validURL,
		ToolServiceURL: toolURL,
		AuthHeader:     n.authHeader,
		AuthPrefix:     n.authPrefix,
		Headers:        cleanHeaders,
		HasSecret:      secretCipher != "",
		SecretMask:     secretMask,
		Status:         "ok",
		CreatedAtMs:    createdAt,
		UpdatedAtMs:    nowMs,
		secretCipher:   secretCipher,
	}

	if existing != nil {
		err = s.gdb.WithContext(ctx).
			Model(&controldb.AppConnectionRecord{}).
			Where("connection_id = ? AND user_id = ?", conn.ConnectionID, caller.UserID).
			Updates(map[string]any{
				"name":             conn.Name,
				"slug":             conn.Slug,
				"kind":             conn.Kind,
				"endpoint_url":     conn.EndpointURL,
				"tool_service_url": conn.ToolServiceURL,
				"auth_header":      conn.AuthHeader,
				"auth_prefix":      conn.AuthPrefix,
				"headers_json":     string(headersBytes),
				"secret_cipher":    conn.secretCipher,
				"secret_mask":      conn.SecretMask,
				"status":           "ok",
				"updated_at_ms":    conn.UpdatedAtMs,
			}).Error
	} else {
		rec := controldb.AppConnectionRecord{
			ConnectionID:   conn.ConnectionID,
			UserID:         conn.UserID,
			Name:           conn.Name,
			Slug:           conn.Slug,
			Kind:           conn.Kind,
			EndpointURL:    conn.EndpointURL,
			ToolServiceURL: conn.ToolServiceURL,
			AuthHeader:     conn.AuthHeader,
			AuthPrefix:     conn.AuthPrefix,
			HeadersJSON:    string(headersBytes),
			SecretCipher:   conn.secretCipher,
			SecretMask:     conn.SecretMask,
			Status:         conn.Status,
			CreatedAtMs:    conn.CreatedAtMs,
			UpdatedAtMs:    conn.UpdatedAtMs,
		}
		err = s.gdb.WithContext(ctx).Select("*").Create(&rec).Error
	}
	if err != nil {
		return AppConnection{}, err
	}
	s.invalidateSession(conn.ConnectionID)
	return conn, nil
}

// ProbeConnection validates connection fields and executes a live handshake against the remote endpoint:
// `mcp_http` lists MCP tools, `coder` checks the current user, hub-declared kinds GET the declared probe path.
func (s *AppStore) ProbeConnection(ctx context.Context, in SaveConnectionInput, existingSecret string) (ProbeResult, error) {
	n, err := s.normalizeConnectionInput(ctx, in)
	if err != nil {
		return ProbeResult{}, err
	}
	if n.endpoint == "" {
		return ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	if isPlaceholderEndpoint(n.endpoint) {
		return ProbeResult{}, ValidationError{Msg: "请填写实际可用的服务地址（当前为示例占位地址）"}
	}
	validURL, err := ssrf.ValidateExternalEndpoint(n.endpoint, s.allowPrivateFor(n.kind, n.endpoint))
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务地址不合法：" + err.Error()}
	}
	validURL = strings.TrimRight(validURL, "/")

	secret := strings.TrimSpace(existingSecret)
	if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
		secret = strings.TrimSpace(*in.Secret)
	}
	if (n.kind == ConnKindCoder || (n.declared && n.decl.AuthType != "none")) && secret == "" {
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
		Name:        n.name,
		Slug:        normalizeSlug(in.Slug, n.name),
		Kind:        n.kind,
		EndpointURL: validURL,
		AuthHeader:  n.authHeader,
		AuthPrefix:  n.authPrefix,
		Headers:     cleanHeaders,
	}
	headers := buildConnectionHeaders(tempConn, secret)

	if n.kind == ConnKindMCPHTTP {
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
		}, nil
	}

	var probeURL string
	if n.kind == ConnKindCoder {
		probeURL = validURL + "/api/v2/users/me"
	} else {
		spec := n.decl.Connection
		if spec == nil || spec.ProbePath == "" {
			return ProbeResult{OK: true, Message: "该应用没有声明连通性检查，已跳过在线校验"}, nil
		}
		base := validURL
		if spec.APIPath != "" && !strings.HasSuffix(base, spec.APIPath) {
			base += spec.APIPath
		}
		probeURL = base + spec.ProbePath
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
	return ProbeResult{OK: true, Message: "凭据与服务连通性校验通过"}, nil
}

// SaveAndVerifyConnection validates required fields, probes the remote endpoint, and then encrypts & persists the connection.
func (s *AppStore) SaveAndVerifyConnection(ctx context.Context, caller auth.Principal, in SaveConnectionInput) (AppConnection, ProbeResult, error) {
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

// DecryptConnectionSecret decrypts the stored secret strictly inside the Control Plane for an outbound
// Git Forge or MCP call. Plaintext is NEVER sent over RPC or into a Runner/Sandbox.
func (s *AppStore) DecryptConnectionSecret(ctx context.Context, caller auth.Principal, connID string) (AppConnection, string, error) {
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

// Remove standing approvals with the grant. Reconnecting an app must not
// silently restore approvals granted before access was revoked.
func (s *AppStore) clearConnectionScopes(tx *gorm.DB, p auth.Principal, connID, botID string) error {
	prefix := connID + ":"
	q := tx.Where("user_id = ? AND action_kind = 'mcp_call' AND substr(scope, 1, length(?)) = ?",
		p.UserID, prefix, prefix)
	if botID != "" {
		q = q.Where("bot_id = ?", botID)
	}
	return q.Delete(&controldb.BotAuthorizationRecord{}).Error
}

func (s *AppStore) SaveBotGrant(ctx context.Context, caller auth.Principal, grant BotConnectionGrant) error {
	if _, err := s.GetConnection(ctx, caller, grant.ConnectionID); err != nil {
		return err
	}
	cleanPerms := make(map[string]string)
	for k, v := range grant.ToolPerms {
		switch v {
		case PermModeAllow, PermModeAsk, PermModeDeny, PermModeSelected:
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
		// 被关掉的工具（单独设成 deny，或没单独设置而通配 "*" 是 deny）一并清掉常驻授权。
		prefix := grant.ConnectionID + ":"
		var scopes []controldb.BotAuthorizationRecord
		if err := tx.Where("user_id = ? AND bot_id = ? AND action_kind = 'mcp_call' AND substr(scope, 1, length(?)) = ?",
			caller.UserID, grant.BotID, prefix, prefix).Find(&scopes).Error; err != nil {
			return err
		}
		for _, sc := range scopes {
			if ToolPermFor(cleanPerms, strings.TrimPrefix(sc.Scope, prefix)) != PermModeDeny {
				continue
			}
			if err := tx.Where("user_id = ? AND bot_id = ? AND action_kind = 'mcp_call' AND scope = ?",
				caller.UserID, grant.BotID, sc.Scope).
				Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *AppStore) ListBotGrants(ctx context.Context, caller auth.Principal, botID string) ([]BotConnectionGrant, error) {
	var rows []controldb.BotAppGrantRecord
	if err := s.gdb.WithContext(ctx).
		Where("bot_id = ? AND user_id = ?", botID, caller.UserID).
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

// LookupGrantedCodeHostConnection returns non-secret metadata for an enabled connection granted to `botID`
// whose hub declaration `provides` contains `code_host` (vcoder 派单用), WITHOUT decrypting the credential.
func (s *AppStore) LookupGrantedCodeHostConnection(ctx context.Context, caller auth.Principal, botID string) (AppConnection, error) {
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
		if !grantedSet[c.ConnectionID] {
			continue
		}
		if decl, ok := s.connectionDeclaration(ctx, c); ok && decl.ProvidesCapability(ProvidesCodeHost) {
			return c, nil
		}
	}
	return AppConnection{}, errors.New("no code host connection granted to this Bot (connect and grant a code review plugin such as GitHub or Gitea)")
}

// FindGrantedCodeHostConnection finds the code host connection granted to `botID` and decrypts its credential
// strictly inside the Control Plane for the outbound vcoder dispatch.
func (s *AppStore) FindGrantedCodeHostConnection(ctx context.Context, caller auth.Principal, botID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedCodeHostConnection(ctx, caller, botID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}

// LookupGrantedCoderConnection returns non-secret metadata for an enabled `coder` connection
// granted to `botID` (or user-scoped when `botID == ""`) WITHOUT decrypting the Vault ciphertext.
func (s *AppStore) LookupGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, error) {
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
	caller auth.Principal,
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
func (s *AppStore) FindGrantedCoderConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	c, err := s.LookupGrantedCoderConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return AppConnection{}, "", err
	}
	return s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
}
