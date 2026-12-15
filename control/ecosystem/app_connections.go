package ecosystem

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	ErrMCPNotGranted      = errors.New("MCP 连接或操作尚未授权给当前 Bot")
	ErrMCPCredentials     = errors.New("MCP 服务拒绝了连接凭据（401/403），请核对令牌或服务权限")
	ErrMCPUnavailable     = errors.New("MCP 服务暂时不可用，请检查服务连接或刷新工具目录")
	ErrMCPRefreshRequired = errors.New("MCP 工具目录尚未获取或已过期，请刷新已授权连接")
	ErrMCPChanged         = errors.New("MCP 连接、工具定义或授权已变化，请重新确认")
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

	// A verified save can publish the exact listing it checked without another request.
	tools     []RemoteMcpTool
	sessionID string
	revision  int64
}

// AppConnection represents a tenant user's encrypted credential & endpoint binding
// (`mcp_http`, `github`, or `gitea`) stored strictly inside the Control Plane.
type AppConnection struct {
	ConnectionID string            `json:"connection_id"`
	OrgID        string            `json:"org_id"`
	UserID       string            `json:"user_id"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug"`
	Kind         string            `json:"kind"` // mcp_http | github | gitea
	EndpointURL  string            `json:"endpoint_url"`
	AuthHeader   string            `json:"auth_header"`
	AuthPrefix   string            `json:"auth_prefix"`
	Headers      map[string]string `json:"headers,omitempty"`
	HasSecret    bool              `json:"has_secret"`
	SecretMask   string            `json:"secret_mask,omitempty"`
	Status       string            `json:"status"` // ok | expired | error
	CreatedAtMs  int64             `json:"created_at_ms"`
	UpdatedAtMs  int64             `json:"updated_at_ms"`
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
	BotID                      string            `json:"bot_id"`
	ConnectionID               string            `json:"connection_id"`
	Enabled                    bool              `json:"enabled"`
	ToolPerms                  map[string]string `json:"tool_perms,omitempty"` // toolName -> allow | ask | deny
	UpdatedAtMs                int64             `json:"updated_at_ms"`
	ExpectedConnectionRevision int64             `json:"-"`
	ExpectedGrantRevision      *int64            `json:"-"`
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
	ExposedName        string
	ConnectionID       string
	ServerSlug         string
	ServerName         string
	RemoteTool         string
	Description        string // the remote tool's own description, shown on the approval card
	Write              bool
	Mode               string // allow | ask
	Revision           string // binds pending approval to the connection, grant and operation
	ConnectionRevision int64
	GrantRevision      int64
}

// AppStore manages multi-user encrypted connections, per-Bot grants, and Streamable HTTP MCP sessions.
type AppStore struct {
	db              *sql.DB
	postgres        bool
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

// Request-scoped. Shared state is published only after an authorized refresh.
type streamableMcpSession struct {
	url       string
	sessionID string
	ready     bool
}

func NewAppStore(db *sql.DB, postgres bool, v *vault.Vault, allowPrivate bool) (*AppStore, error) {
	if db == nil {
		return nil, errors.New("app store requires non-nil *sql.DB")
	}
	if v == nil {
		v = vault.New("")
	}
	s := &AppStore{
		db:           db,
		postgres:     postgres,
		vault:        v,
		allowPrivate: allowPrivate,
		httpClient:   ssrf.NewSafeHTTPClient(45*time.Second, allowPrivate),
	}
	if err := migrations.Apply(db, postgres); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *AppStore) rebind(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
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

func (s *AppStore) SaveConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput) (AppConnection, error) {
	return s.saveConnection(ctx, caller, in, nil)
}

// A connection ID is the target of standing approvals. It cannot be repointed,
// even when the caller also supplies a fresh credential.
func validateDestination(cur AppConnection, kind, endpoint string) error {
	if cur.Kind != strings.ToLower(strings.TrimSpace(kind)) || cur.EndpointURL != strings.TrimRight(strings.TrimSpace(endpoint), "/") {
		return ValidationError{Msg: "连接类型或服务地址已变化，请新建连接并单独授权"}
	}
	return nil
}

func (s *AppStore) saveConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput, probe *ProbeResult) (AppConnection, error) {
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
	} else if kind == ConnKindGitea {
		authPrefix = "token "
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
		if err := validateDestination(cur, kind, validURL); err != nil {
			return AppConnection{}, err
		}
		if probe != nil && probe.revision != cur.UpdatedAtMs {
			return AppConnection{}, ErrMCPChanged
		}
		existing = &cur
		nowMs = max(nowMs, cur.UpdatedAtMs+1)
	}

	connID := in.ConnectionID
	createdAt := nowMs
	var secretCipher any = ""
	secretMask := ""
	if existing != nil {
		createdAt = existing.CreatedAtMs
		secretCipher = nil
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
		HasSecret:    secretMask != "",
		SecretMask:   secretMask,
		Status:       "ok",
		CreatedAtMs:  createdAt,
		UpdatedAtMs:  nowMs,
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AppConnection{}, err
	}
	defer tx.Rollback()
	if existing != nil {
		headersChanged := !strings.EqualFold(existing.AuthHeader, authHeader) || existing.AuthPrefix != authPrefix || !maps.Equal(existing.Headers, cleanHeaders)
		if headersChanged && existing.HasSecret && in.Secret == nil {
			return AppConnection{}, ValidationError{Msg: "请求头配置已变化，请重新填写凭据"}
		}
		res, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE app_connections SET name=?, slug=?, auth_header=?, auth_prefix=?, headers_json=?, secret_cipher=COALESCE(?,secret_cipher), secret_mask=?, status='ok', updated_at_ms=? WHERE connection_id=? AND org_id=? AND user_id=? AND updated_at_ms=?`),
			conn.Name, conn.Slug, conn.AuthHeader, conn.AuthPrefix, string(headersBytes), secretCipher, conn.SecretMask, conn.UpdatedAtMs,
			conn.ConnectionID, caller.OrgID, caller.UserID, existing.UpdatedAtMs,
		)
		if err != nil {
			return AppConnection{}, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return AppConnection{}, ErrMCPChanged
		}
		if headersChanged || in.Secret != nil && (existing.HasSecret || conn.HasSecret) {
			// A different credential may select a different account. Keep denials,
			// but require a new authorization for the replacement account.
			if err := s.restrictGrants(ctx, tx, conn, nil); err != nil {
				return AppConnection{}, err
			}
		}
	} else {
		_, err = tx.ExecContext(
			ctx,
			s.rebind(`INSERT INTO app_connections (connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_cipher, secret_mask, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			conn.ConnectionID, conn.OrgID, conn.UserID, conn.Name, conn.Slug, conn.Kind, conn.EndpointURL,
			conn.AuthHeader, conn.AuthPrefix, string(headersBytes), secretCipher, conn.SecretMask,
			conn.Status, conn.CreatedAtMs, conn.UpdatedAtMs,
		)
		if err != nil {
			return AppConnection{}, err
		}
	}
	if conn.Kind == ConnKindMCPHTTP {
		if probe != nil {
			err = s.publishMCPTools(ctx, tx, conn, probe.sessionID, probe.tools)
		} else {
			// Keep the old definitions for comparison, never reuse an old session.
			_, err = tx.ExecContext(ctx, s.rebind(`UPDATE mcp_sessions SET session_id='', cached_at_ms=0 WHERE connection_id=?`), conn.ConnectionID)
		}
		if err != nil {
			return AppConnection{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return AppConnection{}, err
	}
	return conn, nil
}

// probeConnection validates connection fields and executes a live handshake against the remote MCP / Forge / Coder endpoint.
func (s *AppStore) probeConnection(ctx context.Context, in SaveConnectionInput, existingSecret string) (ProbeResult, error) {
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
	} else if kind == ConnKindGitea {
		authPrefix = "token "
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

	if kind == ConnKindMCPHTTP {
		sess := &streamableMcpSession{url: validURL}
		tools, terr := s.fetchAllTools(probeCtx, sess, headers, tempConn.Slug)
		if terr != nil {
			if errors.Is(terr, ErrMCPCredentials) {
				if secret == "" {
					return ProbeResult{}, ValidationError{Msg: "该 MCP 服务需要认证凭据（对方返回 401/403），请填写访问令牌"}
				}
				return ProbeResult{}, ValidationError{Msg: "访问令牌无效或无权限（对方返回 401/403）"}
			}
			return ProbeResult{}, ValidationError{Msg: "MCP 服务连通性校验失败，请核对服务地址与协议"}
		}
		writes := 0
		for _, t := range tools {
			if !t.ReadOnlyHint {
				writes++
			}
		}
		return ProbeResult{
			OK:        true,
			Tools:     len(tools),
			tools:     tools,
			sessionID: sess.sessionID,
			Writes:    writes,
			Message:   fmt.Sprintf("连接成功，发现 %d 个 MCP 工具", len(tools)),
		}, nil
	}

	var probeURL string
	switch kind {
	case ConnKindGitHub:
		probeURL = validURL + "/user"
	case ConnKindGitea:
		base := validURL
		if !strings.HasSuffix(base, "/api/v1") {
			base += "/api/v1"
		}
		probeURL = base + "/user"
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
	resp, err := s.doBoundRequest(req)
	if err != nil {
		return ProbeResult{}, ValidationError{Msg: "服务连通性校验失败，请核对服务地址"}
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

// doBoundRequest forbids redirects, including same-host redirects to a
// different path. net/http otherwise forwards custom token headers.
func (s *AppStore) doBoundRequest(req *http.Request) (*http.Response, error) {
	client := *s.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(req)
}

// ProbeUserConnection and SaveAndVerifyConnection share the exact same
// destination and credential checks. Only the latter persists a listing.
func (s *AppStore) ProbeUserConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput) (ProbeResult, error) {
	return s.probeEdit(ctx, caller, &in)
}

func (s *AppStore) probeEdit(ctx context.Context, caller tenant.Principal, in *SaveConnectionInput) (ProbeResult, error) {
	if in.ConnectionID == "" {
		return s.probeConnection(ctx, *in, "")
	}
	cur, err := s.GetConnection(ctx, caller, in.ConnectionID)
	if err != nil {
		return ProbeResult{}, err
	}
	if strings.TrimSpace(in.Kind) == "" {
		in.Kind = cur.Kind
	}
	if strings.TrimSpace(in.EndpointURL) == "" {
		in.EndpointURL = cur.EndpointURL
	}
	if err := validateDestination(cur, in.Kind, in.EndpointURL); err != nil {
		return ProbeResult{}, err
	}
	if strings.TrimSpace(in.AuthHeader) == "" {
		in.AuthHeader = cur.AuthHeader
	}
	if in.AuthPrefix == nil {
		in.AuthPrefix = &cur.AuthPrefix
	}
	if in.Headers == nil {
		in.Headers = cur.Headers
	}
	var secret string
	if in.Secret == nil || strings.TrimSpace(*in.Secret) == "" {
		in.Secret = nil
		if cur.HasSecret && (!strings.EqualFold(cur.AuthHeader, strings.TrimSpace(in.AuthHeader)) || cur.AuthPrefix != *in.AuthPrefix || !maps.Equal(cur.Headers, in.Headers)) {
			return ProbeResult{}, ValidationError{Msg: "请求头配置已变化，请重新填写凭据"}
		}
		secret, err = s.connectionSecret(ctx, cur)
		if err != nil {
			return ProbeResult{}, err
		}
	}
	res, err := s.probeConnection(ctx, *in, secret)
	res.revision = cur.UpdatedAtMs
	return res, err
}

// SaveAndVerifyConnection validates required fields, probes the remote endpoint, and then encrypts & persists the connection.
func (s *AppStore) SaveAndVerifyConnection(ctx context.Context, caller tenant.Principal, in SaveConnectionInput) (AppConnection, ProbeResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接名称"}
	}
	if strings.TrimSpace(in.EndpointURL) == "" {
		return AppConnection{}, ProbeResult{}, ValidationError{Msg: "请填写连接服务地址"}
	}
	probeRes, err := s.probeEdit(ctx, caller, &in)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	conn, err := s.saveConnection(ctx, caller, in, &probeRes)
	if err != nil {
		return AppConnection{}, ProbeResult{}, err
	}
	return conn, probeRes, nil
}

func (s *AppStore) GetConnection(ctx context.Context, caller tenant.Principal, connID string) (AppConnection, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_mask, status, created_at_ms, updated_at_ms FROM app_connections WHERE connection_id = ?`),
		connID,
	)
	c, err := scanAppConn(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AppConnection{}, ErrConnectionNotFound
	}
	if err != nil {
		return AppConnection{}, err
	}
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
	plain, err := s.connectionSecret(ctx, c)
	if err != nil {
		return AppConnection{}, "", err
	}
	return c, plain, nil
}

// Only an authorized outbound operation may read ciphertext. The metadata
// snapshot must still identify the same version when the credential is read.
func (s *AppStore) connectionSecret(ctx context.Context, c AppConnection) (string, error) {
	var cipher string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT secret_cipher FROM app_connections WHERE connection_id=? AND org_id=? AND user_id=? AND updated_at_ms=?`), c.ConnectionID, c.OrgID, c.UserID, c.UpdatedAtMs).Scan(&cipher)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrMCPChanged
	}
	if err != nil || cipher == "" {
		return "", err
	}
	return s.vault.Decrypt(cipher)
}

func (s *AppStore) ListConnections(ctx context.Context, caller tenant.Principal) ([]AppConnection, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_mask, status, created_at_ms, updated_at_ms FROM app_connections WHERE org_id = ? AND user_id = ? ORDER BY created_at_ms ASC`),
		caller.OrgID, caller.UserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppConnection{}
	for rows.Next() {
		c, err := scanAppConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *AppStore) DeleteConnection(ctx context.Context, caller tenant.Principal, connID string) error {
	if _, err := s.GetConnection(ctx, caller, connID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`DELETE FROM bot_app_grants WHERE connection_id = ? AND org_id = ? AND user_id = ?`,
		`DELETE FROM app_connections WHERE connection_id = ? AND org_id = ? AND user_id = ?`,
	} {
		if _, err = tx.ExecContext(ctx, s.rebind(stmt), connID, caller.OrgID, caller.UserID); err != nil {
			return err
		}
	}
	if err := s.clearConnectionScopes(ctx, tx, caller, connID, ""); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM mcp_sessions WHERE connection_id=?`), connID); err != nil {
		return err
	}
	return tx.Commit()
}

// Remove standing approvals with the grant. Reconnecting an app must not
// silently restore approvals granted before access was revoked.
func (s *AppStore) clearConnectionScopes(ctx context.Context, tx *sql.Tx, p tenant.Principal, connID, botID string) error {
	prefix := connID + ":"
	q := `DELETE FROM bot_authorizations WHERE org_id=? AND user_id=? AND action_kind='mcp_call' AND substr(scope,1,length(?))=?`
	args := []any{p.OrgID, p.UserID, prefix, prefix}
	if botID != "" {
		q += " AND bot_id=?"
		args = append(args, botID)
	}
	_, err := tx.ExecContext(ctx, s.rebind(q), args...)
	return err
}

// SaveBotGrant preserves explicit denials when a broad grant contains no tool policy.
func (s *AppStore) SaveBotGrant(ctx context.Context, caller tenant.Principal, grant BotConnectionGrant) error {
	conn, err := s.GetConnection(ctx, caller, grant.ConnectionID)
	if err != nil {
		return err
	}
	if grant.BotID == "" || (grant.ExpectedConnectionRevision != 0 && grant.ExpectedConnectionRevision != conn.UpdatedAtMs) {
		return ErrMCPChanged
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize with credential edits and tools/list publication on every pod.
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE app_connections SET status=status WHERE org_id=? AND user_id=? AND connection_id=? AND updated_at_ms=?`), caller.OrgID, caller.UserID, conn.ConnectionID, conn.UpdatedAtMs)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrMCPChanged
	}
	var prev string
	var stamp int64
	err = tx.QueryRowContext(ctx, s.rebind(`SELECT tool_perms_json,updated_at_ms FROM bot_app_grants WHERE bot_id=? AND connection_id=? AND org_id=? AND user_id=?`), grant.BotID, grant.ConnectionID, caller.OrgID, caller.UserID).Scan(&prev, &stamp)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if grant.ExpectedGrantRevision != nil && *grant.ExpectedGrantRevision != stamp {
		return ErrMCPChanged
	}
	previous := make(map[string]string)
	if prev != "" {
		if err := json.Unmarshal([]byte(prev), &previous); err != nil {
			return err
		}
	}
	tools, cacheErr := s.cachedTools(ctx, tx, conn)
	known := make(map[string]bool, len(tools))
	for _, t := range tools {
		known[t.Name] = true
	}
	perms := make(map[string]string)
	// A global on/off switch is not a request to discard tool-level rules.
	for k, v := range previous {
		if grant.ToolPerms == nil || v == PermModeDeny {
			perms[k] = v
		}
	}
	for k, v := range grant.ToolPerms {
		switch v {
		case PermModeAllow:
			if grant.Enabled && conn.Kind == ConnKindMCPHTTP && !known[k] {
				if cacheErr != nil {
					return cacheErr
				}
				return ValidationError{Msg: "不能自动授权未知 MCP 操作，请先刷新工具列表"}
			}
		case PermModeAsk, PermModeDeny:
		default:
			return ValidationError{Msg: "工具权限必须为 allow、ask 或 deny"}
		}
		perms[k] = v
	}
	if !grant.Enabled {
		for k, v := range perms {
			if v == PermModeAllow {
				delete(perms, k)
			}
		}
	}
	permsJSON, _ := json.Marshal(perms)
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO bot_app_grants(bot_id,connection_id,org_id,user_id,enabled,tool_perms_json,updated_at_ms)
        VALUES (?,?,?,?,?,?,?) ON CONFLICT(bot_id,connection_id) DO UPDATE SET enabled=EXCLUDED.enabled,tool_perms_json=EXCLUDED.tool_perms_json,updated_at_ms=EXCLUDED.updated_at_ms`),
		grant.BotID, grant.ConnectionID, caller.OrgID, caller.UserID, boolInt(grant.Enabled), string(permsJSON), max(time.Now().UnixMilli(), stamp+1))
	if err != nil {
		return err
	}
	if !grant.Enabled {
		if err := s.clearConnectionScopes(ctx, tx, caller, grant.ConnectionID, grant.BotID); err != nil {
			return err
		}
	} else {
		for tool, mode := range perms {
			if mode == PermModeDeny || (mode == PermModeAsk && previous[tool] != PermModeAsk) {
				if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM bot_authorizations WHERE org_id=? AND user_id=? AND bot_id=? AND action_kind='mcp_call' AND scope=?`), caller.OrgID, caller.UserID, grant.BotID, grant.ConnectionID+":"+tool); err != nil {
					return err
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// OAuth and legacy imports may have no snapshot yet. A user's actual
	// grant may warm it once. An offline service does not revoke the grant.
	if grant.Enabled && errors.Is(cacheErr, ErrMCPRefreshRequired) {
		refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		_, _ = s.RefreshGrantedMCP(refreshCtx, caller, grant.BotID, grant.ConnectionID)
	}
	return nil
}

func (s *AppStore) ListBotGrants(ctx context.Context, caller tenant.Principal, botID string) ([]BotConnectionGrant, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT bot_id, connection_id, enabled, tool_perms_json, updated_at_ms FROM bot_app_grants WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		botID, caller.OrgID, caller.UserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BotConnectionGrant{}
	for rows.Next() {
		var g BotConnectionGrant
		var en int
		var rawPerms string
		if err := rows.Scan(&g.BotID, &g.ConnectionID, &en, &rawPerms, &g.UpdatedAtMs); err != nil {
			return nil, err
		}
		g.Enabled = en != 0
		_ = json.Unmarshal([]byte(rawPerms), &g.ToolPerms)
		out = append(out, g)
	}
	return out, rows.Err()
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

type appConnScanner interface {
	Scan(dest ...any) error
}

func scanAppConn(r appConnScanner) (AppConnection, error) {
	var c AppConnection
	var headersRaw string
	err := r.Scan(
		&c.ConnectionID, &c.OrgID, &c.UserID,
		&c.Name, &c.Slug, &c.Kind, &c.EndpointURL,
		&c.AuthHeader, &c.AuthPrefix, &headersRaw,
		&c.SecretMask, &c.Status,
		&c.CreatedAtMs, &c.UpdatedAtMs,
	)
	if err != nil {
		return AppConnection{}, err
	}
	c.HasSecret = c.SecretMask != ""
	_ = json.Unmarshal([]byte(headersRaw), &c.Headers)
	return c, nil
}
