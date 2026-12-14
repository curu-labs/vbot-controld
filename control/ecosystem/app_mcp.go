package ecosystem

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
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
	secretCipher string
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

type streamableMcpSession struct {
	mu           sync.Mutex
	connectionID string
	url          string
	sessionID    string
	ready        bool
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
		_, err = s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE app_connections SET name=?, slug=?, kind=?, endpoint_url=?, auth_header=?, auth_prefix=?, headers_json=?, secret_cipher=?, secret_mask=?, status='ok', updated_at_ms=? WHERE connection_id=? AND org_id=? AND user_id=?`),
			conn.Name, conn.Slug, conn.Kind, conn.EndpointURL, conn.AuthHeader, conn.AuthPrefix,
			string(headersBytes), conn.secretCipher, conn.SecretMask, conn.UpdatedAtMs,
			conn.ConnectionID, caller.OrgID, caller.UserID,
		)
	} else {
		_, err = s.db.ExecContext(
			ctx,
			s.rebind(`INSERT INTO app_connections (connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_cipher, secret_mask, status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			conn.ConnectionID, conn.OrgID, conn.UserID, conn.Name, conn.Slug, conn.Kind, conn.EndpointURL,
			conn.AuthHeader, conn.AuthPrefix, string(headersBytes), conn.secretCipher, conn.SecretMask,
			conn.Status, conn.CreatedAtMs, conn.UpdatedAtMs,
		)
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
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_cipher, secret_mask, status, created_at_ms, updated_at_ms FROM app_connections WHERE connection_id = ?`),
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
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT connection_id, org_id, user_id, name, slug, kind, endpoint_url, auth_header, auth_prefix, headers_json, secret_cipher, secret_mask, status, created_at_ms, updated_at_ms FROM app_connections WHERE org_id = ? AND user_id = ? ORDER BY created_at_ms ASC`),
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
	if err := tx.Commit(); err != nil {
		return err
	}
	s.invalidateSession(connID)
	return nil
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_app_grants (bot_id, connection_id, org_id, user_id, enabled, tool_perms_json, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (bot_id, connection_id) DO UPDATE SET enabled = EXCLUDED.enabled, tool_perms_json = EXCLUDED.tool_perms_json, updated_at_ms = EXCLUDED.updated_at_ms`),
		grant.BotID, grant.ConnectionID, caller.OrgID, caller.UserID, enabledInt, string(permsJSON), nowMs,
	)
	if err != nil {
		return err
	}
	if !grant.Enabled {
		if err = s.clearConnectionScopes(ctx, tx, caller, grant.ConnectionID, grant.BotID); err != nil {
			return err
		}
	} else {
		for tool, mode := range cleanPerms {
			if mode == PermModeDeny {
				if _, err = tx.ExecContext(ctx, s.rebind(`DELETE FROM bot_authorizations WHERE org_id=? AND user_id=? AND bot_id=? AND action_kind='mcp_call' AND scope=?`), caller.OrgID, caller.UserID, grant.BotID, grant.ConnectionID+":"+tool); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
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

func EffectiveMcpToolMode(explicit string, readOnlyHint bool) string {
	switch explicit {
	case PermModeAllow, PermModeAsk, PermModeDeny:
		return explicit
	}
	if readOnlyHint {
		return PermModeAllow
	}
	return PermModeAsk
}

// DiscoverTools queries (or returns SQL-cached) `tools/list` from a `mcp_http` connection.
func (s *AppStore) DiscoverTools(ctx context.Context, caller tenant.Principal, connID string, forceRefresh bool) ([]RemoteMcpTool, error) {
	conn, secret, err := s.DecryptConnectionSecret(ctx, caller, connID)
	if err != nil {
		return nil, err
	}
	if conn.Kind != ConnKindMCPHTTP {
		return []RemoteMcpTool{}, nil
	}
	if !forceRefresh {
		if _, _, cachedTools, cachedAtMs, ok := s.loadMcpSession(ctx, conn.ConnectionID, conn.EndpointURL); ok && cachedAtMs > 0 && time.Since(time.UnixMilli(cachedAtMs)) < mcpToolCacheTTL {
			return cachedTools, nil
		}
	}

	sess := s.getOrCreateSession(conn)
	headers := buildConnectionHeaders(conn, secret)
	tools, err := s.fetchAllTools(ctx, sess, headers, conn.Slug)
	if err != nil {
		if errors.Is(err, errMcpUnauthorized) {
			_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE app_connections SET status='expired' WHERE connection_id=?`), connID)
		}
		return nil, err
	}
	s.saveMcpToolsCache(ctx, conn.ConnectionID, conn.EndpointURL, sess.currentSessionID(), tools)
	return tools, nil
}

// ResolveBotMcpTools returns LLM `ToolSpec`s and `ResolvedMcpRoute`s for all `mcp_http` connections
// granted to `botID`. Tools with `deny` mode are omitted; write tools default to `ask`.
func (s *AppStore) ResolveBotMcpTools(ctx context.Context, caller tenant.Principal, botID string) ([]llm.ToolSpec, map[string]ResolvedMcpRoute) {
	routes := make(map[string]ResolvedMcpRoute)
	if s == nil || botID == "" {
		return nil, routes
	}
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil || len(grants) == 0 {
		return nil, routes
	}
	var specs []llm.ToolSpec
	usedNames := make(map[string]bool)
	for _, g := range grants {
		if !g.Enabled {
			continue
		}
		conn, err := s.GetConnection(ctx, caller, g.ConnectionID)
		if err != nil || conn.Kind != ConnKindMCPHTTP {
			continue
		}
		tools, err := s.DiscoverTools(ctx, caller, conn.ConnectionID, false)
		if err != nil {
			continue
		}
		for _, t := range tools {
			mode := EffectiveMcpToolMode(g.ToolPerms[t.Name], t.ReadOnlyHint)
			if mode == PermModeDeny {
				continue
			}
			exposed := deduplicateToolName(ExposedMcpToolName(conn.Slug, t.Name), usedNames)
			usedNames[exposed] = true
			schema := t.InputSchema
			if len(schema) == 0 || string(schema) == "null" {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			specs = append(specs, llm.ToolSpec{
				Name:        exposed,
				Description: fmt.Sprintf("[MCP:%s] %s", conn.Name, t.Description),
				InputSchema: schema,
			})
			routes[exposed] = ResolvedMcpRoute{
				ExposedName:  exposed,
				ConnectionID: conn.ConnectionID,
				ServerSlug:   conn.Slug,
				ServerName:   conn.Name,
				RemoteTool:   t.Name,
				Description:  t.Description,
				Write:        !t.ReadOnlyHint,
				Mode:         mode,
			}
		}
	}
	return specs, routes
}

// CallGrantedMcpTool invokes a remote Streamable HTTP MCP tool using the user's encrypted credential
// strictly from the Control Plane, re-verifying grant status at execution time.
func (s *AppStore) CallGrantedMcpTool(ctx context.Context, caller tenant.Principal, botID string, route ResolvedMcpRoute, rawArgs json.RawMessage) (string, bool, error) {
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return "", true, err
	}
	var matched *BotConnectionGrant
	for i := range grants {
		if grants[i].ConnectionID == route.ConnectionID && grants[i].Enabled {
			matched = &grants[i]
			break
		}
	}
	if matched == nil {
		return fmt.Sprintf("MCP connection %q is no longer granted to this Bot.", route.ServerName), true, nil
	}
	if EffectiveMcpToolMode(matched.ToolPerms[route.RemoteTool], !route.Write) == PermModeDeny {
		return fmt.Sprintf("Tool %q on %q has been disabled by user policy.", route.RemoteTool, route.ServerName), true, nil
	}

	conn, secret, err := s.DecryptConnectionSecret(ctx, caller, route.ConnectionID)
	if err != nil {
		return "", true, err
	}
	sess := s.getOrCreateSession(conn)
	headers := buildConnectionHeaders(conn, secret)

	argsPayload := json.RawMessage(`{}`)
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if !json.Valid(rawArgs) {
			return "", true, errors.New("invalid MCP tool JSON arguments")
		}
		argsPayload = rawArgs
	}

	resRaw, err := s.callSessionRPC(ctx, sess, headers, "tools/call", map[string]any{
		"name":      route.RemoteTool,
		"arguments": argsPayload,
	})
	if err != nil {
		if errors.Is(err, errMcpUnauthorized) {
			_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE app_connections SET status='expired' WHERE connection_id=?`), conn.ConnectionID)
			return fmt.Sprintf("MCP connection %q credential is unauthorized or expired; please update it in Connections settings.", conn.Name), true, nil
		}
		return "", true, err
	}

	var parsed struct {
		IsError           bool            `json:"isError"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Resource json.RawMessage `json:"resource"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resRaw, &parsed); err != nil {
		return string(resRaw), false, nil
	}
	var out []string
	for _, c := range parsed.Content {
		switch {
		case c.Text != "":
			out = append(out, c.Text)
		case len(c.Resource) > 0:
			out = append(out, string(c.Resource))
		}
	}
	if len(out) == 0 && len(parsed.StructuredContent) > 0 {
		out = append(out, string(parsed.StructuredContent))
	}
	return strings.Join(out, "\n"), parsed.IsError, nil
}

func (s *AppStore) getOrCreateSession(conn AppConnection) *streamableMcpSession {
	return &streamableMcpSession{
		connectionID: conn.ConnectionID,
		url:          conn.EndpointURL,
	}
}

func (sess *streamableMcpSession) currentSessionID() string {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.sessionID
}

func (s *AppStore) loadMcpSession(ctx context.Context, connID, endpointURL string) (sessionID string, ready bool, tools []RemoteMcpTool, cachedAtMs int64, ok bool) {
	if strings.TrimSpace(connID) == "" {
		return "", false, nil, 0, false
	}
	var dbURL, dbSID, toolsRaw string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT endpoint_url, session_id, tools_json, cached_at_ms FROM mcp_sessions WHERE connection_id = ?`),
		connID,
	).Scan(&dbURL, &dbSID, &toolsRaw, &cachedAtMs)
	if err != nil || dbURL != endpointURL {
		return "", false, nil, 0, false
	}
	if toolsRaw != "" {
		var parsed []RemoteMcpTool
		if json.Unmarshal([]byte(toolsRaw), &parsed) == nil {
			tools = parsed
		} else {
			cachedAtMs = 0
		}
	}
	return dbSID, true, tools, cachedAtMs, true
}

func (s *AppStore) saveMcpSession(ctx context.Context, connID, endpointURL, sessionID string) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	nowMs := time.Now().UnixMilli()
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO mcp_sessions (connection_id, endpoint_url, session_id, tools_json, cached_at_ms, updated_at_ms)
			VALUES (?, ?, ?, '', 0, ?)
			ON CONFLICT (connection_id) DO UPDATE SET
				endpoint_url = EXCLUDED.endpoint_url,
				session_id = EXCLUDED.session_id,
				tools_json = CASE WHEN mcp_sessions.endpoint_url = EXCLUDED.endpoint_url THEN mcp_sessions.tools_json ELSE '' END,
				cached_at_ms = CASE WHEN mcp_sessions.endpoint_url = EXCLUDED.endpoint_url THEN mcp_sessions.cached_at_ms ELSE 0 END,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		connID, endpointURL, sessionID, nowMs,
	)
}

func (s *AppStore) saveMcpToolsCache(ctx context.Context, connID, endpointURL, sessionID string, tools []RemoteMcpTool) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	if tools == nil {
		tools = []RemoteMcpTool{}
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		return
	}
	nowMs := time.Now().UnixMilli()
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO mcp_sessions (connection_id, endpoint_url, session_id, tools_json, cached_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (connection_id) DO UPDATE SET
				endpoint_url = EXCLUDED.endpoint_url,
				session_id = CASE WHEN EXCLUDED.session_id <> '' THEN EXCLUDED.session_id ELSE mcp_sessions.session_id END,
				tools_json = EXCLUDED.tools_json,
				cached_at_ms = EXCLUDED.cached_at_ms,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		connID, endpointURL, sessionID, string(raw), nowMs, nowMs,
	)
}

func (s *AppStore) invalidateSession(connID string) {
	if strings.TrimSpace(connID) == "" {
		return
	}
	_, _ = s.db.ExecContext(context.Background(), s.rebind(`DELETE FROM mcp_sessions WHERE connection_id = ?`), connID)
}

func buildConnectionHeaders(conn AppConnection, secret string) map[string]string {
	out := make(map[string]string, len(conn.Headers)+1)
	for k, v := range conn.Headers {
		if !IsReservedHeader(k) {
			out[k] = v
		}
	}
	if secret != "" && conn.AuthHeader != "" && !IsReservedHeader(conn.AuthHeader) {
		out[conn.AuthHeader] = conn.AuthPrefix + secret
	}
	return out
}

func (s *AppStore) ensureInitialized(ctx context.Context, sess *streamableMcpSession, headers map[string]string) error {
	if sess.connectionID != "" {
		if sid, ready, _, _, ok := s.loadMcpSession(ctx, sess.connectionID, sess.url); ok && ready {
			sess.mu.Lock()
			sess.sessionID = sid
			sess.ready = true
			sess.mu.Unlock()
			return nil
		}
	} else {
		sess.mu.Lock()
		ready := sess.ready
		sess.mu.Unlock()
		if ready {
			return nil
		}
	}
	_, err := s.postStreamableRPC(ctx, sess, headers, "initialize", map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "vbot-controld", "version": "0.4.0"},
	}, false)
	if err != nil {
		return err
	}
	if _, err := s.postStreamableRPC(ctx, sess, headers, "notifications/initialized", nil, true); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.ready = true
	sid := sess.sessionID
	sess.mu.Unlock()
	if sess.connectionID != "" {
		s.saveMcpSession(ctx, sess.connectionID, sess.url, sid)
	}
	return nil
}

func (s *AppStore) callSessionRPC(ctx context.Context, sess *streamableMcpSession, headers map[string]string, method string, params any) (json.RawMessage, error) {
	if err := s.ensureInitialized(ctx, sess, headers); err != nil {
		return nil, err
	}
	res, err := s.postStreamableRPC(ctx, sess, headers, method, params, false)
	if errors.Is(err, errMcpSessionExpired) {
		if err := s.ensureInitialized(ctx, sess, headers); err != nil {
			return nil, err
		}
		res, err = s.postStreamableRPC(ctx, sess, headers, method, params, false)
	}
	return res, err
}

func (s *AppStore) postStreamableRPC(ctx context.Context, sess *streamableMcpSession, headers map[string]string, method string, params any, notify bool) (json.RawMessage, error) {
	payload := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	var reqID int64
	if !notify {
		reqID = s.nextMcpReqID.Add(1)
		payload["id"] = reqID
	}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sess.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		if !IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}

	sess.mu.Lock()
	activeSid := sess.sessionID
	sess.mu.Unlock()
	if activeSid != "" {
		req.Header.Set("Mcp-Session-Id", activeSid)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if newSid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSid != "" {
		sess.mu.Lock()
		changed := sess.sessionID != newSid
		sess.sessionID = newSid
		ready := sess.ready
		sess.mu.Unlock()
		if sess.connectionID != "" && ready && changed {
			s.saveMcpSession(ctx, sess.connectionID, sess.url, newSid)
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, errMcpUnauthorized
	}
	if resp.StatusCode == http.StatusNotFound && activeSid != "" {
		sess.mu.Lock()
		sess.sessionID = ""
		sess.ready = false
		sess.mu.Unlock()
		if sess.connectionID != "" {
			s.invalidateSession(sess.connectionID)
		}
		return nil, errMcpSessionExpired
	}
	if resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("mcp HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	if notify {
		return nil, nil
	}

	limited := io.LimitReader(resp.Body, maxMcpBodyBytes)
	var envelope struct {
		ID     *int64          `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		rawLine, sseErr := extractSSEResponse(limited, reqID)
		if sseErr != nil {
			return nil, sseErr
		}
		if err := json.Unmarshal(rawLine, &envelope); err != nil {
			return nil, err
		}
	} else {
		if err := json.NewDecoder(limited).Decode(&envelope); err != nil {
			return nil, err
		}
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("mcp error (%d): %s", envelope.Error.Code, envelope.Error.Message)
	}
	return envelope.Result, nil
}

func extractSSEResponse(r io.Reader, targetID int64) ([]byte, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var buf strings.Builder
	checkEvent := func() ([]byte, bool) {
		defer buf.Reset()
		if buf.Len() == 0 {
			return nil, false
		}
		raw := []byte(buf.String())
		var probe struct {
			ID *int64 `json:"id"`
		}
		if json.Unmarshal(raw, &probe) == nil && probe.ID != nil && *probe.ID == targetID {
			return raw, true
		}
		return nil, false
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if matched, ok := checkEvent(); ok {
				return matched, nil
			}
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(strings.TrimPrefix(after, " "))
		}
	}
	if matched, ok := checkEvent(); ok {
		return matched, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("matching JSON-RPC response not found in MCP SSE stream")
}

func (s *AppStore) fetchAllTools(ctx context.Context, sess *streamableMcpSession, headers map[string]string, slug string) ([]RemoteMcpTool, error) {
	var all []RemoteMcpTool
	cursor := ""
	for pageIdx := 0; pageIdx < 15; pageIdx++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resRaw, err := s.callSessionRPC(ctx, sess, headers, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var page struct {
			NextCursor string `json:"nextCursor"`
			Tools      []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations struct {
					ReadOnlyHint bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(resRaw, &page); err != nil {
			return nil, err
		}
		for _, t := range page.Tools {
			all = append(all, RemoteMcpTool{
				Name:         t.Name,
				ExposedName:  ExposedMcpToolName(slug, t.Name),
				Description:  t.Description,
				InputSchema:  t.InputSchema,
				ReadOnlyHint: t.Annotations.ReadOnlyHint,
				Effective:    EffectiveMcpToolMode("", t.Annotations.ReadOnlyHint),
			})
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return all, nil
}

func deduplicateToolName(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		suf := fmt.Sprintf("_%d", i)
		prefix := base
		if len(prefix)+len(suf) > 64 {
			prefix = prefix[:64-len(suf)]
		}
		cand := prefix + suf
		if !used[cand] {
			return cand
		}
	}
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
		&c.secretCipher, &c.SecretMask, &c.Status,
		&c.CreatedAtMs, &c.UpdatedAtMs,
	)
	if err != nil {
		return AppConnection{}, err
	}
	c.HasSecret = c.secretCipher != ""
	_ = json.Unmarshal([]byte(headersRaw), &c.Headers)
	return c, nil
}
