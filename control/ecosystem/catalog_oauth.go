package ecosystem

// External Service Catalog + OAuth Authorization Code + GitHub Device Code Login (`0002-mcp` parity from `bot-lite`):
// - Declarative catalog dynamically synced from external `vbot-hub/mcp/*.json` or managed online via `admin.mcp.catalog.*` (zero hardcoded items)
// - Preserves admin online overrides (`source = 'admin'`) across Hub hot-reloads and invalidates live MCP `tools/list` caches on endpoint updates
// - Supports OAuth authorization-code flow (including user-supplied `client_id` / `client_secret` for Feishu Docs MCP)
// - Supports GitHub OAuth Device Code login (`POST /login/device/code` + background polling `/login/oauth/access_token`)
// - Builds Bot system prompt external-services overview (`已授权` / `已连接待授权` / `平台提供尚未连接`)

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/tenant"
)

type CatalogApp struct {
	AppID              string            `json:"app_id"`
	Slug               string            `json:"slug"`
	Title              string            `json:"title"`
	Icon               string            `json:"icon,omitempty"` // 内嵌 SVG（data:image/svg+xml;base64,…）；为空时客户端回退显示首字母
	Description        string            `json:"description"`
	Kind               string            `json:"kind"`      // github | gitea | mcp_http
	AuthType           string            `json:"auth_type"` // token | oauth | none
	EndpointURL        string            `json:"endpoint_url"`
	TokenHeader        string            `json:"token_header"`
	TokenPrefix        string            `json:"token_prefix"`
	Headers            map[string]string `json:"headers,omitempty"`
	TokenHint          string            `json:"token_hint"`
	OAuthAuthorizeURL  string            `json:"oauth_authorize_url,omitempty"`
	OAuthTokenURL      string            `json:"oauth_token_url,omitempty"`
	OAuthTokenBody     string            `json:"oauth_token_body,omitempty"` // form | json
	OAuthScopes        string            `json:"oauth_scopes,omitempty"`
	OAuthClientID      string            `json:"oauth_client_id,omitempty"`
	HasClientSecret    bool              `json:"has_client_secret,omitempty"`
	NeedsUserClient    bool              `json:"needs_user_client,omitempty"`
	SupportsDeviceFlow bool              `json:"supports_device_flow,omitempty"`
	Source             string            `json:"source,omitempty"`
	Enabled            bool              `json:"enabled"`
	ConnectionCount    int               `json:"connection_count,omitempty"`
	UpdatedAtMs        int64             `json:"updated_at_ms"`
	Connected          *AppConnection    `json:"connected,omitempty"`

	oauthClientSecretCipher string
}

type SaveCatalogAppInput struct {
	AppID             string            `json:"app_id,omitempty"`
	Slug              string            `json:"slug"`
	Title             string            `json:"title"`
	Icon              string            `json:"icon,omitempty"` // hub 来源：mcp/icons/ 下的相对路径；管理员来源：data:image/svg+xml;base64,…
	Description       string            `json:"description"`
	Kind              string            `json:"kind"`
	AuthType          string            `json:"auth_type"`
	EndpointURL       string            `json:"endpoint_url"`
	TokenHeader       string            `json:"token_header,omitempty"`
	TokenPrefix       *string           `json:"token_prefix,omitempty"`
	Headers           map[string]string `json:"headers,omitempty"`
	TokenHint         string            `json:"token_hint,omitempty"`
	OAuthAuthorizeURL string            `json:"oauth_authorize_url,omitempty"`
	OAuthTokenURL     string            `json:"oauth_token_url,omitempty"`
	OAuthTokenBody    string            `json:"oauth_token_body,omitempty"`
	OAuthScopes       string            `json:"oauth_scopes,omitempty"`
	OAuthClientID     string            `json:"oauth_client_id,omitempty"`
	OAuthClientSecret *string           `json:"oauth_client_secret,omitempty"`
	Enabled           *bool             `json:"enabled,omitempty"`
}

type DeviceFlowStatus struct {
	State           string `json:"state"` // none | pending | done | error
	AppSlug         string `json:"app_slug,omitempty"`
	UserCode        string `json:"user_code,omitempty"`
	VerificationURI string `json:"verification_uri,omitempty"`
	ExpiresAtMs     int64  `json:"expires_at_ms,omitempty"`
	ConnectionID    string `json:"connection_id,omitempty"`
	Error           string `json:"error,omitempty"`
}

type localFlowCancel struct {
	runID  string
	cancel context.CancelFunc
}

type oauthRuntimeState struct {
	mu                 sync.Mutex
	deviceCancels      map[string]localFlowCancel
	githubOAuthBaseURL string // overrideable in tests (defaults to "https://github.com")
	onAppConnected     func(ctx context.Context, caller tenant.Principal, slug, connectionID string)
}

func isHubCatalogSource(src string) bool {
	return src == "" || src == "hub" || src == "seed" || strings.HasPrefix(src, "hub:") || strings.HasPrefix(src, "seed:")
}

const (
	maxCatalogIconBytes = 16 * 1024
	svgDataURIPrefix    = "data:image/svg+xml;base64,"
)

// loadHubCatalogIcon 把 hub 里 `icon` 字段的值（hub `mcp/` 目录下的相对路径 `icons/<name>.svg`）
// 读出来并转成自包含的 data URI，客户端无需再发额外请求即可显示。
// 路径必须直接落在 `<mcpDir>/icons/` 内，其余一律拒绝（防路径穿越）。
func loadHubCatalogIcon(mcpDir, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", nil
	}
	if strings.HasPrefix(rel, "data:") {
		return sanitizeCatalogIconDataURI(rel)
	}
	if strings.ContainsAny(rel, "\\") || !strings.HasSuffix(strings.ToLower(rel), ".svg") {
		return "", fmt.Errorf("icon %q must be a relative .svg path under icons/", rel)
	}
	iconsDir := filepath.Join(mcpDir, "icons")
	abs := filepath.Join(mcpDir, filepath.FromSlash(rel))
	if filepath.Dir(abs) != filepath.Clean(iconsDir) {
		return "", fmt.Errorf("icon %q must live directly inside mcp/icons/", rel)
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 || len(raw) > maxCatalogIconBytes {
		return "", fmt.Errorf("icon %q must be 1..%d bytes (got %d)", rel, maxCatalogIconBytes, len(raw))
	}
	return svgDataURIPrefix + base64.StdEncoding.EncodeToString(raw), nil
}

// sanitizeCatalogIconDataURI 只接受大小在限制内的内嵌 base64 SVG data URI。
// 有意拒绝远程链接：不能让客户端被引导去加载任意外部地址。
func sanitizeCatalogIconDataURI(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if !strings.HasPrefix(v, svgDataURIPrefix) {
		return "", errors.New("图标只支持 data:image/svg+xml;base64 内嵌 SVG")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, svgDataURIPrefix))
	if err != nil {
		return "", errors.New("图标 base64 无法解码")
	}
	if len(raw) == 0 || len(raw) > maxCatalogIconBytes {
		return "", fmt.Errorf("图标大小需在 1..%d 字节之间", maxCatalogIconBytes)
	}
	return v, nil
}

// SyncCatalogFromDir loads declarative `mcp/*.json` definitions (from external `vbot-hub/mcp`)
// and upserts non-secret metadata into `app_catalog`:
// - Missing directory is a no-op; malformed files are logged and skipped without blocking startup.
// - Preserves admin online overrides (`source = 'admin'`), admin `enabled` toggles, and OAuth secrets.
// - Invalidates live cached MCP `tools/list` sessions whenever a synced server's endpoint or headers change.
func (s *AppStore) SyncCatalogFromDir(dir string) (int, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	nowMs := time.Now().UnixMilli()
	synced := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(cleanDir, ent.Name()))
		if rerr != nil {
			log.Printf("[ecosystem] hub mcp read error (%s): %v", ent.Name(), rerr)
			continue
		}
		var in SaveCatalogAppInput
		if jerr := json.Unmarshal(raw, &in); jerr != nil {
			log.Printf("[ecosystem] skipping invalid hub mcp %s: %v", ent.Name(), jerr)
			continue
		}
		in.Slug = strings.TrimSpace(in.Slug)
		in.EndpointURL = strings.TrimSpace(in.EndpointURL)
		if in.Slug == "" || in.EndpointURL == "" {
			continue
		}
		if strings.TrimSpace(in.AppID) == "" {
			in.AppID = "hub-" + in.Slug
		}
		icon, ierr := loadHubCatalogIcon(cleanDir, in.Icon)
		if ierr != nil {
			log.Printf("[ecosystem] hub mcp %s: ignoring icon: %v", ent.Name(), ierr)
		}
		in.Icon = icon
		changed, uerr := s.upsertHubCatalogApp(context.Background(), in, nowMs)
		if uerr != nil {
			return synced, uerr
		}
		if changed {
			synced++
		}
	}
	return synced, nil
}

// RemoveHubCatalogApps deletes tombstoned `vbot-hub` MCP/app catalog entries whose source is `hub:*` or `seed:*`,
// preserving admin-customized entries (`source = 'admin'`), and invalidates live MCP sessions for removed slugs.
func (s *AppStore) RemoveHubCatalogApps(ctx context.Context, slugs []string) (int, error) {
	removed := 0
	for _, rawSlug := range slugs {
		slug := strings.TrimSpace(rawSlug)
		if slug == "" {
			continue
		}
		var src string
		err := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT source FROM app_catalog WHERE slug = ?`),
			slug,
		).Scan(&src)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubCatalogSource(src) {
			continue
		}
		res, derr := s.db.ExecContext(
			ctx,
			s.rebind(`DELETE FROM app_catalog WHERE slug = ? AND source = ?`),
			slug, src,
		)
		if derr != nil {
			return removed, derr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			s.invalidateCatalogConnections(ctx, slug, "", "", "")
			removed++
		}
	}
	return removed, nil
}

func (s *AppStore) upsertHubCatalogApp(ctx context.Context, in SaveCatalogAppInput, nowMs int64) (bool, error) {
	hdrs, _ := json.Marshal(in.Headers)
	if len(hdrs) == 0 || string(hdrs) == "null" {
		hdrs = []byte("{}")
	}
	hdrStr := string(hdrs)
	tokHdr := strings.TrimSpace(in.TokenHeader)
	if tokHdr == "" {
		tokHdr = "Authorization"
	}
	prefix := "Bearer "
	if in.TokenPrefix != nil {
		prefix = *in.TokenPrefix
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = ConnKindMCPHTTP
	}
	authType := strings.TrimSpace(in.AuthType)
	if authType == "" {
		authType = "token"
	}
	tokBody := strings.TrimSpace(in.OAuthTokenBody)
	if tokBody == "" {
		tokBody = "form"
	}
	enabledInt := 1
	if in.Enabled != nil && !*in.Enabled {
		enabledInt = 0
	}
	src := "hub:" + in.Slug

	var oldSource, oldTitle, oldIcon, oldDesc, oldKind, oldAuth, oldURL, oldTokHdr, oldPrefix, oldHdrs, oldHint, oldAuthURL, oldTokURL, oldTokBody, oldScopes string
	qerr := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT source, title, icon, description, kind, auth_type, endpoint_url,
			token_header, token_prefix, headers_json, token_hint,
			oauth_authorize_url, oauth_token_url, oauth_token_body, oauth_scopes
			FROM app_catalog WHERE slug = ?`),
		in.Slug,
	).Scan(
		&oldSource, &oldTitle, &oldIcon, &oldDesc, &oldKind, &oldAuth, &oldURL,
		&oldTokHdr, &oldPrefix, &oldHdrs, &oldHint,
		&oldAuthURL, &oldTokURL, &oldTokBody, &oldScopes,
	)

	switch {
	case errors.Is(qerr, sql.ErrNoRows):
		_, ierr := s.db.ExecContext(
			ctx,
			s.rebind(`INSERT INTO app_catalog (
				app_id, slug, title, icon, description, kind, auth_type, endpoint_url,
				token_header, token_prefix, headers_json, token_hint,
				oauth_authorize_url, oauth_token_url, oauth_token_body, oauth_scopes,
				oauth_client_id, oauth_client_secret_cipher, source, enabled, updated_at_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?)`),
			in.AppID, in.Slug, strings.TrimSpace(in.Title), in.Icon, strings.TrimSpace(in.Description), kind, authType, in.EndpointURL,
			tokHdr, prefix, hdrStr, strings.TrimSpace(in.TokenHint),
			strings.TrimSpace(in.OAuthAuthorizeURL), strings.TrimSpace(in.OAuthTokenURL), tokBody, strings.TrimSpace(in.OAuthScopes),
			src, enabledInt, nowMs,
		)
		return ierr == nil, ierr

	case qerr != nil:
		return false, qerr

	case !isHubCatalogSource(oldSource):
		// Admin customized (`source = 'admin'`) — do not overwrite intranet URLs, headers, or enabled toggle.
		return false, nil
	}

	if oldTitle == strings.TrimSpace(in.Title) &&
		oldIcon == in.Icon &&
		oldDesc == strings.TrimSpace(in.Description) &&
		oldKind == kind &&
		oldAuth == authType &&
		oldURL == in.EndpointURL &&
		oldTokHdr == tokHdr &&
		oldPrefix == prefix &&
		oldHdrs == hdrStr &&
		oldHint == strings.TrimSpace(in.TokenHint) &&
		oldAuthURL == strings.TrimSpace(in.OAuthAuthorizeURL) &&
		oldTokURL == strings.TrimSpace(in.OAuthTokenURL) &&
		oldTokBody == tokBody &&
		oldScopes == strings.TrimSpace(in.OAuthScopes) &&
		oldSource == src {
		return false, nil
	}

	_, uerr := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_catalog SET
			title = ?,
			icon = ?,
			description = ?,
			kind = ?,
			auth_type = ?,
			endpoint_url = ?,
			token_header = ?,
			token_prefix = ?,
			headers_json = ?,
			token_hint = ?,
			oauth_authorize_url = ?,
			oauth_token_url = ?,
			oauth_token_body = ?,
			oauth_scopes = ?,
			source = ?,
			updated_at_ms = ?
			WHERE slug = ?`),
		strings.TrimSpace(in.Title), in.Icon, strings.TrimSpace(in.Description), kind, authType, in.EndpointURL,
		tokHdr, prefix, hdrStr, strings.TrimSpace(in.TokenHint),
		strings.TrimSpace(in.OAuthAuthorizeURL), strings.TrimSpace(in.OAuthTokenURL), tokBody, strings.TrimSpace(in.OAuthScopes),
		src, nowMs, in.Slug,
	)
	if uerr != nil {
		return false, uerr
	}
	if oldURL != in.EndpointURL || oldHdrs != hdrStr || oldTokHdr != tokHdr || oldPrefix != prefix {
		s.invalidateCatalogConnections(ctx, in.Slug, oldURL, in.EndpointURL, hdrStr)
	}
	return true, nil
}

// invalidateCatalogConnections clears cached MCP `tools/list` sessions for `slug` (matching `bot-lite` `InvalidateServer`)
// and propagates catalog URL/header updates to existing connections that did not use a custom URL override.
func (s *AppStore) invalidateCatalogConnections(ctx context.Context, slug, oldURL, newURL, newHeadersJSON string) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT connection_id, endpoint_url FROM app_connections WHERE LOWER(slug) = LOWER(?)`),
		slug,
	)
	if err != nil {
		return
	}
	type connRef struct {
		id  string
		url string
	}
	var refs []connRef
	for rows.Next() {
		var r connRef
		if rows.Scan(&r.id, &r.url) == nil {
			refs = append(refs, r)
		}
	}
	rows.Close()

	nowMs := time.Now().UnixMilli()
	for _, r := range refs {
		if oldURL != "" && newURL != "" && r.url == oldURL {
			_, _ = s.db.ExecContext(
				ctx,
				s.rebind(`UPDATE app_connections SET endpoint_url = ?, headers_json = ?, updated_at_ms = ? WHERE connection_id = ?`),
				newURL, newHeadersJSON, nowMs, r.id,
			)
		}
		s.invalidateSession(r.id)
	}
}

func (s *AppStore) SetOnAppConnected(fn func(ctx context.Context, caller tenant.Principal, slug, connectionID string)) {
	s.oauth.mu.Lock()
	s.oauth.onAppConnected = fn
	s.oauth.mu.Unlock()
}

func (s *AppStore) SetGitHubOAuthBaseURL(raw string) {
	s.oauth.mu.Lock()
	s.oauth.githubOAuthBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	s.oauth.mu.Unlock()
}

func (s *AppStore) notifyAppConnected(ctx context.Context, caller tenant.Principal, slug, connID string) {
	s.oauth.mu.Lock()
	fn := s.oauth.onAppConnected
	s.oauth.mu.Unlock()
	if fn != nil {
		fn(ctx, caller, slug, connID)
	}
}

func (s *AppStore) ListCatalog(ctx context.Context, includeDisabled bool) ([]CatalogApp, error) {
	q := `SELECT app_id, slug, title, icon, description, kind, auth_type, endpoint_url,
		token_header, token_prefix, headers_json, token_hint,
		oauth_authorize_url, oauth_token_url, oauth_token_body, oauth_scopes,
		oauth_client_id, oauth_client_secret_cipher, source, enabled, updated_at_ms
		FROM app_catalog`
	if !includeDisabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY app_id ASC`
	rows, err := s.db.QueryContext(ctx, s.rebind(q))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []CatalogApp{}
	for rows.Next() {
		app, err := scanCatalogRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if includeDisabled && len(out) > 0 {
		cRows, cerr := s.db.QueryContext(ctx, `SELECT LOWER(slug), COUNT(*) FROM app_connections GROUP BY LOWER(slug)`)
		if cerr == nil {
			counts := make(map[string]int)
			for cRows.Next() {
				var sl string
				var cnt int
				if cRows.Scan(&sl, &cnt) == nil {
					counts[sl] = cnt
				}
			}
			cRows.Close()
			for i := range out {
				out[i].ConnectionCount = counts[strings.ToLower(out[i].Slug)]
			}
		}
	}
	return out, nil
}

func (s *AppStore) GetCatalogApp(ctx context.Context, idOrSlug string) (CatalogApp, error) {
	clean := strings.ToLower(strings.TrimSpace(idOrSlug))
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT app_id, slug, title, icon, description, kind, auth_type, endpoint_url,
			token_header, token_prefix, headers_json, token_hint,
			oauth_authorize_url, oauth_token_url, oauth_token_body, oauth_scopes,
			oauth_client_id, oauth_client_secret_cipher, source, enabled, updated_at_ms
			FROM app_catalog WHERE LOWER(app_id) = ? OR LOWER(slug) = ? OR LOWER(title) = ? LIMIT 1`),
		clean, clean, clean,
	)
	app, err := scanCatalogRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CatalogApp{}, ErrConnectionNotFound
	}
	return app, err
}

func scanCatalogRow(r interface{ Scan(...any) error }) (CatalogApp, error) {
	var a CatalogApp
	var hdrRaw string
	var enInt int
	err := r.Scan(
		&a.AppID, &a.Slug, &a.Title, &a.Icon, &a.Description, &a.Kind, &a.AuthType, &a.EndpointURL,
		&a.TokenHeader, &a.TokenPrefix, &hdrRaw, &a.TokenHint,
		&a.OAuthAuthorizeURL, &a.OAuthTokenURL, &a.OAuthTokenBody, &a.OAuthScopes,
		&a.OAuthClientID, &a.oauthClientSecretCipher, &a.Source, &enInt, &a.UpdatedAtMs,
	)
	if err != nil {
		return CatalogApp{}, err
	}
	a.Enabled = enInt != 0
	a.HasClientSecret = a.oauthClientSecretCipher != ""
	a.NeedsUserClient = a.AuthType == "oauth" && a.OAuthClientID == ""
	a.SupportsDeviceFlow = a.Slug == "github"
	_ = json.Unmarshal([]byte(hdrRaw), &a.Headers)
	return a, nil
}

func (s *AppStore) ListCatalogForUser(ctx context.Context, caller tenant.Principal) ([]CatalogApp, error) {
	cat, err := s.ListCatalog(ctx, false)
	if err != nil {
		return nil, err
	}
	conns, _ := s.ListConnections(ctx, caller)
	bySlug := make(map[string]AppConnection, len(conns))
	for _, c := range conns {
		bySlug[strings.ToLower(c.Slug)] = c
	}
	for i := range cat {
		if c, ok := bySlug[strings.ToLower(cat[i].Slug)]; ok {
			copyConn := c
			cat[i].Connected = &copyConn
		}
	}
	return cat, nil
}

func (s *AppStore) SaveCatalogAppAdmin(ctx context.Context, in SaveCatalogAppInput) (CatalogApp, error) {
	if strings.TrimSpace(in.Slug) == "" && strings.TrimSpace(in.Title) == "" {
		return CatalogApp{}, ValidationError{Msg: "请填写应用标识（Slug）或名称"}
	}
	slug := normalizeSlug(in.Slug, in.Title)
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = slug
	}
	endpoint := strings.TrimSpace(in.EndpointURL)
	if endpoint == "" {
		return CatalogApp{}, ValidationError{Msg: "请填写应用服务端地址"}
	}
	if _, err := ssrf.ValidateExternalEndpoint(endpoint, true); err != nil {
		return CatalogApp{}, ValidationError{Msg: "应用服务端地址不合法：" + err.Error()}
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = ConnKindMCPHTTP
	}
	switch kind {
	case ConnKindMCPHTTP, ConnKindGitHub, ConnKindGitea, ConnKindCoder:
	default:
		return CatalogApp{}, ValidationError{Msg: fmt.Sprintf("不支持的应用类型 %q", kind)}
	}
	authType := strings.TrimSpace(in.AuthType)
	if authType == "" {
		authType = "token"
	}
	switch authType {
	case "none", "token", "oauth":
	default:
		return CatalogApp{}, ValidationError{Msg: "认证方式只能是 none / token / oauth"}
	}
	if authType == "oauth" {
		if strings.TrimSpace(in.OAuthAuthorizeURL) == "" || strings.TrimSpace(in.OAuthTokenURL) == "" {
			return CatalogApp{}, ValidationError{Msg: "OAuth 授权型应用必须填写授权地址与 Token 地址"}
		}
		if _, err := ssrf.ValidateExternalEndpoint(in.OAuthAuthorizeURL, true); err != nil {
			return CatalogApp{}, ValidationError{Msg: "OAuth 授权地址不合法：" + err.Error()}
		}
		if _, err := ssrf.ValidateExternalEndpoint(in.OAuthTokenURL, true); err != nil {
			return CatalogApp{}, ValidationError{Msg: "OAuth Token 地址不合法：" + err.Error()}
		}
	}
	appID := strings.TrimSpace(in.AppID)
	var cur CatalogApp
	if existing, err := s.GetCatalogApp(ctx, slug); err == nil {
		cur = existing
		if appID == "" {
			appID = existing.AppID
		}
	}
	if appID == "" {
		appID = "cat_" + slug
	}
	// 编辑器没传图标时沿用原图标，避免管理员只改描述就把图标冲掉。
	icon := cur.Icon
	if strings.TrimSpace(in.Icon) != "" {
		checked, ierr := sanitizeCatalogIconDataURI(in.Icon)
		if ierr != nil {
			return CatalogApp{}, ValidationError{Msg: ierr.Error()}
		}
		icon = checked
	}
	tokHdr := strings.TrimSpace(in.TokenHeader)
	if tokHdr == "" {
		tokHdr = "Authorization"
	}
	tokPrefix := "Bearer "
	if in.TokenPrefix != nil {
		tokPrefix = *in.TokenPrefix
	}
	hdrJSON, _ := json.Marshal(in.Headers)
	if len(hdrJSON) == 0 || string(hdrJSON) == "null" {
		hdrJSON = []byte("{}")
	}
	secretCipher := cur.oauthClientSecretCipher
	if in.OAuthClientSecret != nil {
		rawSec := strings.TrimSpace(*in.OAuthClientSecret)
		if rawSec == "" {
			secretCipher = ""
		} else {
			enc, err := s.vault.Encrypt(rawSec)
			if err != nil {
				return CatalogApp{}, err
			}
			secretCipher = enc
		}
	}
	enInt := 1
	if in.Enabled != nil && !*in.Enabled {
		enInt = 0
	}
	tokBody := strings.TrimSpace(in.OAuthTokenBody)
	if tokBody == "" {
		tokBody = "form"
	}
	nowMs := time.Now().UnixMilli()
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO app_catalog (
			app_id, slug, title, icon, description, kind, auth_type, endpoint_url,
			token_header, token_prefix, headers_json, token_hint,
			oauth_authorize_url, oauth_token_url, oauth_token_body, oauth_scopes,
			oauth_client_id, oauth_client_secret_cipher, source, enabled, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'admin', ?, ?)
		ON CONFLICT (slug) DO UPDATE SET
			title = EXCLUDED.title,
			icon = EXCLUDED.icon,
			description = EXCLUDED.description,
			kind = EXCLUDED.kind,
			auth_type = EXCLUDED.auth_type,
			endpoint_url = EXCLUDED.endpoint_url,
			token_header = EXCLUDED.token_header,
			token_prefix = EXCLUDED.token_prefix,
			headers_json = EXCLUDED.headers_json,
			token_hint = EXCLUDED.token_hint,
			oauth_authorize_url = EXCLUDED.oauth_authorize_url,
			oauth_token_url = EXCLUDED.oauth_token_url,
			oauth_token_body = EXCLUDED.oauth_token_body,
			oauth_scopes = EXCLUDED.oauth_scopes,
			oauth_client_id = EXCLUDED.oauth_client_id,
			oauth_client_secret_cipher = EXCLUDED.oauth_client_secret_cipher,
			source = 'admin',
			enabled = EXCLUDED.enabled,
			updated_at_ms = EXCLUDED.updated_at_ms`),
		appID, slug, title, icon, strings.TrimSpace(in.Description), kind, authType, endpoint,
		tokHdr, tokPrefix, string(hdrJSON), strings.TrimSpace(in.TokenHint),
		strings.TrimSpace(in.OAuthAuthorizeURL), strings.TrimSpace(in.OAuthTokenURL), tokBody, strings.TrimSpace(in.OAuthScopes),
		strings.TrimSpace(in.OAuthClientID), secretCipher, enInt, nowMs,
	)
	if err != nil {
		return CatalogApp{}, err
	}
	if cur.AppID != "" {
		curHdrJSON, _ := json.Marshal(cur.Headers)
		if len(curHdrJSON) == 0 || string(curHdrJSON) == "null" {
			curHdrJSON = []byte("{}")
		}
		if cur.EndpointURL != endpoint || string(curHdrJSON) != string(hdrJSON) || cur.TokenHeader != tokHdr || cur.TokenPrefix != tokPrefix {
			s.invalidateCatalogConnections(ctx, slug, cur.EndpointURL, endpoint, string(hdrJSON))
		}
	}
	return s.GetCatalogApp(ctx, slug)
}

func (s *AppStore) ToggleCatalogAppAdmin(ctx context.Context, idOrSlug string, enabled bool) (CatalogApp, error) {
	cur, err := s.GetCatalogApp(ctx, idOrSlug)
	if err != nil {
		return CatalogApp{}, err
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE app_catalog SET enabled = ?, updated_at_ms = ? WHERE app_id = ?`),
		enInt, time.Now().UnixMilli(), cur.AppID,
	); err != nil {
		return CatalogApp{}, err
	}
	return s.GetCatalogApp(ctx, cur.Slug)
}

func (s *AppStore) DeleteCatalogAppAdmin(ctx context.Context, idOrSlug string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM app_catalog WHERE app_id = ? OR slug = ?`), idOrSlug, idOrSlug)
	return err
}

// ConnectCatalogApp validates required fields & live connectivity before connecting a user to a catalog app.
func (s *AppStore) ConnectCatalogApp(ctx context.Context, caller tenant.Principal, slug, token, endpointOverride string) (AppConnection, error) {
	cat, err := s.GetCatalogApp(ctx, slug)
	if err != nil {
		return AppConnection{}, err
	}
	if !cat.Enabled {
		return AppConnection{}, ValidationError{Msg: fmt.Sprintf("应用「%s」已下架或未启用", cat.Title)}
	}
	sec := strings.TrimSpace(token)
	switch cat.AuthType {
	case "none":
	case "token":
		if sec == "" {
			return AppConnection{}, ValidationError{Msg: fmt.Sprintf("连接「%s」请先填写访问令牌 / API Key", cat.Title)}
		}
	case "oauth":
		if sec == "" {
			return AppConnection{}, ValidationError{Msg: fmt.Sprintf("应用「%s」需要通过 OAuth 网页授权连接，或填写有效的访问令牌", cat.Title)}
		}
	default:
		return AppConnection{}, ValidationError{Msg: fmt.Sprintf("应用「%s」认证方式无效", cat.Title)}
	}
	endpoint := strings.TrimSpace(endpointOverride)
	if endpoint == "" {
		endpoint = strings.TrimSpace(cat.EndpointURL)
	}
	if endpoint == "" {
		return AppConnection{}, ValidationError{Msg: "请填写服务地址"}
	}
	prefix := cat.TokenPrefix
	if _, perr := s.ProbeConnection(ctx, SaveConnectionInput{
		Name:        cat.Title,
		Slug:        cat.Slug,
		Kind:        cat.Kind,
		EndpointURL: endpoint,
		AuthHeader:  cat.TokenHeader,
		AuthPrefix:  &prefix,
		Secret:      &sec,
		Headers:     cat.Headers,
	}, ""); perr != nil {
		return AppConnection{}, perr
	}
	return s.saveCatalogConnection(ctx, caller, cat, sec, endpoint)
}

func (s *AppStore) saveCatalogConnection(ctx context.Context, caller tenant.Principal, cat CatalogApp, token, endpointOverride string) (AppConnection, error) {
	endpoint := strings.TrimSpace(endpointOverride)
	if endpoint == "" {
		endpoint = cat.EndpointURL
	}
	var existingID string
	if conns, cerr := s.ListConnections(ctx, caller); cerr == nil {
		for _, c := range conns {
			if strings.EqualFold(c.Slug, cat.Slug) {
				existingID = c.ConnectionID
				break
			}
		}
	}
	prefix := cat.TokenPrefix
	sec := strings.TrimSpace(token)
	conn, err := s.SaveConnection(ctx, caller, SaveConnectionInput{
		ConnectionID: existingID,
		Name:         cat.Title,
		Slug:         cat.Slug,
		Kind:         cat.Kind,
		EndpointURL:  endpoint,
		AuthHeader:   cat.TokenHeader,
		AuthPrefix:   &prefix,
		Secret:       &sec,
		Headers:      cat.Headers,
	})
	if err != nil {
		return AppConnection{}, err
	}
	s.notifyAppConnected(ctx, caller, cat.Slug, conn.ConnectionID)
	return conn, nil
}

// --- OAuth Authorization Code Flow (`apps.oauth.start` + `/auth/mcp/oauth/callback`) ---

func (s *AppStore) BeginOAuthFlow(ctx context.Context, caller tenant.Principal, slug, userClientID, userClientSecret, redirectURI, returnOrigin string) (string, error) {
	cat, err := s.GetCatalogApp(ctx, slug)
	if err != nil {
		return "", err
	}
	if cat.AuthType != "oauth" || cat.OAuthAuthorizeURL == "" || cat.OAuthTokenURL == "" {
		return "", fmt.Errorf("应用「%s」未配置 OAuth 登录授权", cat.Title)
	}
	clientID := strings.TrimSpace(userClientID)
	clientSecret := strings.TrimSpace(userClientSecret)
	if clientID == "" {
		clientID = cat.OAuthClientID
		if cat.oauthClientSecretCipher != "" {
			clientSecret, _ = s.vault.Decrypt(cat.oauthClientSecretCipher)
		}
	}
	if clientID == "" || clientSecret == "" {
		return "", errors.New("请提供应用的 OAuth Client ID 与 Client Secret（例如飞书自建应用 App ID / App Secret）")
	}
	var stateBytes [16]byte
	_, _ = rand.Read(stateBytes[:])
	state := hex.EncodeToString(stateBytes[:])

	secretCipher, err := s.vault.Encrypt(clientSecret)
	if err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	expiresAtMs := time.Now().Add(15 * time.Minute).UnixMilli()
	_, _ = s.db.ExecContext(ctx, s.rebind(`DELETE FROM oauth_state_tickets WHERE expires_at_ms <= ?`), nowMs)
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_state_tickets (state, org_id, user_id, app_slug, client_id, client_secret_cipher, redirect_uri, return_origin, expires_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		state, caller.OrgID, caller.UserID, cat.Slug, clientID, secretCipher, redirectURI, returnOrigin, expiresAtMs,
	); err != nil {
		return "", err
	}

	u, err := url.Parse(cat.OAuthAuthorizeURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	if cat.OAuthScopes != "" {
		q.Set("scope", cat.OAuthScopes)
	}
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *AppStore) CompleteOAuthCallback(ctx context.Context, state, code string) (AppConnection, string, error) {
	cleanState := strings.TrimSpace(state)
	if cleanState == "" {
		return AppConnection{}, "", errors.New("OAuth state invalid or expired")
	}
	var (
		caller       tenant.Principal
		appSlug      string
		clientID     string
		secretCipher string
		redirectURI  string
		returnOrigin string
		expiresAtMs  int64
	)
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`DELETE FROM oauth_state_tickets WHERE state = ?
			RETURNING org_id, user_id, app_slug, client_id, client_secret_cipher, redirect_uri, return_origin, expires_at_ms`),
		cleanState,
	).Scan(&caller.OrgID, &caller.UserID, &appSlug, &clientID, &secretCipher, &redirectURI, &returnOrigin, &expiresAtMs)
	if errors.Is(err, sql.ErrNoRows) || err != nil || time.Now().UnixMilli() > expiresAtMs {
		return AppConnection{}, "", errors.New("OAuth state invalid or expired")
	}
	if strings.TrimSpace(code) == "" {
		return AppConnection{}, returnOrigin, errors.New("missing authorization code")
	}
	clientSecret, err := s.vault.Decrypt(secretCipher)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	app, err := s.GetCatalogApp(ctx, appSlug)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}

	var req *http.Request
	if app.OAuthTokenBody == "json" {
		payload, _ := json.Marshal(map[string]string{
			"grant_type":    "authorization_code",
			"client_id":     clientID,
			"client_secret": clientSecret,
			"code":          code,
			"redirect_uri":  redirectURI,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientID},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI},
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, app.OAuthTokenURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return AppConnection{}, returnOrigin, err
	}
	defer resp.Body.Close()

	var tokResp struct {
		AccessToken string `json:"access_token"`
		Data        struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
		Error string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&tokResp); err != nil {
		return AppConnection{}, returnOrigin, err
	}
	accessTok := strings.TrimSpace(tokResp.AccessToken)
	if accessTok == "" {
		accessTok = strings.TrimSpace(tokResp.Data.AccessToken)
	}
	if accessTok == "" {
		if tokResp.Error != "" {
			return AppConnection{}, returnOrigin, errors.New(tokResp.Error)
		}
		return AppConnection{}, returnOrigin, fmt.Errorf("OAuth token endpoint did not return access_token (HTTP %d)", resp.StatusCode)
	}
	conn, err := s.saveCatalogConnection(ctx, caller, app, accessTok, "")
	return conn, returnOrigin, err
}

// --- GitHub OAuth Device Code Flow (`0002-mcp` `device.go` parity) ---

func deviceUserKey(caller tenant.Principal, slug string) string {
	return caller.OrgID + "|" + caller.UserID + "|" + strings.ToLower(slug)
}

func (s *AppStore) StartGitHubDeviceFlow(ctx context.Context, caller tenant.Principal, userClientID string) (DeviceFlowStatus, error) {
	cat, err := s.GetCatalogApp(ctx, "github")
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	clientID := strings.TrimSpace(userClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(cat.OAuthClientID)
	}
	if clientID == "" {
		return DeviceFlowStatus{}, errors.New("请先配置 GitHub OAuth App Client ID 后再发起设备码登录（或直接粘贴 Personal Access Token）")
	}

	s.oauth.mu.Lock()
	ghBase := s.oauth.githubOAuthBaseURL
	s.oauth.mu.Unlock()
	if ghBase == "" {
		ghBase = "https://github.com"
	}

	form := url.Values{
		"client_id": {clientID},
		"scope":     {"repo read:org"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ghBase+"/login/device/code", strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return DeviceFlowStatus{}, err
	}
	defer resp.Body.Close()

	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&dc); err != nil {
		return DeviceFlowStatus{}, err
	}
	if dc.DeviceCode == "" || dc.UserCode == "" {
		if dc.Error != "" {
			return DeviceFlowStatus{}, errors.New(dc.Error)
		}
		return DeviceFlowStatus{}, fmt.Errorf("GitHub device code request failed (HTTP %d)", resp.StatusCode)
	}
	if dc.ExpiresIn <= 0 {
		dc.ExpiresIn = 600
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	exp := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	var runBytes [16]byte
	_, _ = rand.Read(runBytes[:])
	runID := hex.EncodeToString(runBytes[:])
	status := DeviceFlowStatus{
		State:           "pending",
		AppSlug:         "github",
		UserCode:        dc.UserCode,
		VerificationURI: dc.VerificationURI,
		ExpiresAtMs:     exp.UnixMilli(),
	}
	nowMs := time.Now().UnixMilli()
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO oauth_device_flows (
			org_id, user_id, app_slug, run_id, state, user_code, verification_uri, expires_at_ms, connection_id, error_msg, updated_at_ms
		) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, '', '', ?)
		ON CONFLICT (org_id, user_id, app_slug) DO UPDATE SET
			run_id = EXCLUDED.run_id,
			state = 'pending',
			user_code = EXCLUDED.user_code,
			verification_uri = EXCLUDED.verification_uri,
			expires_at_ms = EXCLUDED.expires_at_ms,
			connection_id = '',
			error_msg = '',
			updated_at_ms = EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, "github", runID, status.UserCode, status.VerificationURI, status.ExpiresAtMs, nowMs,
	); err != nil {
		return DeviceFlowStatus{}, err
	}

	pollCtx, cancel := context.WithDeadline(context.Background(), exp)
	key := deviceUserKey(caller, "github")
	s.oauth.mu.Lock()
	if s.oauth.deviceCancels == nil {
		s.oauth.deviceCancels = make(map[string]localFlowCancel)
	}
	if prev, ok := s.oauth.deviceCancels[key]; ok && prev.cancel != nil {
		prev.cancel()
	}
	s.oauth.deviceCancels[key] = localFlowCancel{runID: runID, cancel: cancel}
	s.oauth.mu.Unlock()

	go s.pollGitHubDeviceToken(pollCtx, caller, ghBase, clientID, dc.DeviceCode, time.Duration(dc.Interval)*time.Second, runID, cancel)
	return status, nil
}

func (s *AppStore) deviceFlowPendingForRun(ctx context.Context, caller tenant.Principal, slug, runID string) bool {
	var curRun, curState string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT run_id, state FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug)),
	).Scan(&curRun, &curState)
	return err == nil && curRun == runID && curState == "pending"
}

func (s *AppStore) updateDeviceFlowStatus(ctx context.Context, caller tenant.Principal, slug, runID, state, connID, errMsg string) {
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE oauth_device_flows
			SET state = ?, connection_id = ?, error_msg = ?, updated_at_ms = ?
			WHERE org_id = ? AND user_id = ? AND app_slug = ? AND run_id = ? AND state = 'pending'`),
		state, connID, errMsg, time.Now().UnixMilli(),
		caller.OrgID, caller.UserID, strings.ToLower(strings.TrimSpace(slug)), runID,
	)
}

func (s *AppStore) pollGitHubDeviceToken(ctx context.Context, caller tenant.Principal, ghBase, clientID, deviceCode string, interval time.Duration, runID string, cancel context.CancelFunc) {
	defer func() {
		cancel()
		key := deviceUserKey(caller, "github")
		s.oauth.mu.Lock()
		if cur, ok := s.oauth.deviceCancels[key]; ok && cur.runID == runID {
			delete(s.oauth.deviceCancels, key)
		}
		s.oauth.mu.Unlock()
	}()
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	// Allow fast polling when testing against loopback mock servers
	if strings.HasPrefix(ghBase, "http://127.0.0.1") || strings.HasPrefix(ghBase, "http://localhost") {
		interval = 40 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.updateDeviceFlowStatus(context.Background(), caller, "github", runID, "error", "", "设备码已过期或已取消")
			return
		case <-ticker.C:
			if !s.deviceFlowPendingForRun(ctx, caller, "github", runID) {
				return
			}
			form := url.Values{
				"client_id":   {clientID},
				"device_code": {deviceCode},
				"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, ghBase+"/login/oauth/access_token", strings.NewReader(form.Encode()))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")
			resp, err := s.httpClient.Do(req)
			if err != nil {
				continue
			}
			var tr struct {
				AccessToken string `json:"access_token"`
				Error       string `json:"error"`
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&tr)
			resp.Body.Close()

			switch {
			case tr.AccessToken != "":
				bg := context.Background()
				if !s.deviceFlowPendingForRun(bg, caller, "github", runID) {
					return
				}
				catGH, gerr := s.GetCatalogApp(bg, "github")
				var conn AppConnection
				var cerr error
				if gerr != nil {
					cerr = gerr
				} else {
					conn, cerr = s.saveCatalogConnection(bg, caller, catGH, tr.AccessToken, "")
				}
				if cerr != nil {
					s.updateDeviceFlowStatus(bg, caller, "github", runID, "error", "", cerr.Error())
				} else {
					s.updateDeviceFlowStatus(bg, caller, "github", runID, "done", conn.ConnectionID, "")
				}
				return
			case tr.Error == "authorization_pending":
				continue
			case tr.Error == "slow_down":
				ticker.Reset(interval + 5*time.Second)
			case tr.Error != "":
				s.updateDeviceFlowStatus(context.Background(), caller, "github", runID, "error", "", tr.Error)
				return
			}
		}
	}
}

func (s *AppStore) GetDeviceFlowStatus(caller tenant.Principal, slug string) DeviceFlowStatus {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		slug = "github"
	}
	var st DeviceFlowStatus
	st.AppSlug = slug
	err := s.db.QueryRowContext(
		context.Background(),
		s.rebind(`SELECT state, user_code, verification_uri, expires_at_ms, connection_id, error_msg
			FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, slug,
	).Scan(&st.State, &st.UserCode, &st.VerificationURI, &st.ExpiresAtMs, &st.ConnectionID, &st.Error)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return DeviceFlowStatus{State: "none", AppSlug: slug}
	}
	if st.State == "pending" && st.ExpiresAtMs > 0 && time.Now().UnixMilli() > st.ExpiresAtMs {
		st.State = "error"
		st.Error = "设备码已过期或已取消"
	}
	return st
}

func (s *AppStore) CancelDeviceFlow(caller tenant.Principal, slug string) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		slug = "github"
	}
	_, _ = s.db.ExecContext(
		context.Background(),
		s.rebind(`DELETE FROM oauth_device_flows WHERE org_id = ? AND user_id = ? AND app_slug = ?`),
		caller.OrgID, caller.UserID, slug,
	)
	key := deviceUserKey(caller, slug)
	s.oauth.mu.Lock()
	entry, ok := s.oauth.deviceCancels[key]
	delete(s.oauth.deviceCancels, key)
	s.oauth.mu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
}

// BuildBotAppsPromptSection summarizes granted, grantable, and connectable external apps
// so the Bot knows when to call `app_connect`, `app_grant`, or `app_revoke` (`0002-mcp` §6.1).
func (s *AppStore) BuildBotAppsPromptSection(ctx context.Context, caller tenant.Principal, botID string) string {
	cat, err := s.ListCatalogForUser(ctx, caller)
	if err != nil {
		return ""
	}
	conns, _ := s.ListConnections(ctx, caller)
	grants, _ := s.ListBotGrants(ctx, caller, botID)
	grantByConn := make(map[string]bool, len(grants))
	for _, g := range grants {
		grantByConn[g.ConnectionID] = g.Enabled
	}
	var grantedNames []string
	var grantableNames []string
	for _, conn := range conns {
		if grantByConn[conn.ConnectionID] {
			grantedNames = append(grantedNames, fmt.Sprintf("%s (%s)", conn.Name, conn.Slug))
		} else {
			grantableNames = append(grantableNames, fmt.Sprintf("%s (%s)", conn.Name, conn.Slug))
		}
	}
	var connectableNames []string
	for _, c := range cat {
		if c.Connected == nil {
			connectableNames = append(connectableNames, fmt.Sprintf("%s (%s)", c.Title, c.Slug))
		}
	}
	if len(grantedNames) == 0 && len(grantableNames) == 0 && len(connectableNames) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n## 外部应用与授权状态\n")
	if len(grantedNames) > 0 {
		sb.WriteString("- 已授权给你使用的外部应用：" + strings.Join(grantedNames, "、") + "\n")
	}
	if len(grantableNames) > 0 {
		sb.WriteString("- 用户已连接、可调用 `app_grant(app)` 申请授权的应用：" + strings.Join(grantableNames, "、") + "\n")
	}
	if len(connectableNames) > 0 {
		sb.WriteString("- 平台提供、用户尚未连接（需要时可调用 `app_connect(app)` 弹连接卡片）的应用：" + strings.Join(connectableNames, "、") + "\n")
	}
	return sb.String()
}
