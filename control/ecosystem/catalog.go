package ecosystem

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type CatalogApp struct {
	AppID              string            `json:"app_id"`
	Slug               string            `json:"slug"`
	Title              string            `json:"title"`
	Icon               string            `json:"icon,omitempty"` // 内嵌 SVG（data:image/svg+xml;base64,…）；为空时客户端回退显示首字母
	Description        string            `json:"description"`
	Kind               string            `json:"kind"`      // mcp_http | coder | hub 声明的平台类型（github、gitea……）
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

	// 以下来自 hub 声明（见 plugin.go）：插件、建连接规则、用途、提供方、同平台分组。
	Plugin     *PluginSpec     `json:"plugin,omitempty"`
	Connection *ConnectionSpec `json:"connection,omitempty"`
	Provides   []string        `json:"provides,omitempty"`
	Provider   string          `json:"provider,omitempty"` // vbot = 平台提供；official = 平台官方 MCP
	Family     string          `json:"family,omitempty"`   // 同一平台的条目写同一个值，前端据此分组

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

	// 插件相关声明。plugin / connection 块严格解析，有不认识的字段就拒绝（兼容规则 1）。
	Plugin     json.RawMessage `json:"plugin,omitempty"`
	Connection json.RawMessage `json:"connection,omitempty"`
	Provides   []string        `json:"provides,omitempty"`
	Provider   string          `json:"provider,omitempty"`
	Family     string          `json:"family,omitempty"`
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
	mu             sync.Mutex
	deviceCancels  map[string]localFlowCancel
	onAppConnected func(ctx context.Context, caller auth.Principal, slug, connectionID string)
}

// catalogKindRE 限定目录条目的类型名：小写字母开头，只含小写字母、数字、下划线和连字符。
var catalogKindRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// pluginJSON / connectionJSON 把已解析的声明重新编码成存库格式（与 encodeCatalogDeclarations 一致）。
func (a CatalogApp) pluginJSON() string {
	p, _ := encodeCatalogDeclarations(a.Plugin, catalogProfile{})
	return p
}

func (a CatalogApp) connectionJSON() string {
	_, c := encodeCatalogDeclarations(nil, catalogProfile{Connection: a.Connection, Provides: a.Provides, Provider: a.Provider, Family: a.Family})
	return c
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

func fromDBAppCatalog(r controldb.AppCatalogRecord) CatalogApp {
	a := CatalogApp{
		AppID:                   r.AppID,
		Slug:                    r.Slug,
		Title:                   r.Title,
		Icon:                    r.Icon,
		Description:             r.Description,
		Kind:                    r.Kind,
		AuthType:                r.AuthType,
		EndpointURL:             r.EndpointURL,
		TokenHeader:             r.TokenHeader,
		TokenPrefix:             r.TokenPrefix,
		TokenHint:               r.TokenHint,
		OAuthAuthorizeURL:       r.OAuthAuthorizeURL,
		OAuthTokenURL:           r.OAuthTokenURL,
		OAuthTokenBody:          r.OAuthTokenBody,
		OAuthScopes:             r.OAuthScopes,
		OAuthClientID:           r.OAuthClientID,
		Source:                  r.Source,
		Enabled:                 r.Enabled != 0,
		UpdatedAtMs:             r.UpdatedAtMs,
		oauthClientSecretCipher: r.OAuthClientSecretCipher,
	}
	a.HasClientSecret = a.oauthClientSecretCipher != ""
	a.NeedsUserClient = a.AuthType == "oauth" && a.OAuthClientID == ""
	_ = json.Unmarshal([]byte(r.HeadersJSON), &a.Headers)
	// 存库前已严格校验过，这里正常解析即可。
	if r.PluginJSON != "" {
		var p PluginSpec
		if json.Unmarshal([]byte(r.PluginJSON), &p) == nil {
			a.Plugin = &p
		}
	}
	if r.ConnectionJSON != "" {
		var prof catalogProfile
		if json.Unmarshal([]byte(r.ConnectionJSON), &prof) == nil {
			a.Connection, a.Provides, a.Provider, a.Family = prof.Connection, prof.Provides, prof.Provider, prof.Family
		}
	}
	a.SupportsDeviceFlow = a.Connection != nil && a.Connection.DeviceFlow != nil
	return a
}

// SyncCatalogFromDir loads declarative `mcp/*.json` definitions (from external `vbot-hub/mcp`)
// and upserts non-secret metadata into `app_catalog`:
// - Missing directory is a no-op; malformed files are logged and skipped without blocking startup.
// - Preserves admin online overrides (`source = 'admin'`), admin `enabled` toggles, and OAuth secrets.
// - Invalidates live cached MCP `tools/list` sessions whenever a synced server's endpoint or headers change.
func (s *AppStore) SyncCatalogFromDir(ctx context.Context, dir string) (int, error) {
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
			slog.Warn("hub mcp read error", "file", ent.Name(), "error", rerr)
			continue
		}
		var in SaveCatalogAppInput
		if jerr := json.Unmarshal(raw, &in); jerr != nil {
			slog.Warn("skipping invalid hub mcp", "file", ent.Name(), "error", jerr)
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
			slog.Warn("hub mcp ignoring icon", "file", ent.Name(), "error", ierr)
		}
		in.Icon = icon
		pluginJSON, connJSON, derr := hubCatalogDeclarations(in)
		if derr != nil {
			// 类型或声明不合法（含不认识的字段）：这次不更新这个条目（已有记录保持上一版有效声明），并报警。
			slog.Warn("skipping hub mcp with invalid plugin/connection declaration", "file", ent.Name(), "error", derr)
			continue
		}
		changed, uerr := s.upsertHubCatalogApp(ctx, in, pluginJSON, connJSON, nowMs)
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
		var rec controldb.AppCatalogRecord
		err := s.gdb.WithContext(ctx).
			Select("source").
			Where("slug = ?", slug).
			First(&rec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubCatalogSource(rec.Source) {
			continue
		}
		res := s.gdb.WithContext(ctx).
			Where("slug = ? AND source = ?", slug, rec.Source).
			Delete(&controldb.AppCatalogRecord{})
		if res.Error != nil {
			return removed, res.Error
		}
		if res.RowsAffected > 0 {
			s.invalidateCatalogConnections(ctx, slug, "", "", "")
			removed++
		}
	}
	return removed, nil
}

func (s *AppStore) upsertHubCatalogApp(ctx context.Context, in SaveCatalogAppInput, pluginJSON, connJSON string, nowMs int64) (bool, error) {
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
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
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

	var old controldb.AppCatalogRecord
	qerr := s.gdb.WithContext(ctx).
		Where("slug = ?", in.Slug).
		First(&old).Error

	switch {
	case errors.Is(qerr, gorm.ErrRecordNotFound):
		rec := controldb.AppCatalogRecord{
			AppID:                   in.AppID,
			Slug:                    in.Slug,
			Title:                   strings.TrimSpace(in.Title),
			Icon:                    in.Icon,
			Description:             strings.TrimSpace(in.Description),
			Kind:                    kind,
			AuthType:                authType,
			EndpointURL:             in.EndpointURL,
			TokenHeader:             tokHdr,
			TokenPrefix:             prefix,
			HeadersJSON:             hdrStr,
			TokenHint:               strings.TrimSpace(in.TokenHint),
			OAuthAuthorizeURL:       strings.TrimSpace(in.OAuthAuthorizeURL),
			OAuthTokenURL:           strings.TrimSpace(in.OAuthTokenURL),
			OAuthTokenBody:          tokBody,
			OAuthScopes:             strings.TrimSpace(in.OAuthScopes),
			OAuthClientID:           "",
			OAuthClientSecretCipher: "",
			Source:                  src,
			Enabled:                 enabledInt,
			PluginJSON:              pluginJSON,
			ConnectionJSON:          connJSON,
			UpdatedAtMs:             nowMs,
		}
		ierr := s.gdb.WithContext(ctx).Select("*").Create(&rec).Error
		return ierr == nil, ierr

	case qerr != nil:
		return false, qerr

	case !isHubCatalogSource(old.Source):
		// Admin customized (`source = 'admin'`) — do not overwrite intranet URLs, headers, or enabled toggle.
		return false, nil
	}

	if old.Title == strings.TrimSpace(in.Title) &&
		old.Icon == in.Icon &&
		old.Description == strings.TrimSpace(in.Description) &&
		old.Kind == kind &&
		old.AuthType == authType &&
		old.EndpointURL == in.EndpointURL &&
		old.TokenHeader == tokHdr &&
		old.TokenPrefix == prefix &&
		old.HeadersJSON == hdrStr &&
		old.TokenHint == strings.TrimSpace(in.TokenHint) &&
		old.OAuthAuthorizeURL == strings.TrimSpace(in.OAuthAuthorizeURL) &&
		old.OAuthTokenURL == strings.TrimSpace(in.OAuthTokenURL) &&
		old.OAuthTokenBody == tokBody &&
		old.OAuthScopes == strings.TrimSpace(in.OAuthScopes) &&
		old.PluginJSON == pluginJSON &&
		old.ConnectionJSON == connJSON &&
		old.Source == src {
		return false, nil
	}

	uerr := s.gdb.WithContext(ctx).
		Model(&controldb.AppCatalogRecord{}).
		Where("slug = ?", in.Slug).
		Updates(map[string]any{
			"title":               strings.TrimSpace(in.Title),
			"icon":                in.Icon,
			"description":         strings.TrimSpace(in.Description),
			"kind":                kind,
			"auth_type":           authType,
			"endpoint_url":        in.EndpointURL,
			"token_header":        tokHdr,
			"token_prefix":        prefix,
			"headers_json":        hdrStr,
			"token_hint":          strings.TrimSpace(in.TokenHint),
			"oauth_authorize_url": strings.TrimSpace(in.OAuthAuthorizeURL),
			"oauth_token_url":     strings.TrimSpace(in.OAuthTokenURL),
			"oauth_token_body":    tokBody,
			"oauth_scopes":        strings.TrimSpace(in.OAuthScopes),
			"plugin_json":         pluginJSON,
			"connection_json":     connJSON,
			"source":              src,
			"updated_at_ms":       nowMs,
		}).Error
	if uerr != nil {
		return false, uerr
	}
	// 工具服务地址或别名变了，已缓存的工具列表也要作废。
	if old.EndpointURL != in.EndpointURL || old.HeadersJSON != hdrStr || old.TokenHeader != tokHdr || old.TokenPrefix != prefix || old.PluginJSON != pluginJSON {
		s.invalidateCatalogConnections(ctx, in.Slug, old.EndpointURL, in.EndpointURL, hdrStr)
	}
	return true, nil
}

// invalidateCatalogConnections clears cached MCP `tools/list` sessions for `slug` (matching `bot-lite` `InvalidateServer`)
// and propagates catalog URL/header updates to existing connections that did not use a custom URL override.
func (s *AppStore) invalidateCatalogConnections(ctx context.Context, slug, oldURL, newURL, newHeadersJSON string) {
	var refs []controldb.AppConnectionRecord
	if err := s.gdb.WithContext(ctx).
		Select("connection_id, endpoint_url").
		Where("LOWER(slug) = LOWER(?)", slug).
		Find(&refs).Error; err != nil {
		return
	}

	nowMs := time.Now().UnixMilli()
	for _, r := range refs {
		if oldURL != "" && newURL != "" && r.EndpointURL == oldURL {
			_ = s.gdb.WithContext(ctx).
				Model(&controldb.AppConnectionRecord{}).
				Where("connection_id = ?", r.ConnectionID).
				Updates(map[string]any{
					"endpoint_url":  newURL,
					"headers_json":  newHeadersJSON,
					"updated_at_ms": nowMs,
				}).Error
		}
		s.invalidateSession(r.ConnectionID)
	}
}

func (s *AppStore) SetOnAppConnected(fn func(ctx context.Context, caller auth.Principal, slug, connectionID string)) {
	s.oauth.mu.Lock()
	s.oauth.onAppConnected = fn
	s.oauth.mu.Unlock()
}

func (s *AppStore) notifyAppConnected(ctx context.Context, caller auth.Principal, slug, connID string) {
	s.oauth.mu.Lock()
	fn := s.oauth.onAppConnected
	s.oauth.mu.Unlock()
	if fn != nil {
		fn(ctx, caller, slug, connID)
	}
}

func (s *AppStore) ListCatalog(ctx context.Context, includeDisabled bool) ([]CatalogApp, error) {
	q := s.gdb.WithContext(ctx).Model(&controldb.AppCatalogRecord{})
	if !includeDisabled {
		q = q.Where("enabled = 1")
	}
	var rows []controldb.AppCatalogRecord
	if err := q.Order("app_id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}

	out := make([]CatalogApp, len(rows))
	for i := range rows {
		out[i] = fromDBAppCatalog(rows[i])
	}
	if includeDisabled && len(out) > 0 {
		type slugCount struct {
			Slug  string `gorm:"column:slug"`
			Count int    `gorm:"column:cnt"`
		}
		var cRows []slugCount
		if cerr := s.gdb.WithContext(ctx).
			Model(&controldb.AppConnectionRecord{}).
			Select("LOWER(slug) AS slug, COUNT(*) AS cnt").
			Group("LOWER(slug)").
			Scan(&cRows).Error; cerr == nil {
			counts := make(map[string]int, len(cRows))
			for _, cr := range cRows {
				counts[cr.Slug] = cr.Count
			}
			for i := range out {
				out[i].ConnectionCount = counts[strings.ToLower(out[i].Slug)]
			}
		}
	}
	return out, nil
}

func (s *AppStore) GetCatalogApp(ctx context.Context, idOrSlug string) (CatalogApp, error) {
	clean := strings.ToLower(strings.TrimSpace(idOrSlug))
	var rec controldb.AppCatalogRecord
	err := s.gdb.WithContext(ctx).
		Where("LOWER(app_id) = ? OR LOWER(slug) = ? OR LOWER(title) = ?", clean, clean, clean).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return CatalogApp{}, ErrConnectionNotFound
	}
	if err != nil {
		return CatalogApp{}, err
	}
	return fromDBAppCatalog(rec), nil
}

func (s *AppStore) ListCatalogForUser(ctx context.Context, caller auth.Principal) ([]CatalogApp, error) {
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
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = ConnKindMCPHTTP
	}
	if !catalogKindRE.MatchString(kind) {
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
	// 插件声明：编辑器传了就严格校验后替换，没传就沿用原值（管理员只改描述时不能把 hub 的插件声明冲掉）。
	pluginJSON, connJSON, derr := catalogDeclarations(in)
	if derr != nil {
		return CatalogApp{}, ValidationError{Msg: "插件声明不合法：" + derr.Error()}
	}
	if isEmptyJSON(in.Plugin) {
		pluginJSON = cur.pluginJSON()
	}
	if isEmptyJSON(in.Connection) && len(in.Provides) == 0 && strings.TrimSpace(in.Provider) == "" && strings.TrimSpace(in.Family) == "" {
		connJSON = cur.connectionJSON()
	}
	if !isBuiltinKind(kind) && pluginJSON == "" {
		return CatalogApp{}, ValidationError{Msg: fmt.Sprintf("类型 %q 不是内置类型（mcp_http / coder），必须声明 plugin", kind)}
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
	rec := controldb.AppCatalogRecord{
		AppID:                   appID,
		Slug:                    slug,
		Title:                   title,
		Icon:                    icon,
		Description:             strings.TrimSpace(in.Description),
		Kind:                    kind,
		AuthType:                authType,
		EndpointURL:             endpoint,
		TokenHeader:             tokHdr,
		TokenPrefix:             tokPrefix,
		HeadersJSON:             string(hdrJSON),
		TokenHint:               strings.TrimSpace(in.TokenHint),
		OAuthAuthorizeURL:       strings.TrimSpace(in.OAuthAuthorizeURL),
		OAuthTokenURL:           strings.TrimSpace(in.OAuthTokenURL),
		OAuthTokenBody:          tokBody,
		OAuthScopes:             strings.TrimSpace(in.OAuthScopes),
		OAuthClientID:           strings.TrimSpace(in.OAuthClientID),
		OAuthClientSecretCipher: secretCipher,
		Source:                  "admin",
		Enabled:                 enInt,
		PluginJSON:              pluginJSON,
		ConnectionJSON:          connJSON,
		UpdatedAtMs:             nowMs,
	}
	err := s.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "slug"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"title",
				"icon",
				"description",
				"kind",
				"auth_type",
				"endpoint_url",
				"token_header",
				"token_prefix",
				"headers_json",
				"token_hint",
				"oauth_authorize_url",
				"oauth_token_url",
				"oauth_token_body",
				"oauth_scopes",
				"oauth_client_id",
				"oauth_client_secret_cipher",
				"plugin_json",
				"connection_json",
				"source",
				"enabled",
				"updated_at_ms",
			}),
		}).
		Create(&rec).Error
	if err != nil {
		return CatalogApp{}, err
	}
	if cur.AppID != "" {
		curHdrJSON, _ := json.Marshal(cur.Headers)
		if len(curHdrJSON) == 0 || string(curHdrJSON) == "null" {
			curHdrJSON = []byte("{}")
		}
		if cur.EndpointURL != endpoint || string(curHdrJSON) != string(hdrJSON) || cur.TokenHeader != tokHdr || cur.TokenPrefix != tokPrefix || cur.pluginJSON() != pluginJSON {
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
	if err := s.gdb.WithContext(ctx).
		Model(&controldb.AppCatalogRecord{}).
		Where("app_id = ?", cur.AppID).
		Updates(map[string]any{
			"enabled":       enInt,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error; err != nil {
		return CatalogApp{}, err
	}
	return s.GetCatalogApp(ctx, cur.Slug)
}

func (s *AppStore) DeleteCatalogAppAdmin(ctx context.Context, idOrSlug string) error {
	return s.gdb.WithContext(ctx).
		Where("app_id = ? OR slug = ?", idOrSlug, idOrSlug).
		Delete(&controldb.AppCatalogRecord{}).Error
}

// ConnectCatalogApp validates required fields & live connectivity before connecting a user to a catalog app.
// toolServiceURLOverride 非空时用它作为插件连接的 MCP 服务地址（用户在"高级设置"里改的地址）。
func (s *AppStore) ConnectCatalogApp(ctx context.Context, caller auth.Principal, slug, token, endpointOverride, toolServiceURLOverride string) (AppConnection, error) {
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
	return s.saveCatalogConnection(ctx, caller, cat, sec, endpoint, toolServiceURLOverride)
}

func (s *AppStore) saveCatalogConnection(ctx context.Context, caller auth.Principal, cat CatalogApp, token, endpointOverride, toolServiceURLOverride string) (AppConnection, error) {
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
	in := SaveConnectionInput{
		ConnectionID: existingID,
		Name:         cat.Title,
		Slug:         cat.Slug,
		Kind:         cat.Kind,
		EndpointURL:  endpoint,
		AuthHeader:   cat.TokenHeader,
		AuthPrefix:   &prefix,
		Secret:       &sec,
		Headers:      cat.Headers,
	}
	if override := strings.TrimSpace(toolServiceURLOverride); override != "" {
		in.ToolServiceURL = &override
	}
	conn, err := s.SaveConnection(ctx, caller, in)
	if err != nil {
		return AppConnection{}, err
	}
	s.notifyAppConnected(ctx, caller, cat.Slug, conn.ConnectionID)
	return conn, nil
}

// BuildBotAppsPromptSection summarizes granted, grantable, and connectable external apps
// so the Bot knows when to call `app_connect`, `app_grant`, or `app_revoke` (`0002-mcp` §6.1).
func (s *AppStore) BuildBotAppsPromptSection(ctx context.Context, caller auth.Principal, botID string) string {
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
