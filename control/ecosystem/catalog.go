package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
	Kind               string            `json:"kind"`      // github | gitea | coder | mcp_http
	AuthType           string            `json:"auth_type"` // token | oauth | none
	EndpointURL        string            `json:"endpoint_url"`
	TokenHeader        string            `json:"token_header"`
	TokenPrefix        string            `json:"token_prefix"`
	Headers            map[string]string `json:"headers,omitempty"`
	TokenHint          string            `json:"token_hint"`
	TokenCreateURL     string            `json:"token_create_url,omitempty"`
	OAuthAuthorizeURL  string            `json:"oauth_authorize_url,omitempty"`
	OAuthTokenURL      string            `json:"oauth_token_url,omitempty"`
	OAuthAuthorizePath string            `json:"oauth_authorize_path,omitempty"`
	OAuthTokenPath     string            `json:"oauth_token_path,omitempty"`
	OAuthTokenBody     string            `json:"oauth_token_body,omitempty"` // form | json
	OAuthScopes        string            `json:"oauth_scopes,omitempty"`
	OAuthClientID      string            `json:"oauth_client_id,omitempty"`
	HasClientSecret    bool              `json:"has_client_secret,omitempty"`
	NeedsUserClient    bool              `json:"needs_user_client,omitempty"`
	SupportsDeviceFlow bool              `json:"supports_device_flow,omitempty"`
	EndpointReady      bool              `json:"endpoint_ready,omitempty"`
	AuthReady          bool              `json:"auth_ready,omitempty"`
	Source             string            `json:"source,omitempty"`
	Enabled            bool              `json:"enabled"`
	ConnectionCount    int               `json:"connection_count,omitempty"`
	UpdatedAtMs        int64             `json:"updated_at_ms"`
	Connected          *AppConnection    `json:"connected,omitempty"`

	oauthClientSecretCipher string
}

type SaveCatalogAppInput struct {
	AppID              string            `json:"app_id,omitempty"`
	Slug               string            `json:"slug"`
	Title              string            `json:"title"`
	Icon               string            `json:"icon,omitempty"` // hub 来源：mcp/icons/ 下的相对路径；管理员来源：data:image/svg+xml;base64,…
	Description        string            `json:"description"`
	Kind               string            `json:"kind"`
	AuthType           string            `json:"auth_type"`
	EndpointURL        string            `json:"endpoint_url"`
	TokenHeader        string            `json:"token_header,omitempty"`
	TokenPrefix        *string           `json:"token_prefix,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
	TokenHint          string            `json:"token_hint,omitempty"`
	TokenCreateURL     string            `json:"token_create_url,omitempty"`
	OAuthAuthorizeURL  string            `json:"oauth_authorize_url,omitempty"`
	OAuthTokenURL      string            `json:"oauth_token_url,omitempty"`
	OAuthAuthorizePath string            `json:"oauth_authorize_path,omitempty"`
	OAuthTokenPath     string            `json:"oauth_token_path,omitempty"`
	OAuthTokenBody     string            `json:"oauth_token_body,omitempty"`
	OAuthScopes        string            `json:"oauth_scopes,omitempty"`
	OAuthClientID      string            `json:"oauth_client_id,omitempty"`
	OAuthClientSecret  *string           `json:"oauth_client_secret,omitempty"`
	Enabled            *bool             `json:"enabled,omitempty"`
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
	refreshLocks       map[string]*sync.Mutex
	githubOAuthBaseURL string // overrideable in tests (defaults to "https://github.com")
	onAppConnected     func(ctx context.Context, caller auth.Principal, slug, connectionID string)
}

func supportsGitHubDeviceFlow(slug, kind string) bool {
	clean := strings.ToLower(strings.TrimSpace(slug))
	return clean == "github" || clean == "github-mcp" || strings.EqualFold(strings.TrimSpace(kind), ConnKindGitHub)
}

// isMCPOAuthDiscovery reports whether a catalog entry uses MCP Authorization Spec
// auto-discovery (RFC 9728 + RFC 8414 + PKCE + RFC 7591 DCR): `auth_type == "oauth"`
// on an `mcp_http` app without static authorize/token URLs configured.
func isMCPOAuthDiscovery(a CatalogApp) bool {
	return a.AuthType == "oauth" &&
		a.Kind == ConnKindMCPHTTP &&
		strings.TrimSpace(a.OAuthAuthorizeURL) == "" &&
		strings.TrimSpace(a.OAuthTokenURL) == ""
}

func defaultOAuthPathsForApp(slug, kind string) (authPath, tokenPath string) {
	clean := strings.ToLower(strings.TrimSpace(slug))
	switch {
	case clean == "gitea" || clean == "gitea-mcp" || strings.EqualFold(strings.TrimSpace(kind), ConnKindGitea):
		return "/login/oauth/authorize", "/login/oauth/access_token"
	case clean == "gitlab" || clean == "gitlab-mcp":
		return "/oauth/authorize", "/oauth/token"
	case clean == "jira" || clean == "jira-dc":
		return "/rest/oauth2/latest/authorize", "/rest/oauth2/latest/token"
	default:
		return "", ""
	}
}

func deriveOAuthBaseURL(endpointURL string) string {
	u, err := url.Parse(strings.TrimSpace(endpointURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	p := strings.TrimRight(u.Path, "/")
	for _, suf := range []string{"/api/v1", "/api/v4", "/v1/mcp", "/http/mcp", "/mcp"} {
		if strings.HasSuffix(strings.ToLower(p), suf) {
			p = p[:len(p)-len(suf)]
			break
		}
	}
	u.Path = strings.TrimRight(p, "/")
	return strings.TrimRight(u.String(), "/")
}

func joinBaseAndPath(baseURL, relPath string) string {
	rel := strings.TrimSpace(relPath)
	if rel == "" {
		return ""
	}
	if strings.HasPrefix(rel, "http://") || strings.HasPrefix(rel, "https://") {
		return rel
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	return base + rel
}

func resolveCatalogOAuthEndpoints(cat CatalogApp, endpointOverride string) (authURL, tokenURL string) {
	override := strings.TrimSpace(endpointOverride)
	if override == "" && strings.TrimSpace(cat.OAuthAuthorizeURL) != "" && strings.TrimSpace(cat.OAuthTokenURL) != "" {
		return strings.TrimSpace(cat.OAuthAuthorizeURL), strings.TrimSpace(cat.OAuthTokenURL)
	}
	effectiveEndpoint := override
	if effectiveEndpoint == "" {
		effectiveEndpoint = strings.TrimSpace(cat.EndpointURL)
	}
	authPath := strings.TrimSpace(cat.OAuthAuthorizePath)
	tokenPath := strings.TrimSpace(cat.OAuthTokenPath)
	if authPath == "" || tokenPath == "" {
		defAuth, defTok := defaultOAuthPathsForApp(cat.Slug, cat.Kind)
		if authPath == "" {
			authPath = defAuth
		}
		if tokenPath == "" {
			tokenPath = defTok
		}
	}
	base := deriveOAuthBaseURL(effectiveEndpoint)
	authURL = strings.TrimSpace(cat.OAuthAuthorizeURL)
	tokenURL = strings.TrimSpace(cat.OAuthTokenURL)
	if override != "" || authURL == "" {
		if derived := joinBaseAndPath(base, authPath); derived != "" {
			authURL = derived
		}
	}
	if override != "" || tokenURL == "" {
		if derived := joinBaseAndPath(base, tokenPath); derived != "" {
			tokenURL = derived
		}
	}
	return authURL, tokenURL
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
		TokenCreateURL:          r.TokenCreateURL,
		OAuthAuthorizeURL:       r.OAuthAuthorizeURL,
		OAuthTokenURL:           r.OAuthTokenURL,
		OAuthAuthorizePath:      r.OAuthAuthorizePath,
		OAuthTokenPath:          r.OAuthTokenPath,
		OAuthTokenBody:          r.OAuthTokenBody,
		OAuthScopes:             r.OAuthScopes,
		OAuthClientID:           r.OAuthClientID,
		Source:                  r.Source,
		Enabled:                 r.Enabled != 0,
		UpdatedAtMs:             r.UpdatedAtMs,
		oauthClientSecretCipher: r.OAuthClientSecretCipher,
	}
	a.HasClientSecret = a.oauthClientSecretCipher != ""
	a.NeedsUserClient = a.AuthType == "oauth" && !isMCPOAuthDiscovery(a) && a.OAuthClientID == ""
	a.SupportsDeviceFlow = supportsGitHubDeviceFlow(a.Slug, a.Kind)
	a.EndpointReady = isCatalogEndpointReady(a.EndpointURL, a.Source)
	_ = json.Unmarshal([]byte(r.HeadersJSON), &a.Headers)
	return a
}

func (s *AppStore) decorateCatalogApp(a CatalogApp, sharedGitHubClientID string) CatalogApp {
	a.EndpointReady = isCatalogEndpointReady(a.EndpointURL, a.Source)
	a.SupportsDeviceFlow = supportsGitHubDeviceFlow(a.Slug, a.Kind)
	a.NeedsUserClient = a.AuthType == "oauth" && !isMCPOAuthDiscovery(a) && a.OAuthClientID == ""
	deviceClientID := strings.TrimSpace(a.OAuthClientID)
	if deviceClientID == "" && a.SupportsDeviceFlow {
		deviceClientID = strings.TrimSpace(sharedGitHubClientID)
	}
	hasDeviceClient := a.SupportsDeviceFlow && deviceClientID != ""
	a.AuthReady = a.EndpointReady && (a.AuthType == "none" ||
		(a.AuthType == "oauth" && !a.NeedsUserClient) ||
		hasDeviceClient)
	return a
}

func (s *AppStore) lookupSharedGitHubClientID(ctx context.Context) string {
	var rec controldb.AppCatalogRecord
	err := s.gdb.WithContext(ctx).
		Select("oauth_client_id").
		Where("LOWER(slug) = ?", "github").
		First(&rec).Error
	if err != nil {
		return ""
	}
	return strings.TrimSpace(rec.OAuthClientID)
}

func (s *AppStore) SetOnAppConnected(fn func(ctx context.Context, caller auth.Principal, slug, connectionID string)) {
	s.oauth.mu.Lock()
	s.oauth.onAppConnected = fn
	s.oauth.mu.Unlock()
}

func (s *AppStore) SetGitHubOAuthBaseURL(raw string) {
	s.oauth.mu.Lock()
	s.oauth.githubOAuthBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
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

	sharedGitHubClientID := ""
	for i := range rows {
		if strings.EqualFold(rows[i].Slug, "github") && strings.TrimSpace(rows[i].OAuthClientID) != "" {
			sharedGitHubClientID = strings.TrimSpace(rows[i].OAuthClientID)
			break
		}
	}
	out := make([]CatalogApp, len(rows))
	for i := range rows {
		out[i] = s.decorateCatalogApp(fromDBAppCatalog(rows[i]), sharedGitHubClientID)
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
	a := fromDBAppCatalog(rec)
	sharedGitHubClientID := ""
	if a.OAuthClientID == "" && supportsGitHubDeviceFlow(a.Slug, a.Kind) && !strings.EqualFold(a.Slug, "github") {
		sharedGitHubClientID = s.lookupSharedGitHubClientID(ctx)
	}
	return s.decorateCatalogApp(a, sharedGitHubClientID), nil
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
	tokenCreateURL := strings.TrimSpace(in.TokenCreateURL)
	if tokenCreateURL != "" {
		if u, perr := url.Parse(tokenCreateURL); perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return CatalogApp{}, ValidationError{Msg: "令牌生成链接必须是合法的 http/https 地址"}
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
	oauthAuthPath := strings.TrimSpace(in.OAuthAuthorizePath)
	if oauthAuthPath == "" {
		oauthAuthPath = cur.OAuthAuthorizePath
	}
	oauthTokenPath := strings.TrimSpace(in.OAuthTokenPath)
	if oauthTokenPath == "" {
		oauthTokenPath = cur.OAuthTokenPath
	}
	oauthAuthURL := strings.TrimSpace(in.OAuthAuthorizeURL)
	oauthTokenURL := strings.TrimSpace(in.OAuthTokenURL)
	if authType == "oauth" {
		// For `mcp_http` with both static OAuth URLs empty, leave them empty to enable
		// standard MCP OAuth 2.1 auto-discovery (RFC 9728 / RFC 8414 / PKCE / DCR).
		// For non-MCP kinds (e.g. self-hosted Gitea), auto-derive static URLs from path templates.
		if kind != ConnKindMCPHTTP && (oauthAuthURL == "" || oauthTokenURL == "") {
			derivedAuth, derivedTok := resolveCatalogOAuthEndpoints(CatalogApp{
				Slug:               slug,
				Kind:               kind,
				EndpointURL:        endpoint,
				OAuthAuthorizeURL:  oauthAuthURL,
				OAuthTokenURL:      oauthTokenURL,
				OAuthAuthorizePath: oauthAuthPath,
				OAuthTokenPath:     oauthTokenPath,
			}, "")
			if oauthAuthURL == "" {
				oauthAuthURL = derivedAuth
			}
			if oauthTokenURL == "" {
				oauthTokenURL = derivedTok
			}
		}
		if kind == ConnKindMCPHTTP && oauthAuthURL == "" && oauthTokenURL == "" {
			// MCP OAuth 2.1 auto-discovery mode — no static authorize/token URLs required.
		} else {
			if oauthAuthURL == "" || oauthTokenURL == "" {
				return CatalogApp{}, ValidationError{Msg: "OAuth 授权地址与 Token 地址需同时填写（MCP 服务可全部留空以启用自动发现）"}
			}
			if _, err := ssrf.ValidateExternalEndpoint(oauthAuthURL, true); err != nil {
				return CatalogApp{}, ValidationError{Msg: "OAuth 授权地址不合法：" + err.Error()}
			}
			if _, err := ssrf.ValidateExternalEndpoint(oauthTokenURL, true); err != nil {
				return CatalogApp{}, ValidationError{Msg: "OAuth Token 地址不合法：" + err.Error()}
			}
		}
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
		TokenCreateURL:          tokenCreateURL,
		OAuthAuthorizeURL:       oauthAuthURL,
		OAuthTokenURL:           oauthTokenURL,
		OAuthAuthorizePath:      oauthAuthPath,
		OAuthTokenPath:          oauthTokenPath,
		OAuthTokenBody:          tokBody,
		OAuthScopes:             strings.TrimSpace(in.OAuthScopes),
		OAuthClientID:           strings.TrimSpace(in.OAuthClientID),
		OAuthClientSecretCipher: secretCipher,
		Source:                  "admin",
		Enabled:                 enInt,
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
				"token_create_url",
				"oauth_authorize_url",
				"oauth_token_url",
				"oauth_authorize_path",
				"oauth_token_path",
				"oauth_token_body",
				"oauth_scopes",
				"oauth_client_id",
				"oauth_client_secret_cipher",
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
func (s *AppStore) ConnectCatalogApp(ctx context.Context, caller auth.Principal, slug, token, endpointOverride string) (AppConnection, error) {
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

func (s *AppStore) saveCatalogConnectionInternal(ctx context.Context, caller auth.Principal, cat CatalogApp, token, endpointOverride string) (AppConnection, error) {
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
	return s.SaveConnection(ctx, caller, SaveConnectionInput{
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
}

func (s *AppStore) saveCatalogConnection(ctx context.Context, caller auth.Principal, cat CatalogApp, token, endpointOverride string) (AppConnection, error) {
	conn, err := s.saveCatalogConnectionInternal(ctx, caller, cat, token, endpointOverride)
	if err != nil {
		return AppConnection{}, err
	}
	s.notifyAppConnected(ctx, caller, cat.Slug, conn.ConnectionID)
	return conn, nil
}

func (s *AppStore) saveCatalogConnectionWithOAuth(ctx context.Context, caller auth.Principal, cat CatalogApp, bundle oauthTokenBundle, endpointOverride string) (AppConnection, error) {
	conn, err := s.saveCatalogConnectionInternal(ctx, caller, cat, bundle.AccessToken, endpointOverride)
	if err != nil {
		return AppConnection{}, err
	}
	if strings.TrimSpace(bundle.RefreshToken) != "" || bundle.ExpiresAtMs > 0 {
		if merr := s.saveConnectionOAuthMetadata(ctx, caller, conn.ConnectionID, bundle); merr != nil {
			return AppConnection{}, merr
		}
		if updated, gerr := s.GetConnection(ctx, caller, conn.ConnectionID); gerr == nil {
			conn = updated
		}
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
