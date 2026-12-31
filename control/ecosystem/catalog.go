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
	"github.com/curu-labs/vbot-controld/control/vault"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type DeviceFlowConfig struct {
	DeviceCodeURL string `json:"device_code_url"`
	TokenURL      string `json:"token_url"`
	Scope         string `json:"scope,omitempty"`
}

type CatalogApp struct {
	AppID              string            `json:"app_id"`
	Slug               string            `json:"slug"`
	Title              string            `json:"title"`
	Icon               string            `json:"icon,omitempty"` // 内嵌 SVG（data:image/svg+xml;base64,…）；为空时客户端回退显示首字母
	Description        string            `json:"description"`
	Kind               string            `json:"kind" enum:"mcp_http,http_api"`     // mcp_http | http_api
	AuthType           string            `json:"auth_type" enum:"token,oauth,none"` // token | oauth | none
	Scope              string            `json:"scope" enum:"user,platform"`        // user | platform
	EndpointURL        string            `json:"endpoint_url"`
	ServiceURL         string            `json:"service_url,omitempty"`
	ProbePath          string            `json:"probe_path,omitempty"`
	Provides           []string          `json:"provides,omitempty"`
	AlwaysConfirm      []string          `json:"always_confirm,omitempty"`
	DeviceFlow         *DeviceFlowConfig `json:"device_flow,omitempty"`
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
	HasPlatformSecret  bool              `json:"has_platform_secret,omitempty"`
	PlatformSecretMask string            `json:"platform_secret_mask,omitempty"`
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
	platformSecretCipher    string
}

type SaveCatalogAppInput struct {
	AppID              string            `json:"app_id,omitempty"`
	Slug               string            `json:"slug"`
	Title              string            `json:"title"`
	Icon               string            `json:"icon,omitempty"` // hub 来源：mcp/icons/ 下的相对路径；管理员来源：data:image/svg+xml;base64,…
	Description        string            `json:"description"`
	Kind               string            `json:"kind" enum:"mcp_http,http_api"`
	AuthType           string            `json:"auth_type" enum:"token,oauth,none"`
	Scope              string            `json:"scope,omitempty" enum:"user,platform"` // user | platform
	EndpointURL        string            `json:"endpoint_url"`
	ServiceURL         string            `json:"service_url,omitempty"`
	ProbePath          string            `json:"probe_path,omitempty"`
	Provides           []string          `json:"provides,omitempty"`
	AlwaysConfirm      []string          `json:"always_confirm,omitempty"`
	DeviceFlow         *DeviceFlowConfig `json:"device_flow,omitempty"`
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
	PlatformSecret     *string           `json:"platform_secret,omitempty"`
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
	mu                sync.Mutex
	deviceCancels     map[string]localFlowCancel
	refreshLocks      map[string]*sync.Mutex
	deviceFlowBaseURL string // optional test override redirecting device flow host to a local mock server
	onAppConnected    func(ctx context.Context, caller auth.Principal, slug, connectionID string)
}

func normalizeCatalogScope(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), ScopePlatform) {
		return ScopePlatform
	}
	return ScopeUser
}

func hasDeviceFlow(a CatalogApp) bool {
	return a.DeviceFlow != nil &&
		strings.TrimSpace(a.DeviceFlow.DeviceCodeURL) != "" &&
		strings.TrimSpace(a.DeviceFlow.TokenURL) != ""
}

func normalizeStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		clean := strings.TrimSpace(it)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func marshalStringListJSON(items []string) string {
	clean := normalizeStringList(items)
	if len(clean) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(clean)
	return string(b)
}

func normalizeDeviceFlowConfig(df *DeviceFlowConfig) (*DeviceFlowConfig, string, error) {
	if df == nil {
		return nil, "", nil
	}
	codeURL := strings.TrimSpace(df.DeviceCodeURL)
	tokURL := strings.TrimSpace(df.TokenURL)
	scope := strings.TrimSpace(df.Scope)
	if codeURL == "" && tokURL == "" {
		return nil, "", nil
	}
	if codeURL == "" || tokURL == "" {
		return nil, "", ValidationError{Msg: "device_flow 必须同时填写 device_code_url 与 token_url"}
	}
	if _, err := ssrf.ValidateExternalEndpoint(codeURL, true); err != nil {
		return nil, "", ValidationError{Msg: "device_flow.device_code_url 不合法：" + err.Error()}
	}
	if _, err := ssrf.ValidateExternalEndpoint(tokURL, true); err != nil {
		return nil, "", ValidationError{Msg: "device_flow.token_url 不合法：" + err.Error()}
	}
	clean := &DeviceFlowConfig{
		DeviceCodeURL: codeURL,
		TokenURL:      tokURL,
		Scope:         scope,
	}
	b, _ := json.Marshal(clean)
	return clean, string(b), nil
}

// isMCPOAuthDiscovery reports whether a catalog entry uses MCP Authorization Spec
// auto-discovery (RFC 9728 + RFC 8414 + PKCE + RFC 7591 DCR): `auth_type == "oauth"`
// on an `mcp_http` app without static authorize/token URLs or relative path templates.
func isMCPOAuthDiscovery(a CatalogApp) bool {
	return a.AuthType == "oauth" &&
		a.Kind == ConnKindMCPHTTP &&
		strings.TrimSpace(a.OAuthAuthorizeURL) == "" &&
		strings.TrimSpace(a.OAuthTokenURL) == "" &&
		strings.TrimSpace(a.OAuthAuthorizePath) == "" &&
		strings.TrimSpace(a.OAuthTokenPath) == ""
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
		if strings.TrimSpace(cat.ServiceURL) != "" {
			effectiveEndpoint = strings.TrimSpace(cat.ServiceURL)
		} else {
			effectiveEndpoint = strings.TrimSpace(cat.EndpointURL)
		}
	}
	authPath := strings.TrimSpace(cat.OAuthAuthorizePath)
	tokenPath := strings.TrimSpace(cat.OAuthTokenPath)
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
		Kind:                    normalizeConnKind(r.Kind),
		AuthType:                r.AuthType,
		Scope:                   normalizeCatalogScope(r.Scope),
		EndpointURL:             r.EndpointURL,
		ServiceURL:              r.ServiceURL,
		ProbePath:               r.ProbePath,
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
		PlatformSecretMask:      r.PlatformSecretMask,
		Source:                  r.Source,
		Enabled:                 r.Enabled != 0,
		UpdatedAtMs:             r.UpdatedAtMs,
		oauthClientSecretCipher: r.OAuthClientSecretCipher,
		platformSecretCipher:    r.PlatformSecretCipher,
	}
	a.HasClientSecret = a.oauthClientSecretCipher != ""
	a.HasPlatformSecret = a.platformSecretCipher != ""
	if strings.TrimSpace(r.ProvidesJSON) != "" {
		_ = json.Unmarshal([]byte(r.ProvidesJSON), &a.Provides)
	}
	if strings.TrimSpace(r.AlwaysConfirmJSON) != "" {
		_ = json.Unmarshal([]byte(r.AlwaysConfirmJSON), &a.AlwaysConfirm)
	}
	if strings.TrimSpace(r.DeviceFlowJSON) != "" {
		var df DeviceFlowConfig
		if json.Unmarshal([]byte(r.DeviceFlowJSON), &df) == nil && df.DeviceCodeURL != "" && df.TokenURL != "" {
			a.DeviceFlow = &df
		}
	}
	a.NeedsUserClient = a.Scope != ScopePlatform && a.AuthType == "oauth" && !isMCPOAuthDiscovery(a) && a.OAuthClientID == ""
	a.SupportsDeviceFlow = hasDeviceFlow(a)
	a.EndpointReady = isCatalogEndpointReady(a.EndpointURL, a.Source)
	_ = json.Unmarshal([]byte(r.HeadersJSON), &a.Headers)
	return a
}

func (s *AppStore) decorateCatalogApp(a CatalogApp, sharedDeviceClientByURL map[string]string) CatalogApp {
	a.EndpointReady = isCatalogEndpointReady(a.EndpointURL, a.Source)
	a.SupportsDeviceFlow = hasDeviceFlow(a)
	a.NeedsUserClient = a.Scope != ScopePlatform && a.AuthType == "oauth" && !isMCPOAuthDiscovery(a) && a.OAuthClientID == ""
	if a.Scope == ScopePlatform {
		a.AuthReady = a.EndpointReady && (a.AuthType == "none" || a.HasPlatformSecret)
		return a
	}
	deviceClientID := strings.TrimSpace(a.OAuthClientID)
	if deviceClientID == "" && a.SupportsDeviceFlow && sharedDeviceClientByURL != nil {
		deviceClientID = strings.TrimSpace(sharedDeviceClientByURL[strings.TrimSpace(a.DeviceFlow.DeviceCodeURL)])
	}
	hasDeviceClient := a.SupportsDeviceFlow && deviceClientID != ""
	a.AuthReady = a.EndpointReady && (a.AuthType == "none" ||
		(a.AuthType == "oauth" && !a.NeedsUserClient) ||
		hasDeviceClient)
	return a
}

// lookupSharedDeviceClientID finds an admin-configured OAuth Client ID on any sibling catalog
// entry that shares the exact same RFC 8628 `device_code_url`, avoiding duplicate entry without
// hardcoding any vendor slug.
func (s *AppStore) lookupSharedDeviceClientID(ctx context.Context, deviceCodeURL string) string {
	want := strings.TrimSpace(deviceCodeURL)
	if want == "" {
		return ""
	}
	var rows []controldb.AppCatalogRecord
	if err := s.gdb.WithContext(ctx).
		Select("oauth_client_id, device_flow_json").
		Where("oauth_client_id <> '' AND device_flow_json <> ''").
		Find(&rows).Error; err != nil {
		return ""
	}
	for _, r := range rows {
		var df DeviceFlowConfig
		if json.Unmarshal([]byte(r.DeviceFlowJSON), &df) == nil && strings.TrimSpace(df.DeviceCodeURL) == want {
			return strings.TrimSpace(r.OAuthClientID)
		}
	}
	return ""
}

func (s *AppStore) SetOnAppConnected(fn func(ctx context.Context, caller auth.Principal, slug, connectionID string)) {
	s.oauth.mu.Lock()
	s.oauth.onAppConnected = fn
	s.oauth.mu.Unlock()
}

// SetDeviceFlowBaseURL overrides the scheme+host of RFC 8628 device flow endpoints (for mock server tests).
func (s *AppStore) SetDeviceFlowBaseURL(raw string) {
	s.oauth.mu.Lock()
	s.oauth.deviceFlowBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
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

	parsed := make([]CatalogApp, len(rows))
	sharedDeviceClientByURL := make(map[string]string)
	for i := range rows {
		parsed[i] = fromDBAppCatalog(rows[i])
		if hasDeviceFlow(parsed[i]) && strings.TrimSpace(parsed[i].OAuthClientID) != "" {
			u := strings.TrimSpace(parsed[i].DeviceFlow.DeviceCodeURL)
			if _, exists := sharedDeviceClientByURL[u]; !exists {
				sharedDeviceClientByURL[u] = strings.TrimSpace(parsed[i].OAuthClientID)
			}
		}
	}
	out := make([]CatalogApp, len(rows))
	for i := range parsed {
		out[i] = s.decorateCatalogApp(parsed[i], sharedDeviceClientByURL)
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
	var shared map[string]string
	if a.OAuthClientID == "" && hasDeviceFlow(a) {
		if cid := s.lookupSharedDeviceClientID(ctx, a.DeviceFlow.DeviceCodeURL); cid != "" {
			shared = map[string]string{strings.TrimSpace(a.DeviceFlow.DeviceCodeURL): cid}
		}
	}
	return s.decorateCatalogApp(a, shared), nil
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
	kind := normalizeConnKind(in.Kind)
	if kind == "" {
		kind = ConnKindMCPHTTP
	}
	switch kind {
	case ConnKindMCPHTTP, ConnKindHTTPAPI:
	default:
		return CatalogApp{}, ValidationError{Msg: fmt.Sprintf("不支持的应用类型 %q", kind)}
	}
	serviceURL := strings.TrimSpace(in.ServiceURL)
	if serviceURL != "" {
		if _, err := ssrf.ValidateExternalEndpoint(serviceURL, true); err != nil {
			return CatalogApp{}, ValidationError{Msg: "上游服务基础地址（service_url）不合法：" + err.Error()}
		}
		serviceURL = strings.TrimRight(serviceURL, "/")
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
		// Derive static OAuth URLs from relative path templates when provided (e.g. self-hosted Gitea),
		// otherwise leave both empty on `mcp_http` apps to enable standard MCP OAuth 2.1 auto-discovery.
		if (oauthAuthURL == "" || oauthTokenURL == "") && (oauthAuthPath != "" || oauthTokenPath != "") {
			derivedAuth, derivedTok := resolveCatalogOAuthEndpoints(CatalogApp{
				Slug:               slug,
				Kind:               kind,
				EndpointURL:        endpoint,
				ServiceURL:         serviceURL,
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
	scope := cur.Scope
	if strings.TrimSpace(in.Scope) != "" {
		switch strings.ToLower(strings.TrimSpace(in.Scope)) {
		case ScopeUser, ScopePlatform:
			scope = normalizeCatalogScope(in.Scope)
		default:
			return CatalogApp{}, ValidationError{Msg: "作用域只能是 user 或 platform"}
		}
	} else if scope == "" {
		scope = ScopeUser
	}
	if scope == ScopePlatform && kind != ConnKindMCPHTTP {
		return CatalogApp{}, ValidationError{Msg: "平台共享模式仅支持 mcp_http 类型应用"}
	}
	probePath := strings.TrimSpace(in.ProbePath)
	if probePath == "" {
		probePath = cur.ProbePath
	}
	if probePath != "" && (!strings.HasPrefix(probePath, "/") || strings.ContainsAny(probePath, " \t\r\n")) {
		return CatalogApp{}, ValidationError{Msg: "探活路径（probe_path）必须是以 / 开头的相对路径"}
	}
	provides := cur.Provides
	if in.Provides != nil {
		provides = normalizeStringList(in.Provides)
	}
	alwaysConfirm := cur.AlwaysConfirm
	if in.AlwaysConfirm != nil {
		alwaysConfirm = normalizeStringList(in.AlwaysConfirm)
	}
	dfCfg := cur.DeviceFlow
	if in.DeviceFlow != nil {
		dfCfg = in.DeviceFlow
	}
	_, deviceFlowJSON, dferr := normalizeDeviceFlowConfig(dfCfg)
	if dferr != nil {
		return CatalogApp{}, dferr
	}
	platformSecretCipher := cur.platformSecretCipher
	platformSecretMask := cur.PlatformSecretMask
	platformSecretChanged := false
	if in.PlatformSecret != nil {
		rawPlat := strings.TrimSpace(*in.PlatformSecret)
		if rawPlat == "" {
			platformSecretCipher = ""
			platformSecretMask = ""
		} else {
			enc, err := s.vault.Encrypt(rawPlat)
			if err != nil {
				return CatalogApp{}, err
			}
			platformSecretCipher = enc
			platformSecretMask = vault.MaskSecret(rawPlat)
		}
		platformSecretChanged = true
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
		Scope:                   scope,
		EndpointURL:             endpoint,
		ServiceURL:              serviceURL,
		ProbePath:               probePath,
		ProvidesJSON:            marshalStringListJSON(provides),
		AlwaysConfirmJSON:       marshalStringListJSON(alwaysConfirm),
		DeviceFlowJSON:          deviceFlowJSON,
		PlatformSecretCipher:    platformSecretCipher,
		PlatformSecretMask:      platformSecretMask,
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
				"scope",
				"endpoint_url",
				"service_url",
				"probe_path",
				"provides_json",
				"always_confirm_json",
				"device_flow_json",
				"platform_secret_cipher",
				"platform_secret_mask",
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
		if cur.EndpointURL != endpoint || cur.Kind != kind || string(curHdrJSON) != string(hdrJSON) || cur.TokenHeader != tokHdr || cur.TokenPrefix != tokPrefix || cur.Scope != scope || platformSecretChanged {
			s.invalidateCatalogConnections(ctx, slug, cur.Kind, kind, cur.EndpointURL, endpoint, tokHdr, tokPrefix, string(hdrJSON))
			s.invalidateSession(platformSessionKey(appID))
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
		ProbePath:   cat.ProbePath,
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
// plus a lightweight `<mcp_servers>` directory (using cached SQL metadata only, never
// decrypting Vault secrets) so the Bot knows when to call `app_connect`, `app_grant`,
// `mcp_discover_tools`, or `mcp_call_tool`.
func (s *AppStore) BuildBotAppsPromptSection(ctx context.Context, caller auth.Principal, botID string) string {
	cat, err := s.ListCatalogForUser(ctx, caller)
	if err != nil {
		return ""
	}
	catBySlug := make(map[string]CatalogApp, len(cat))
	for _, c := range cat {
		catBySlug[strings.ToLower(c.Slug)] = c
	}
	conns, _ := s.ListConnections(ctx, caller)
	grants, _ := s.ListBotGrants(ctx, caller, botID)
	grantByConn := make(map[string]bool, len(grants))
	for _, g := range grants {
		grantByConn[g.ConnectionID] = g.Enabled
	}
	var grantedNames []string
	var grantableNames []string
	var mcpLines []string
	userGrantedSlugs := make(map[string]bool)
	for _, conn := range conns {
		if grantByConn[conn.ConnectionID] {
			grantedNames = append(grantedNames, fmt.Sprintf("%s (%s)", conn.Name, conn.Slug))
			if conn.Kind == ConnKindMCPHTTP {
				userGrantedSlugs[strings.ToLower(conn.Slug)] = true
				mcpLines = append(mcpLines, s.formatMcpServerPromptLine(ctx, conn.ConnectionID, conn.Slug, conn.Name, conn.EndpointURL, catBySlug[strings.ToLower(conn.Slug)].Provides, false))
			}
		} else {
			grantableNames = append(grantableNames, fmt.Sprintf("%s (%s)", conn.Name, conn.Slug))
		}
	}
	var connectableNames []string
	for _, c := range cat {
		if c.Scope == ScopePlatform {
			if isPlatformSharedMCPReady(c) {
				grantedNames = append(grantedNames, fmt.Sprintf("%s (%s，平台共享)", c.Title, c.Slug))
				if !userGrantedSlugs[strings.ToLower(c.Slug)] {
					mcpLines = append(mcpLines, s.formatMcpServerPromptLine(ctx, platformSessionKey(c.AppID), c.Slug, c.Title, strings.TrimRight(strings.TrimSpace(c.EndpointURL), "/"), c.Provides, true))
				}
			}
			continue
		}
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
	if len(mcpLines) > 0 {
		sb.WriteString("\n<mcp_servers>\n")
		for _, line := range mcpLines {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
		sb.WriteString("</mcp_servers>\n")
		sb.WriteString("提示：工具数较多的 MCP 服务按需发现，使用 `mcp_discover_tools(server, query)` 查工具定义，再用 `mcp_call_tool(server, tool, arguments)` 调用（已直接暴露的 `mcp__*` 工具也可直接调用）。\n")
	}
	return sb.String()
}

func (s *AppStore) formatMcpServerPromptLine(ctx context.Context, connID, slug, name, endpointURL string, provides []string, platformShared bool) string {
	var meta []string
	if platformShared {
		meta = append(meta, "platform-shared")
	}
	if len(provides) > 0 {
		meta = append(meta, "provides: "+strings.Join(provides, ","))
	}
	if _, _, cachedTools, cachedAtMs, ok := s.loadMcpSession(ctx, connID, endpointURL); ok && cachedAtMs > 0 {
		if len(cachedTools) > DirectMcpServerToolLimit {
			meta = append(meta, fmt.Sprintf("%d tools, on-demand via mcp_discover_tools/mcp_call_tool", len(cachedTools)))
		} else {
			meta = append(meta, fmt.Sprintf("%d tools", len(cachedTools)))
		}
	} else {
		meta = append(meta, "use mcp_discover_tools")
	}
	return fmt.Sprintf("- %s (%s; %s)", slug, name, strings.Join(meta, "; "))
}
