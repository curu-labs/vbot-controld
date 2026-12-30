package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	onAppConnected     func(ctx context.Context, caller auth.Principal, slug, connectionID string)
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
	a.SupportsDeviceFlow = a.Slug == "github"
	_ = json.Unmarshal([]byte(r.HeadersJSON), &a.Headers)
	return a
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

func (s *AppStore) saveCatalogConnection(ctx context.Context, caller auth.Principal, cat CatalogApp, token, endpointOverride string) (AppConnection, error) {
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
