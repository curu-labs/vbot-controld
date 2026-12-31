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
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
)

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
		changed, uerr := s.upsertHubCatalogApp(ctx, in, nowMs)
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
			s.invalidateCatalogConnections(ctx, slug, "", "", "", "", "", "", "")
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
	kind := normalizeConnKind(in.Kind)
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
	scope := normalizeCatalogScope(in.Scope)
	serviceURL := strings.TrimRight(strings.TrimSpace(in.ServiceURL), "/")
	probePath := strings.TrimSpace(in.ProbePath)
	providesJSON := marshalStringListJSON(in.Provides)
	alwaysConfirmJSON := marshalStringListJSON(in.AlwaysConfirm)
	_, deviceFlowJSON, dferr := normalizeDeviceFlowConfig(in.DeviceFlow)
	if dferr != nil {
		return false, dferr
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
			Scope:                   scope,
			EndpointURL:             in.EndpointURL,
			ServiceURL:              serviceURL,
			ProbePath:               probePath,
			ProvidesJSON:            providesJSON,
			AlwaysConfirmJSON:       alwaysConfirmJSON,
			DeviceFlowJSON:          deviceFlowJSON,
			TokenHeader:             tokHdr,
			TokenPrefix:             prefix,
			HeadersJSON:             hdrStr,
			TokenHint:               strings.TrimSpace(in.TokenHint),
			TokenCreateURL:          strings.TrimSpace(in.TokenCreateURL),
			OAuthAuthorizeURL:       strings.TrimSpace(in.OAuthAuthorizeURL),
			OAuthTokenURL:           strings.TrimSpace(in.OAuthTokenURL),
			OAuthAuthorizePath:      strings.TrimSpace(in.OAuthAuthorizePath),
			OAuthTokenPath:          strings.TrimSpace(in.OAuthTokenPath),
			OAuthTokenBody:          tokBody,
			OAuthScopes:             strings.TrimSpace(in.OAuthScopes),
			OAuthClientID:           strings.TrimSpace(in.OAuthClientID),
			OAuthClientSecretCipher: "",
			Source:                  src,
			Enabled:                 enabledInt,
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
		normalizeCatalogScope(old.Scope) == scope &&
		old.EndpointURL == in.EndpointURL &&
		old.ServiceURL == serviceURL &&
		old.ProbePath == probePath &&
		old.ProvidesJSON == providesJSON &&
		old.AlwaysConfirmJSON == alwaysConfirmJSON &&
		old.DeviceFlowJSON == deviceFlowJSON &&
		old.TokenHeader == tokHdr &&
		old.TokenPrefix == prefix &&
		old.HeadersJSON == hdrStr &&
		old.TokenHint == strings.TrimSpace(in.TokenHint) &&
		old.TokenCreateURL == strings.TrimSpace(in.TokenCreateURL) &&
		old.OAuthAuthorizeURL == strings.TrimSpace(in.OAuthAuthorizeURL) &&
		old.OAuthTokenURL == strings.TrimSpace(in.OAuthTokenURL) &&
		old.OAuthAuthorizePath == strings.TrimSpace(in.OAuthAuthorizePath) &&
		old.OAuthTokenPath == strings.TrimSpace(in.OAuthTokenPath) &&
		old.OAuthTokenBody == tokBody &&
		old.OAuthScopes == strings.TrimSpace(in.OAuthScopes) &&
		old.OAuthClientID == strings.TrimSpace(in.OAuthClientID) &&
		old.Source == src {
		return false, nil
	}

	uerr := s.gdb.WithContext(ctx).
		Model(&controldb.AppCatalogRecord{}).
		Where("slug = ?", in.Slug).
		Updates(map[string]any{
			"title":                strings.TrimSpace(in.Title),
			"icon":                 in.Icon,
			"description":          strings.TrimSpace(in.Description),
			"kind":                 kind,
			"auth_type":            authType,
			"scope":                scope,
			"endpoint_url":         in.EndpointURL,
			"service_url":          serviceURL,
			"probe_path":           probePath,
			"provides_json":        providesJSON,
			"always_confirm_json":  alwaysConfirmJSON,
			"device_flow_json":     deviceFlowJSON,
			"token_header":         tokHdr,
			"token_prefix":         prefix,
			"headers_json":         hdrStr,
			"token_hint":           strings.TrimSpace(in.TokenHint),
			"token_create_url":     strings.TrimSpace(in.TokenCreateURL),
			"oauth_authorize_url":  strings.TrimSpace(in.OAuthAuthorizeURL),
			"oauth_token_url":      strings.TrimSpace(in.OAuthTokenURL),
			"oauth_authorize_path": strings.TrimSpace(in.OAuthAuthorizePath),
			"oauth_token_path":     strings.TrimSpace(in.OAuthTokenPath),
			"oauth_token_body":     tokBody,
			"oauth_scopes":         strings.TrimSpace(in.OAuthScopes),
			"oauth_client_id":      strings.TrimSpace(in.OAuthClientID),
			"source":               src,
			"updated_at_ms":        nowMs,
		}).Error
	if uerr != nil {
		return false, uerr
	}
	if old.EndpointURL != in.EndpointURL || old.Kind != kind || old.HeadersJSON != hdrStr || old.TokenHeader != tokHdr || old.TokenPrefix != prefix || normalizeCatalogScope(old.Scope) != scope {
		s.invalidateCatalogConnections(ctx, in.Slug, old.Kind, kind, old.EndpointURL, in.EndpointURL, tokHdr, prefix, hdrStr)
		if old.AppID != "" {
			s.invalidateSession(platformSessionKey(old.AppID))
		}
	}
	return true, nil
}

// invalidateCatalogConnections clears cached MCP `tools/list` sessions for `slug` (matching `bot-lite` `InvalidateServer`)
// and propagates catalog URL/kind/header updates to existing connections that did not use a custom URL override.
func (s *AppStore) invalidateCatalogConnections(ctx context.Context, slug, oldKind, newKind, oldURL, newURL, newTokenHeader, newTokenPrefix, newHeadersJSON string) {
	var refs []controldb.AppConnectionRecord
	if err := s.gdb.WithContext(ctx).
		Select("connection_id, kind, endpoint_url").
		Where("LOWER(slug) = LOWER(?)", slug).
		Find(&refs).Error; err != nil {
		return
	}

	nowMs := time.Now().UnixMilli()
	for _, r := range refs {
		if oldURL != "" && newURL != "" && strings.TrimRight(r.EndpointURL, "/") == strings.TrimRight(oldURL, "/") {
			updates := map[string]any{
				"endpoint_url":  strings.TrimRight(newURL, "/"),
				"headers_json":  newHeadersJSON,
				"updated_at_ms": nowMs,
			}
			if newKind != "" && (oldKind == "" || r.Kind == oldKind) {
				updates["kind"] = newKind
			}
			if newTokenHeader != "" {
				updates["auth_header"] = newTokenHeader
				updates["auth_prefix"] = newTokenPrefix
			}
			_ = s.gdb.WithContext(ctx).
				Model(&controldb.AppConnectionRecord{}).
				Where("connection_id = ?", r.ConnectionID).
				Updates(updates).Error
		}
		s.invalidateSession(r.ConnectionID)
	}
}
