package ecosystem

import (
	"context"
	"errors"
	"strings"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/plugins"
	"gorm.io/gorm"
)

// PluginToolView is the catalog projection of one declared plugin tool: what
// the directory card and the grant checkbox list render.
type PluginToolView struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Write         bool   `json:"write,omitempty"`
	AlwaysConfirm bool   `json:"always_confirm,omitempty"`
}

// pluginCatalogApps projects every enabled plugin declaration into CatalogApp
// entries for the app directory. Callers dedupe against app_catalog rows so an
// admin-authored catalog entry with the same slug wins.
func (s *AppStore) pluginCatalogApps(ctx context.Context) ([]CatalogApp, error) {
	rows, err := s.ListPluginDeclarations(ctx)
	if err != nil {
		return nil, err
	}
	var out []CatalogApp
	for _, row := range rows {
		if row.Enabled == 0 {
			continue
		}
		decl, derr := s.loadPluginDecl(ctx, row.Slug)
		if derr != nil {
			continue
		}
		out = append(out, pluginCatalogApp(decl, row.Source, row.UpdatedAtMs))
	}
	return out, nil
}

// pluginCatalogAppBySlug projects one declaration; ok=false when the
// declaration is absent or disabled.
func (s *AppStore) pluginCatalogAppBySlug(ctx context.Context, idOrSlug string) (CatalogApp, bool, error) {
	slug := strings.ToLower(strings.TrimSpace(idOrSlug))
	if slug == "" {
		return CatalogApp{}, false, nil
	}
	var rec controldb.PluginDeclarationRecord
	err := s.gdb.WithContext(ctx).Where("LOWER(slug) = ?", slug).First(&rec).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return CatalogApp{}, false, nil
		}
		return CatalogApp{}, false, err
	}
	if rec.Enabled == 0 {
		return CatalogApp{}, false, nil
	}
	decl, derr := s.loadPluginDecl(ctx, rec.Slug)
	if derr != nil {
		return CatalogApp{}, false, nil
	}
	return pluginCatalogApp(decl, rec.Source, rec.UpdatedAtMs), true, nil
}

func pluginCatalogApp(decl *plugins.PluginDecl, source string, updatedAtMs int64) CatalogApp {
	tools := make([]PluginToolView, 0, len(decl.Tools))
	for _, t := range decl.Tools {
		tools = append(tools, PluginToolView{
			Name:          t.Name,
			Description:   t.Description,
			Write:         t.Write,
			AlwaysConfirm: t.AlwaysConfirm,
		})
	}
	authType := strings.TrimSpace(decl.Auth.Type)
	if authType == "" {
		authType = "token"
	}
	tokenHeader := strings.TrimSpace(decl.Auth.TokenHeader)
	if tokenHeader == "" {
		tokenHeader = "Authorization"
	}
	return CatalogApp{
		AppID:       "hub-plugin-" + decl.Slug,
		Slug:        decl.Slug,
		Title:       decl.Title,
		Description: decl.Description,
		Kind:        ConnKindPlugin,
		AttachTo:    decl.HostApp,
		AuthType:    authType,
		EndpointURL: decl.Auth.DefaultEndpoint,
		TokenHeader: tokenHeader,
		TokenPrefix: decl.Auth.TokenPrefix,
		TokenHint:   decl.Auth.TokenHint,
		Provider:    decl.Provider,
		Tools:       tools,
		Source:      source,
		Enabled:     true,
		UpdatedAtMs: updatedAtMs,
	}
}

// pluginConnectionTools lists the declared tools a connection's plugin exposes,
// in the RemoteMcpTool shape the grant UI already renders (read_only = !write).
func (s *AppStore) pluginConnectionTools(ctx context.Context, conn AppConnection) ([]RemoteMcpTool, error) {
	decl, err := s.pluginForConnection(ctx, conn)
	if err != nil {
		return []RemoteMcpTool{}, nil
	}
	tools := make([]RemoteMcpTool, 0, len(decl.Tools))
	for _, t := range decl.Tools {
		tools = append(tools, RemoteMcpTool{
			Name:         t.Name,
			ExposedName:  t.Name,
			Description:  t.Description,
			ReadOnlyHint: !t.Write,
			Effective:    EffectiveMcpToolMode("", !t.Write),
			Source:       "plugin",
		})
	}
	return tools, nil
}
