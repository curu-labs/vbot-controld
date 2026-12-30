package ecosystem

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/plugins"
)

// ConnKindPlugin marks a connection whose tools come from a declarative plugin.
const ConnKindPlugin = "plugin"

// pluginForConnection resolves the declaration that owns conn: a legacy direct
// plugin connection (kind=plugin, slug==decl.slug), or a host application
// connection whose slug a plugin declares as host_app (e.g. github-mcp).
func (s *AppStore) pluginForConnection(ctx context.Context, conn AppConnection) (*plugins.PluginDecl, error) {
	if conn.Kind == ConnKindPlugin {
		return s.loadPluginDecl(ctx, conn.Slug)
	}
	rows, err := s.ListPluginDeclarations(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Enabled == 0 {
			continue
		}
		decl, derr := s.loadPluginDecl(ctx, row.Slug)
		if derr != nil {
			continue
		}
		if strings.EqualFold(decl.HostApp, conn.Slug) {
			return decl, nil
		}
	}
	return nil, plugins.ErrNotFound
}

// ResolveBotPluginTools returns ToolSpecs for every plugin whose host
// connection (or legacy direct plugin connection) is granted to botID:
// grants -> connection -> declaration (slug==conn.Slug or host_app==conn.Slug)
// -> tools not denied.
//
// Tool names keep their declared form (repo_list, pr_fetch, ...); when the same
// name arrives from two granted plugin connections, deduplicateToolName appends
// a suffix, matching how MCP handles same-name tools today.
func (s *AppStore) ResolveBotPluginTools(ctx context.Context, caller auth.Principal, botID string) ([]llm.ToolSpec, error) {
	if s == nil || strings.TrimSpace(botID) == "" {
		return nil, nil
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return nil, err
	}
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return nil, err
	}
	permByConn := make(map[string]map[string]string, len(grants))
	for _, g := range grants {
		if g.Enabled {
			permByConn[g.ConnectionID] = g.ToolPerms
		}
	}
	used := map[string]bool{}
	var specs []llm.ToolSpec
	for _, conn := range conns {
		perms, granted := permByConn[conn.ConnectionID]
		if !granted {
			continue
		}
		decl, derr := s.pluginForConnection(ctx, conn)
		if derr != nil {
			continue
		}
		for i := range decl.Tools {
			tool := &decl.Tools[i]
			if perms[tool.Name] == PermModeDeny {
				continue
			}
			exposed := deduplicateToolName(tool.Name, used)
			used[exposed] = true
			schema := tool.InputSchema
			if len(schema) == 0 || string(schema) == "null" {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			specs = append(specs, llm.ToolSpec{
				Name:        exposed,
				Description: tool.Description,
				InputSchema: schema,
			})
		}
	}
	return specs, nil
}

// PluginToolRoute points an exposed tool name back at its declaration and the
// connection that supplies credentials.
type PluginToolRoute struct {
	ExposedName    string
	ConnectionID   string
	PluginSlug     string
	ConnectionSlug string
	ToolName       string
	Decl           *plugins.ToolDecl
	Plugin         *plugins.PluginDecl
}

// ResolvePluginToolRoute finds the route for a tool the model wants to call.
// If several plugin connections expose the same tool name, preferConnID picks
// one; otherwise the first granted connection wins.
func (s *AppStore) ResolvePluginToolRoute(ctx context.Context, caller auth.Principal, botID, toolName, preferConnID string) (*PluginToolRoute, error) {
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return nil, err
	}
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return nil, err
	}
	granted := map[string]map[string]string{}
	for _, g := range grants {
		if g.Enabled {
			granted[g.ConnectionID] = g.ToolPerms
		}
	}
	// When the model passed connection_id explicitly, honour it first.
	if preferConnID != "" {
		for _, conn := range conns {
			if conn.ConnectionID != preferConnID {
				continue
			}
			perms, ok := granted[conn.ConnectionID]
			if !ok {
				return nil, fmt.Errorf("plugin connection %q is not granted to this bot", conn.ConnectionID)
			}
			if route := s.routeFor(ctx, conn, toolName, perms); route != nil {
				return route, nil
			}
		}
	}
	for _, conn := range conns {
		perms, ok := granted[conn.ConnectionID]
		if !ok {
			continue
		}
		if route := s.routeFor(ctx, conn, toolName, perms); route != nil {
			return route, nil
		}
	}
	return nil, plugins.ErrNotFound
}

func (s *AppStore) routeFor(ctx context.Context, conn AppConnection, toolName string, perms map[string]string) *PluginToolRoute {
	decl, err := s.pluginForConnection(ctx, conn)
	if err != nil {
		return nil
	}
	tool, ok := decl.LookupTool(toolName)
	if !ok {
		return nil
	}
	if perms[toolName] == PermModeDeny {
		return nil
	}
	return &PluginToolRoute{
		ExposedName:    toolName,
		ConnectionID:   conn.ConnectionID,
		PluginSlug:     decl.Slug,
		ConnectionSlug: conn.Slug,
		ToolName:       toolName,
		Decl:           tool,
		Plugin:         decl,
	}
}

// FindGrantedPluginConnection locates an enabled plugin connection granted to
// botID and decrypts its credential within the caller's callback boundary.
func (s *AppStore) FindGrantedPluginConnection(ctx context.Context, caller auth.Principal, botID, preferConnID string) (AppConnection, string, error) {
	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return AppConnection{}, "", err
	}
	grantedSet := make(map[string]bool, len(grants))
	for _, g := range grants {
		if g.Enabled {
			grantedSet[g.ConnectionID] = true
		}
	}
	conns, err := s.ListConnections(ctx, caller)
	if err != nil {
		return AppConnection{}, "", err
	}
	for _, c := range conns {
		if preferConnID != "" && c.ConnectionID != preferConnID {
			continue
		}
		if !grantedSet[c.ConnectionID] {
			continue
		}
		if _, derr := s.pluginForConnection(ctx, c); derr != nil {
			continue
		}
		gotConn, secret, derr := s.DecryptConnectionSecret(ctx, caller, c.ConnectionID)
		if derr != nil {
			return AppConnection{}, "", derr
		}
		return gotConn, secret, nil
	}
	return AppConnection{}, "", plugins.ErrNotFound
}

// WithGrantedPluginSecret scopes a decrypted plugin credential to fn, mirroring
// WithGrantedForgeSecret. The plaintext never leaves the callback.
func (s *AppStore) WithGrantedPluginSecret(ctx context.Context, caller auth.Principal, botID, preferConnID string, fn func(conn AppConnection, secret string) error) error {
	conn, secret, err := s.FindGrantedPluginConnection(ctx, caller, botID, preferConnID)
	if err != nil {
		return err
	}
	return fn(conn, secret)
}

// PluginEndpoint returns the REST endpoint the plugin's tools call for conn.
// A direct plugin connection uses its own (or the declaration default) endpoint;
// a host application connection uses the declaration default, or the host
// origin + endpoint_from_host for self-hosted platforms (e.g. Gitea /api/v1).
func (s *AppStore) PluginEndpoint(ctx context.Context, conn AppConnection) (string, error) {
	decl, err := s.pluginForConnection(ctx, conn)
	if err != nil {
		return "", err
	}
	if conn.Kind == ConnKindPlugin {
		if ep := strings.TrimSpace(conn.EndpointURL); ep != "" {
			return pluginEndpoint(ep)
		}
		return pluginEndpoint(decl.Auth.DefaultEndpoint)
	}
	if rel := strings.TrimSpace(decl.EndpointFromHost); rel != "" {
		u, perr := url.Parse(strings.TrimSpace(conn.EndpointURL))
		if perr != nil || u.Scheme == "" || u.Host == "" {
			return "", fmt.Errorf("host connection %q has no usable endpoint", conn.Slug)
		}
		return pluginEndpoint(u.Scheme + "://" + u.Host + "/" + strings.TrimLeft(rel, "/"))
	}
	return pluginEndpoint(decl.Auth.DefaultEndpoint)
}

// ListPluginDeclarations exposes loaded declarations for the admin surface.
func (s *AppStore) ListPluginDeclarations(ctx context.Context) ([]controldb.PluginDeclarationRecord, error) {
	var rows []controldb.PluginDeclarationRecord
	err := s.gdb.WithContext(ctx).Order("slug ASC").Find(&rows).Error
	return rows, err
}

// LoadPluginDecl is the exported form of loadPluginDecl for callers outside
// the ecosystem package (service-layer secret resolution).
func (s *AppStore) LoadPluginDecl(ctx context.Context, slug string) (*plugins.PluginDecl, error) {
	return s.loadPluginDecl(ctx, slug)
}

// PluginForgeKind returns the literal vcoder-cloud expects for this plugin
// (dispatch.forge_kind). It errors when the plugin has no dispatch block.
func (s *AppStore) PluginForgeKind(ctx context.Context, slug string) (string, error) {
	decl, err := s.loadPluginDecl(ctx, slug)
	if err != nil {
		return "", err
	}
	if decl.Dispatch == nil || strings.TrimSpace(decl.Dispatch.ForgeKind) == "" {
		return "", fmt.Errorf("plugin %q is not dispatch-capable", slug)
	}
	return decl.Dispatch.ForgeKind, nil
}

// DispatchForgeInfo returns the forge_kind and REST base URL the vcoder-cloud
// dispatch payload must carry for conn's plugin. The URL is the platform REST
// endpoint (not the host MCP endpoint), so vcoder talks to the real platform.
func (s *AppStore) DispatchForgeInfo(ctx context.Context, conn AppConnection) (kind, forgeURL string, err error) {
	decl, derr := s.pluginForConnection(ctx, conn)
	if derr != nil {
		return "", "", derr
	}
	if decl.Dispatch == nil || strings.TrimSpace(decl.Dispatch.ForgeKind) == "" {
		return "", "", fmt.Errorf("plugin %q is not dispatch-capable", decl.Slug)
	}
	endpoint, eerr := s.PluginEndpoint(ctx, conn)
	if eerr != nil {
		return "", "", eerr
	}
	return decl.Dispatch.ForgeKind, endpoint, nil
}

// PluginHTTPClient returns the SSRF-guarded HTTP client used for plugin calls.
func (s *AppStore) PluginHTTPClient() plugins.Doer {
	return s.httpClient
}
