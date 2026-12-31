package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/llm"
)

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
// Cache hits read metadata only and never decrypt Vault secrets.
func (s *AppStore) DiscoverTools(ctx context.Context, caller auth.Principal, connID string, forceRefresh bool) ([]RemoteMcpTool, error) {
	conn, err := s.GetConnection(ctx, caller, connID)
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

	conn, secret, err := s.DecryptConnectionSecret(ctx, caller, connID)
	if err != nil {
		return nil, err
	}

	sess := s.getOrCreateSession(conn)
	headers := buildConnectionHeaders(conn, secret)
	tools, err := s.fetchAllTools(ctx, sess, headers, conn.Slug)
	if errors.Is(err, errMcpUnauthorized) && canRefreshOAuth(conn) {
		if refreshed, newSecret, rerr := s.refreshConnectionToken(ctx, caller, conn, true); rerr == nil {
			conn = refreshed
			sess = s.getOrCreateSession(conn)
			headers = buildConnectionHeaders(conn, newSecret)
			tools, err = s.fetchAllTools(ctx, sess, headers, conn.Slug)
		} else {
			slog.WarnContext(ctx, "reactive oauth refresh failed during mcp tool discovery",
				"connection_id", connID,
				"server_slug", conn.Slug,
				"error", rerr,
			)
		}
	}
	if err != nil {
		if errors.Is(err, errMcpUnauthorized) {
			slog.WarnContext(ctx, "mcp connection unauthorized during tool discovery, marking expired",
				"connection_id", connID,
				"server_slug", conn.Slug,
			)
			s.markConnectionExpired(ctx, connID)
		} else {
			slog.WarnContext(ctx, "mcp tool discovery failed",
				"connection_id", connID,
				"server_slug", conn.Slug,
				"error", err,
			)
		}
		return nil, err
	}
	s.saveMcpToolsCache(ctx, conn.ConnectionID, conn.EndpointURL, sess.currentSessionID(), tools)
	return tools, nil
}

// ResolveBotMcpTools returns LLM `ToolSpec`s and `ResolvedMcpRoute`s for all `mcp_http` connections
// granted to `botID` plus any ready admin-configured platform-shared `mcp_http` catalog apps.
// Tools with `deny` mode are omitted; write tools and catalog `always_confirm` tools default to `ask`.
func (s *AppStore) ResolveBotMcpTools(ctx context.Context, caller auth.Principal, botID string) ([]llm.ToolSpec, map[string]ResolvedMcpRoute) {
	routes := make(map[string]ResolvedMcpRoute)
	if s == nil || botID == "" {
		return nil, routes
	}
	var specs []llm.ToolSpec
	usedNames := make(map[string]bool)
	userGrantedSlugs := make(map[string]bool)

	catalogBySlug := make(map[string]CatalogApp)
	if cats, cerr := s.ListCatalog(ctx, true); cerr == nil {
		for _, c := range cats {
			catalogBySlug[strings.ToLower(c.Slug)] = c
		}
	}

	grants, err := s.ListBotGrants(ctx, caller, botID)
	if err == nil {
		for _, g := range grants {
			if !g.Enabled {
				continue
			}
			conn, err := s.GetConnection(ctx, caller, g.ConnectionID)
			if err != nil || conn.Kind != ConnKindMCPHTTP {
				continue
			}
			userGrantedSlugs[strings.ToLower(conn.Slug)] = true
			tools, err := s.DiscoverTools(ctx, caller, conn.ConnectionID, false)
			if err != nil {
				continue
			}
			catApp := catalogBySlug[strings.ToLower(conn.Slug)]
			for _, t := range tools {
				alwaysConfirm := toolInList(catApp.AlwaysConfirm, t.Name)
				mode := EffectiveMcpToolMode(g.ToolPerms[t.Name], t.ReadOnlyHint)
				if mode == PermModeDeny {
					continue
				}
				if alwaysConfirm {
					mode = PermModeAsk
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
					ExposedName:   exposed,
					ConnectionID:  conn.ConnectionID,
					ServerSlug:    conn.Slug,
					ServerName:    conn.Name,
					RemoteTool:    t.Name,
					Description:   t.Description,
					Write:         !t.ReadOnlyHint,
					Mode:          mode,
					AlwaysConfirm: alwaysConfirm,
				}
			}
		}
	}

	platSpecs, platRoutes := s.resolvePlatformMcpTools(ctx, userGrantedSlugs, usedNames)
	specs = append(specs, platSpecs...)
	for k, v := range platRoutes {
		routes[k] = v
	}
	return specs, routes
}

// CallGrantedMcpTool invokes a remote Streamable HTTP MCP tool using the user's or platform's encrypted credential
// strictly from the Control Plane, re-verifying grant status and outbound DLP at execution time.
func (s *AppStore) CallGrantedMcpTool(ctx context.Context, caller auth.Principal, botID string, route ResolvedMcpRoute, rawArgs json.RawMessage) (string, bool, error) {
	if err := CheckOutboundToolArgs(rawArgs); err != nil {
		return "", true, err
	}
	if route.PlatformShared {
		return s.callPlatformMcpTool(ctx, route, rawArgs)
	}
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

	startTime := time.Now()
	resRaw, err := s.callSessionRPC(ctx, sess, headers, "tools/call", map[string]any{
		"name":      route.RemoteTool,
		"arguments": argsPayload,
	})
	if errors.Is(err, errMcpUnauthorized) && canRefreshOAuth(conn) {
		if refreshed, newSecret, rerr := s.refreshConnectionToken(ctx, caller, conn, true); rerr == nil {
			conn = refreshed
			sess = s.getOrCreateSession(conn)
			headers = buildConnectionHeaders(conn, newSecret)
			resRaw, err = s.callSessionRPC(ctx, sess, headers, "tools/call", map[string]any{
				"name":      route.RemoteTool,
				"arguments": argsPayload,
			})
		} else {
			slog.WarnContext(ctx, "reactive oauth refresh failed during mcp tool call",
				"connection_id", conn.ConnectionID,
				"server_slug", route.ServerSlug,
				"remote_tool", route.RemoteTool,
				"error", rerr,
			)
		}
	}
	if err != nil {
		if errors.Is(err, errMcpUnauthorized) {
			slog.WarnContext(ctx, "mcp tool call unauthorized, marking connection expired",
				"connection_id", conn.ConnectionID,
				"server_slug", route.ServerSlug,
				"remote_tool", route.RemoteTool,
			)
			s.markConnectionExpired(ctx, conn.ConnectionID)
			return fmt.Sprintf("MCP connection %q credential is unauthorized or expired; please update it in Connections settings.", conn.Name), true, nil
		}
		slog.WarnContext(ctx, "mcp tool call failed",
			"connection_id", conn.ConnectionID,
			"server_slug", route.ServerSlug,
			"remote_tool", route.RemoteTool,
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return "", true, err
	}

	return formatMcpCallResult(resRaw), isMcpCallResultError(resRaw), nil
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
