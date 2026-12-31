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

// McpResolution holds directly exposed LLM tool specs (for small servers within
// `DirectMcpToolLimit`) alongside the complete route and server catalog used by
// `mcp_discover_tools` / `mcp_call_tool` and approval verification.
type McpResolution struct {
	DirectSpecs []llm.ToolSpec
	AllRoutes   map[string]ResolvedMcpRoute
	Servers     []McpServerSummary
}

// ResolveBotMcpCatalog resolves all `mcp_http` servers granted to `botID` plus any ready
// admin-configured platform-shared `mcp_http` catalog apps.
// Tools with `deny` mode are omitted; write tools, catalog `always_confirm` tools, and
// remote tools declaring `destructiveHint: true` default to `ask` (and the latter two
// set `AlwaysConfirm=true` so standing authorizations cannot bypass them).
func (s *AppStore) ResolveBotMcpCatalog(ctx context.Context, caller auth.Principal, botID string) McpResolution {
	res := McpResolution{
		AllRoutes: make(map[string]ResolvedMcpRoute),
	}
	if s == nil || botID == "" {
		return res
	}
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
			srvRoutes := make([]ResolvedMcpRoute, 0, len(tools))
			for _, t := range tools {
				alwaysConfirm := toolInList(catApp.AlwaysConfirm, t.Name) || t.DestructiveHint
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
				srvRoutes = append(srvRoutes, ResolvedMcpRoute{
					ExposedName:   exposed,
					ConnectionID:  conn.ConnectionID,
					ServerSlug:    conn.Slug,
					ServerName:    conn.Name,
					RemoteTool:    t.Name,
					Description:   t.Description,
					InputSchema:   schema,
					Write:         !t.ReadOnlyHint,
					Destructive:   t.DestructiveHint,
					Mode:          mode,
					AlwaysConfirm: alwaysConfirm,
				})
			}
			res.Servers = append(res.Servers, McpServerSummary{
				ConnectionID: conn.ConnectionID,
				Slug:         conn.Slug,
				Name:         conn.Name,
				Provides:     catApp.Provides,
				ToolCount:    len(srvRoutes),
				Routes:       srvRoutes,
			})
		}
	}

	res.Servers = append(res.Servers, s.collectPlatformMcpServers(ctx, userGrantedSlugs, usedNames)...)

	directCount := 0
	for i := range res.Servers {
		srv := &res.Servers[i]
		canDirect := len(srv.Routes) > 0 &&
			len(srv.Routes) <= DirectMcpServerToolLimit &&
			directCount+len(srv.Routes) <= DirectMcpToolLimit
		srv.Deferred = !canDirect
		for j := range srv.Routes {
			srv.Routes[j].Deferred = srv.Deferred
			rt := srv.Routes[j]
			res.AllRoutes[rt.ExposedName] = rt
			if !srv.Deferred {
				res.DirectSpecs = append(res.DirectSpecs, llm.ToolSpec{
					Name:        rt.ExposedName,
					Description: fmt.Sprintf("[MCP:%s] %s", rt.ServerName, rt.Description),
					InputSchema: rt.InputSchema,
				})
			}
		}
		if !srv.Deferred {
			directCount += len(srv.Routes)
		}
	}
	return res
}

// ResolveBotMcpTools returns directly exposed LLM `ToolSpec`s and the full map of
// authorized `ResolvedMcpRoute`s (including deferred on-demand servers).
func (s *AppStore) ResolveBotMcpTools(ctx context.Context, caller auth.Principal, botID string) ([]llm.ToolSpec, map[string]ResolvedMcpRoute) {
	res := s.ResolveBotMcpCatalog(ctx, caller, botID)
	return res.DirectSpecs, res.AllRoutes
}

// DiscoverBotMcpTools implements the `mcp_discover_tools` meta-tool: lists ready MCP servers
// and searches/inspects tool schemas on demand without bloating every LLM turn's context.
func (s *AppStore) DiscoverBotMcpTools(
	ctx context.Context,
	caller auth.Principal,
	botID, serverQuery, toolQuery string,
	includeSchema *bool,
) (string, error) {
	res := s.ResolveBotMcpCatalog(ctx, caller, botID)
	srvFilter := strings.ToLower(strings.TrimSpace(serverQuery))
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(toolQuery)))

	wantSchema := srvFilter != "" || len(tokens) > 0
	if includeSchema != nil {
		wantSchema = *includeSchema
	}

	type discoveredTool struct {
		Server        string          `json:"server"`
		ServerName    string          `json:"server_name"`
		Tool          string          `json:"tool"`
		ExposedName   string          `json:"exposed_name,omitempty"`
		Description   string          `json:"description,omitempty"`
		ReadOnly      bool            `json:"read_only"`
		Destructive   bool            `json:"destructive,omitempty"`
		AlwaysConfirm bool            `json:"always_confirm,omitempty"`
		EffectiveMode string          `json:"effective_mode"`
		InputSchema   json.RawMessage `json:"input_schema,omitempty"`
	}
	type serverOverview struct {
		Slug           string   `json:"slug"`
		Name           string   `json:"name"`
		ConnectionID   string   `json:"connection_id"`
		PlatformShared bool     `json:"platform_shared,omitempty"`
		Provides       []string `json:"provides,omitempty"`
		ToolCount      int      `json:"tool_count"`
		Deferred       bool     `json:"on_demand"`
		SampleTools    []string `json:"sample_tools,omitempty"`
	}

	var matchedServers []McpServerSummary
	var allServerSlugs []string
	for _, srv := range res.Servers {
		allServerSlugs = append(allServerSlugs, srv.Slug)
		if srvFilter == "" ||
			strings.ToLower(srv.Slug) == srvFilter ||
			strings.ToLower(srv.ConnectionID) == srvFilter ||
			strings.ToLower(srv.Name) == srvFilter {
			matchedServers = append(matchedServers, srv)
		}
	}
	if srvFilter != "" && len(matchedServers) == 0 {
		if len(allServerSlugs) == 0 {
			return "", errors.New("当前 Bot 尚未授权任何 MCP 应用，请先用 app_connect / app_grant 连接并授权")
		}
		return "", fmt.Errorf("未找到名为 %q 的已授权 MCP 服务（可用服务：%s）", serverQuery, strings.Join(allServerSlugs, ", "))
	}

	// Overview-only response when neither server nor query was supplied and schema not forced.
	if srvFilter == "" && len(tokens) == 0 && !wantSchema {
		overviews := make([]serverOverview, 0, len(matchedServers))
		for _, srv := range matchedServers {
			samples := make([]string, 0, min(8, len(srv.Routes)))
			for i, rt := range srv.Routes {
				if i >= 8 {
					break
				}
				samples = append(samples, rt.RemoteTool)
			}
			overviews = append(overviews, serverOverview{
				Slug:           srv.Slug,
				Name:           srv.Name,
				ConnectionID:   srv.ConnectionID,
				PlatformShared: srv.PlatformShared,
				Provides:       srv.Provides,
				ToolCount:      srv.ToolCount,
				Deferred:       srv.Deferred,
				SampleTools:    samples,
			})
		}
		raw, _ := json.MarshalIndent(map[string]any{
			"servers": overviews,
			"hint":    "传入 server 或 query 关键词可查看对应工具的完整参数 schema，再使用 mcp_call_tool(server, tool, arguments) 调用。",
		}, "", "  ")
		return string(raw), nil
	}

	var matched []discoveredTool
	for _, srv := range matchedServers {
		for _, rt := range srv.Routes {
			if len(tokens) > 0 {
				haystack := strings.ToLower(rt.RemoteTool + " " + rt.Description + " " + rt.ServerSlug + " " + rt.ServerName)
				ok := true
				for _, tok := range tokens {
					if !strings.Contains(haystack, tok) {
						ok = false
						break
					}
				}
				if !ok {
					continue
				}
			}
			item := discoveredTool{
				Server:        rt.ServerSlug,
				ServerName:    rt.ServerName,
				Tool:          rt.RemoteTool,
				Description:   rt.Description,
				ReadOnly:      !rt.Write,
				Destructive:   rt.Destructive,
				AlwaysConfirm: rt.AlwaysConfirm,
				EffectiveMode: rt.Mode,
			}
			if !rt.Deferred {
				item.ExposedName = rt.ExposedName
			}
			if wantSchema {
				item.InputSchema = rt.InputSchema
			}
			matched = append(matched, item)
		}
	}

	const maxDetailedTools = 20
	const maxCompactTools = 80
	note := ""
	if wantSchema && len(matched) > maxDetailedTools {
		for i := range matched {
			matched[i].InputSchema = nil
		}
		note = fmt.Sprintf("共匹配 %d 个工具（超过 %d 个阈值，已省略 input_schema）；请用更具体的 query 关键词（例如 pr / issue / branch / review）再次调用 mcp_discover_tools 获取完整参数定义。", len(matched), maxDetailedTools)
	}
	truncated := false
	totalMatched := len(matched)
	if len(matched) > maxCompactTools {
		matched = matched[:maxCompactTools]
		truncated = true
	}

	payload := map[string]any{
		"total_matched": totalMatched,
		"tools":         matched,
	}
	if truncated {
		payload["truncated"] = true
	}
	if note != "" {
		payload["hint"] = note
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	return string(raw), nil
}

// LookupBotMcpRoute resolves a `(server, tool)` target for `mcp_call_tool` against all
// authorized user and platform-shared MCP routes (including deferred on-demand servers).
func (s *AppStore) LookupBotMcpRoute(ctx context.Context, caller auth.Principal, botID, serverQuery, toolQuery string) (ResolvedMcpRoute, error) {
	res := s.ResolveBotMcpCatalog(ctx, caller, botID)
	srvQ := strings.ToLower(strings.TrimSpace(serverQuery))
	toolQ := strings.TrimSpace(toolQuery)
	if toolQ == "" {
		return ResolvedMcpRoute{}, errors.New("mcp_call_tool requires non-empty tool name")
	}

	var matchedServers []McpServerSummary
	var availableSlugs []string
	for _, srv := range res.Servers {
		availableSlugs = append(availableSlugs, srv.Slug)
		if srvQ == "" ||
			strings.ToLower(srv.Slug) == srvQ ||
			strings.ToLower(srv.ConnectionID) == srvQ ||
			strings.ToLower(srv.Name) == srvQ {
			matchedServers = append(matchedServers, srv)
		}
	}
	if len(matchedServers) == 0 {
		if len(availableSlugs) == 0 {
			return ResolvedMcpRoute{}, errors.New("当前 Bot 尚未授权任何 MCP 应用")
		}
		return ResolvedMcpRoute{}, fmt.Errorf("未找到名为 %q 的已授权 MCP 服务（可用：%s）", serverQuery, strings.Join(availableSlugs, ", "))
	}

	// Pass 1: exact tool name match
	for _, srv := range matchedServers {
		for _, rt := range srv.Routes {
			if rt.RemoteTool == toolQ || rt.ExposedName == toolQ {
				return rt, nil
			}
		}
	}
	// Pass 2: case-insensitive match
	toolLower := strings.ToLower(toolQ)
	for _, srv := range matchedServers {
		for _, rt := range srv.Routes {
			if strings.ToLower(rt.RemoteTool) == toolLower || strings.ToLower(rt.ExposedName) == toolLower {
				return rt, nil
			}
		}
	}
	return ResolvedMcpRoute{}, fmt.Errorf("在 MCP 服务 %q 中未找到工具 %q（可能被策略禁用或名称有误，请先调用 mcp_discover_tools 确认准确工具名）", serverQuery, toolQuery)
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
