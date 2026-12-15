package ecosystem

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
)

// BotAppEntry is safe for a tool result. It deliberately excludes endpoint
// URLs, headers, tokens, session IDs and even credential masks.
type BotAppEntry struct {
	Slug         string `json:"slug"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Description  string `json:"description,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
	Granted      bool   `json:"granted"`
	Status       string `json:"status"`
	UpdatedAtMs  int64  `json:"updated_at_ms"`
}

type botConnection struct {
	BotAppEntry
	perms         map[string]string
	tools         []RemoteMcpTool
	grantRevision int64
	connRevision  int64
}

// Cache freshness and authorization are independent. A failed refresh must
// never turn into either "not granted" or a usable but outdated definition.
func mcpCache(status string, raw string, at int64) ([]RemoteMcpTool, string) {
	switch status {
	case "error", "expired":
		return nil, status
	}
	if at <= 0 || raw == "" {
		return nil, "unknown"
	}
	if time.Since(time.UnixMilli(at)) >= mcpToolCacheTTL {
		return nil, "stale"
	}
	var tools []RemoteMcpTool
	if json.Unmarshal([]byte(raw), &tools) != nil || tools == nil {
		return nil, "unknown"
	}
	for i := range tools {
		// A cache populated by a previous release may contain the old
		// default. A remote read-only annotation is descriptive only.
		tools[i].Effective = EffectiveMcpToolMode("", tools[i].ReadOnlyHint)
	}
	return tools, "ready"
}

func mcpStatusError(status string) error {
	switch status {
	case "ready":
		return nil
	case "expired":
		return ErrMCPCredentials
	case "error":
		return ErrMCPUnavailable
	default:
		return ErrMCPRefreshRequired
	}
}

// Read grants and definitions in one snapshot, without selecting any secret,
// header or session ID. A tool can be prepared while the vault is unavailable.
func (s *AppStore) botConnections(ctx context.Context, p tenant.Principal, botID string) ([]botConnection, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT c.connection_id,c.slug,c.name,c.kind,c.status,c.updated_at_ms,
        COALESCE(g.enabled,0),COALESCE(g.tool_perms_json,'{}'),COALESCE(g.updated_at_ms,0),
        COALESCE(m.tools_json,''),COALESCE(m.cached_at_ms,0)
        FROM app_connections c
        LEFT JOIN bot_app_grants g ON g.connection_id=c.connection_id AND g.bot_id=? AND g.org_id=c.org_id AND g.user_id=c.user_id
        LEFT JOIN mcp_sessions m ON m.connection_id=c.connection_id AND m.endpoint_url=c.endpoint_url
        WHERE c.org_id=? AND c.user_id=? ORDER BY c.created_at_ms,c.connection_id`), botID, p.OrgID, p.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []botConnection
	for rows.Next() {
		var e botConnection
		var enabled int
		var rawPerms, rawTools string
		var cachedAt int64
		if err := rows.Scan(&e.ConnectionID, &e.Slug, &e.Name, &e.Kind, &e.Status, &e.connRevision, &enabled, &rawPerms, &e.grantRevision, &rawTools, &cachedAt); err != nil {
			return nil, err
		}
		e.UpdatedAtMs = max(e.connRevision, e.grantRevision, cachedAt)
		e.Granted = enabled != 0
		if e.Kind == ConnKindMCPHTTP {
			if err := json.Unmarshal([]byte(rawPerms), &e.perms); err != nil {
				return nil, err
			}
			e.tools, e.Status = mcpCache(e.Status, rawTools, cachedAt)
		} else if e.Status == "ok" {
			e.Status = "connected"
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// BotAppDirectory is the single read-only view shared by search and prompts.
func (s *AppStore) BotAppDirectory(ctx context.Context, p tenant.Principal, botID string) ([]BotAppEntry, error) {
	conns, err := s.botConnections(ctx, p, botID)
	if err != nil {
		return nil, err
	}
	entries := make([]BotAppEntry, 0, len(conns))
	bySlug := make(map[string]int, len(conns))
	for _, c := range conns {
		bySlug[c.Slug] = len(entries)
		entries = append(entries, c.BotAppEntry)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT slug,title,kind,description,updated_at_ms FROM app_catalog WHERE enabled=1 ORDER BY app_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e := BotAppEntry{Status: "unconnected"}
		if err := rows.Scan(&e.Slug, &e.Name, &e.Kind, &e.Description, &e.UpdatedAtMs); err != nil {
			return nil, err
		}
		if i, found := bySlug[e.Slug]; found && entries[i].Kind == e.Kind {
			entries[i].Description = e.Description
		} else {
			entries = append(entries, e)
		}
	}
	return entries, rows.Err()
}

// Tool identity excludes display names and policy defaults. An operation
// changing its parameters, description or stated impact needs fresh approval.
func toolSignature(t RemoteMcpTool) string {
	raw, _ := json.Marshal([]any{t.Name, t.Description, t.InputSchema, t.ReadOnlyHint})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (c botConnection) route(t RemoteMcpTool) ResolvedMcpRoute {
	return ResolvedMcpRoute{
		ExposedName:        ExposedMcpToolName(c.Slug, t.Name),
		ConnectionID:       c.ConnectionID,
		ServerSlug:         c.Slug,
		ServerName:         c.Name,
		RemoteTool:         t.Name,
		Description:        t.Description,
		Write:              !t.ReadOnlyHint,
		Mode:               EffectiveMcpToolMode(c.perms[t.Name], t.ReadOnlyHint),
		Revision:           fmt.Sprintf("%d:%s", c.grantRevision, toolSignature(t)),
		ConnectionRevision: c.connRevision,
		GrantRevision:      c.grantRevision,
	}
}

// Do not shift an alias to the next account just because a grant was
// disabled or its cache expired. Distinguish accounts by stable IDs.
func (s *AppStore) mcpRoutes(ctx context.Context, p tenant.Principal, botID, lookup string) ([]llm.ToolSpec, map[string]ResolvedMcpRoute, error) {
	routes := make(map[string]ResolvedMcpRoute)
	if s == nil || botID == "" {
		return nil, routes, ErrMCPNotGranted
	}
	conns, err := s.botConnections(ctx, p, botID)
	if err != nil {
		return nil, routes, err
	}
	count := make(map[string]int)
	for _, c := range conns {
		if c.Kind == ConnKindMCPHTTP {
			count[c.Slug]++
		}
	}
	var specs []llm.ToolSpec
	miss := ErrMCPNotGranted
	for _, c := range conns {
		if c.Kind != ConnKindMCPHTTP || !c.Granted {
			continue
		}
		matched := lookup != "" && strings.HasPrefix(lookup, ExposedMcpToolName(c.Slug, ""))
		if err := mcpStatusError(c.Status); err != nil {
			if matched {
				miss = err
			}
			continue
		}
		if matched {
			miss = ErrMCPChanged
		}
		for _, t := range c.tools {
			rt := c.route(t)
			if count[c.Slug] > 1 {
				id := sha256.Sum256([]byte(c.ConnectionID + "\x00" + t.Name))
				rt.ExposedName = fmt.Sprintf("%.51s_%x", rt.ExposedName, id[:6])
			}
			if rt.Mode == PermModeDeny {
				if rt.ExposedName == lookup {
					miss = ErrMCPNotGranted
				}
				continue
			}
			schema := t.InputSchema
			if len(schema) == 0 || string(schema) == "null" {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			specs = append(specs, llm.ToolSpec{Name: rt.ExposedName, Description: fmt.Sprintf("[MCP:%s] %s", c.Name, t.Description), InputSchema: schema})
			routes[rt.ExposedName] = rt
		}
	}
	if _, ok := routes[lookup]; lookup != "" && !ok {
		return specs, routes, miss
	}
	return specs, routes, nil
}

// ResolveBotMcpTools is strictly passive, even when the cache is empty.
func (s *AppStore) ResolveBotMcpTools(ctx context.Context, p tenant.Principal, botID string) ([]llm.ToolSpec, map[string]ResolvedMcpRoute) {
	specs, routes, _ := s.mcpRoutes(ctx, p, botID, "")
	return specs, routes
}

func (s *AppStore) ResolveBotMcpTool(ctx context.Context, p tenant.Principal, botID, name string) (ResolvedMcpRoute, error) {
	_, routes, err := s.mcpRoutes(ctx, p, botID, name)
	return routes[name], err
}
