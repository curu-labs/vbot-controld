package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

const platformSessionPrefix = "platform:"

func platformSessionKey(appID string) string {
	return platformSessionPrefix + strings.TrimSpace(appID)
}

func isPlatformSharedMCPReady(app CatalogApp) bool {
	if !app.Enabled || app.Scope != ScopePlatform || app.Kind != ConnKindMCPHTTP {
		return false
	}
	if !isCatalogEndpointReady(app.EndpointURL, app.Source) {
		return false
	}
	return app.AuthType == "none" || app.HasPlatformSecret
}

func (s *AppStore) platformCatalogConnection(app CatalogApp) AppConnection {
	return AppConnection{
		ConnectionID: platformSessionKey(app.AppID),
		Name:         app.Title,
		Slug:         app.Slug,
		Kind:         app.Kind,
		EndpointURL:  strings.TrimRight(strings.TrimSpace(app.EndpointURL), "/"),
		AuthHeader:   app.TokenHeader,
		AuthPrefix:   app.TokenPrefix,
		Headers:      app.Headers,
		Status:       "ok",
	}
}

func (s *AppStore) decryptPlatformSecret(app CatalogApp) (string, error) {
	if app.AuthType == "none" || strings.TrimSpace(app.platformSecretCipher) == "" {
		return "", nil
	}
	return s.vault.Decrypt(app.platformSecretCipher)
}

// HasReadyPlatformCapability reports whether at least one enabled platform-shared catalog
// entry declares `capability` in `provides` and is ready for immediate use.
func (s *AppStore) HasReadyPlatformCapability(ctx context.Context, capability string) bool {
	if s == nil {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(capability))
	if want == "" {
		return false
	}
	apps, err := s.ListCatalog(ctx, false)
	if err != nil {
		return false
	}
	for _, app := range apps {
		if !isPlatformSharedMCPReady(app) {
			continue
		}
		for _, capTag := range app.Provides {
			if strings.EqualFold(strings.TrimSpace(capTag), want) {
				return true
			}
		}
	}
	return false
}

// DiscoverPlatformTools queries (or returns SQL-cached) `tools/list` for a platform-shared
// `mcp_http` catalog entry. Cache hits read metadata only and never decrypt Vault secrets.
func (s *AppStore) DiscoverPlatformTools(ctx context.Context, app CatalogApp, forceRefresh bool) ([]RemoteMcpTool, error) {
	if !isPlatformSharedMCPReady(app) {
		return nil, ValidationError{Msg: fmt.Sprintf("平台共享应用「%s」尚未就绪", app.Title)}
	}
	conn := s.platformCatalogConnection(app)
	if !forceRefresh {
		if _, _, cachedTools, cachedAtMs, ok := s.loadMcpSession(ctx, conn.ConnectionID, conn.EndpointURL); ok && cachedAtMs > 0 && time.Since(time.UnixMilli(cachedAtMs)) < mcpToolCacheTTL {
			return cachedTools, nil
		}
	}

	secret, err := s.decryptPlatformSecret(app)
	if err != nil {
		return nil, err
	}
	sess := s.getOrCreateSession(conn)
	headers := buildConnectionHeaders(conn, secret)
	tools, err := s.fetchAllTools(ctx, sess, headers, conn.Slug)
	if err != nil {
		slog.WarnContext(ctx, "platform mcp tool discovery failed",
			"app_id", app.AppID,
			"server_slug", app.Slug,
			"error", err,
		)
		return nil, err
	}
	s.saveMcpToolsCache(ctx, conn.ConnectionID, conn.EndpointURL, sess.currentSessionID(), tools)
	return tools, nil
}

func (s *AppStore) collectPlatformMcpServers(
	ctx context.Context,
	userGrantedSlugs map[string]bool,
	usedNames map[string]bool,
) []McpServerSummary {
	apps, err := s.ListCatalog(ctx, false)
	if err != nil || len(apps) == 0 {
		return nil
	}
	var servers []McpServerSummary
	for _, app := range apps {
		if !isPlatformSharedMCPReady(app) {
			continue
		}
		// User-level connection for the same slug takes precedence over platform-shared defaults.
		if userGrantedSlugs[strings.ToLower(app.Slug)] {
			continue
		}
		tools, derr := s.DiscoverPlatformTools(ctx, app, false)
		if derr != nil {
			continue
		}
		connID := platformSessionKey(app.AppID)
		srvRoutes := make([]ResolvedMcpRoute, 0, len(tools))
		for _, t := range tools {
			alwaysConfirm := toolInList(app.AlwaysConfirm, t.Name) || t.DestructiveHint
			mode := EffectiveMcpToolMode("", t.ReadOnlyHint)
			if alwaysConfirm {
				mode = PermModeAsk
			}
			exposed := deduplicateToolName(ExposedMcpToolName(app.Slug, t.Name), usedNames)
			usedNames[exposed] = true
			schema := t.InputSchema
			if len(schema) == 0 || string(schema) == "null" {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			srvRoutes = append(srvRoutes, ResolvedMcpRoute{
				ExposedName:    exposed,
				ConnectionID:   connID,
				ServerSlug:     app.Slug,
				ServerName:     app.Title,
				RemoteTool:     t.Name,
				Description:    t.Description,
				InputSchema:    schema,
				Write:          !t.ReadOnlyHint,
				Destructive:    t.DestructiveHint,
				Mode:           mode,
				AlwaysConfirm:  alwaysConfirm,
				PlatformShared: true,
			})
		}
		servers = append(servers, McpServerSummary{
			ConnectionID:   connID,
			Slug:           app.Slug,
			Name:           app.Title,
			PlatformShared: true,
			Provides:       app.Provides,
			ToolCount:      len(srvRoutes),
			Routes:         srvRoutes,
		})
	}
	return servers
}

func (s *AppStore) callPlatformMcpTool(ctx context.Context, route ResolvedMcpRoute, rawArgs json.RawMessage) (string, bool, error) {
	if err := CheckOutboundToolArgs(rawArgs); err != nil {
		return "", true, err
	}
	app, err := s.GetCatalogApp(ctx, route.ServerSlug)
	if err != nil || !isPlatformSharedMCPReady(app) {
		return fmt.Sprintf("Platform MCP service %q is disabled or not configured.", route.ServerName), true, nil
	}
	secret, err := s.decryptPlatformSecret(app)
	if err != nil {
		return "", true, err
	}
	conn := s.platformCatalogConnection(app)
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
	if err != nil {
		slog.WarnContext(ctx, "platform mcp tool call failed",
			"app_id", app.AppID,
			"server_slug", route.ServerSlug,
			"remote_tool", route.RemoteTool,
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return "", true, err
	}
	return formatMcpCallResult(resRaw), isMcpCallResultError(resRaw), nil
}

func toolInList(list []string, target string) bool {
	return slices.ContainsFunc(list, func(item string) bool {
		return strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target))
	})
}

func formatMcpCallResult(resRaw json.RawMessage) string {
	var parsed struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Resource json.RawMessage `json:"resource"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resRaw, &parsed); err != nil {
		return string(resRaw)
	}
	var out []string
	for _, c := range parsed.Content {
		switch {
		case c.Text != "":
			out = append(out, c.Text)
		case len(c.Resource) > 0:
			out = append(out, string(c.Resource))
		}
	}
	if len(out) == 0 && len(parsed.StructuredContent) > 0 {
		out = append(out, string(parsed.StructuredContent))
	}
	return strings.Join(out, "\n")
}

func isMcpCallResultError(resRaw json.RawMessage) bool {
	var parsed struct {
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resRaw, &parsed); err != nil {
		return false
	}
	return parsed.IsError
}
