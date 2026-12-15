package transport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Token sign-in can specify a user-selected endpoint and an explicit Bot.
// Complete its card after the RPC persists any grant, not in the synchronous
// connection callback. OAuth and device sign-in use the callback directly.
type deferCatalogWake struct{}

func (cp *ControlPlane) autoResolvePendingToolGate(ctx context.Context, caller tenant.Principal, toolName, appSlug string, connectionID ...string) {
	if cp.Agent == nil {
		return
	}
	if toolName == office.ToolAppConnect {
		if ctx.Value(deferCatalogWake{}) != nil || len(connectionID) != 1 || appSlug == "" {
			return
		}
		cp.resolveAppConnection(ctx, caller, appSlug, connectionID[0], "", "")
		return
	}
	if toolName != office.ToolRequestFeishuConnect && toolName != office.ToolRequestFeishuPair {
		return
	}
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
	if err != nil {
		return
	}
	for _, a := range acts {
		if a.ToolName == toolName {
			_ = cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
		}
	}
}

// A legacy client may not provide a Bot ID. Resume only a unique matching
// card; do not guess which employee or request is waiting for this account.
func (cp *ControlPlane) pendingAppCard(ctx context.Context, caller tenant.Principal, tool, botID string, match func(agent.Action) bool) *agent.Action {
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
	if err != nil {
		return nil
	}
	var found *agent.Action
	for _, a := range acts {
		if a.Kind != agent.ActionApproval || a.ToolName != tool || !match(a) {
			continue
		}
		session, err := cp.Agent.Store().GetSession(ctx, a.SessionID)
		if err != nil || session.BotID == "" || (botID != "" && session.BotID != botID) {
			continue
		}
		if pv := a.PreviewView(); pv == nil || (pv.BotID != "" && pv.BotID != session.BotID) {
			continue
		}
		if found != nil {
			return nil
		}
		found = &a
	}
	return found
}

func (cp *ControlPlane) resolveAppConnection(ctx context.Context, caller tenant.Principal, slug, connectionID, botID, endpoint string) {
	if cp.Agent == nil || connectionID == "" {
		return
	}
	apps := cp.ensureAppStore()
	if apps == nil {
		return
	}
	cat, err := apps.GetCatalogApp(ctx, slug)
	if err != nil || cat.Slug != slug || !cat.Enabled || cat.AuthType == "none" {
		return
	}
	if endpoint == "" {
		endpoint = cat.EndpointURL
	}
	conn, err := apps.GetConnection(ctx, caller, connectionID)
	if err != nil || !matchesService(cat, conn, endpoint) {
		return
	}
	a := cp.pendingAppCard(ctx, caller, office.ToolAppConnect, botID, func(a agent.Action) bool {
		_, ok := matchConnectionCard(a, cat)
		return ok
	})
	if a == nil {
		return
	}
	// Bind the exact account to the approval in the same transaction that
	// claims the pending card. Input supplied by the model cannot set it.
	var preview map[string]any
	if json.Unmarshal(a.Preview, &preview) != nil {
		return
	}
	preview["connection_id"] = conn.ConnectionID
	preview["connection_revision"] = conn.UpdatedAtMs
	preview["connected_endpoint"] = conn.EndpointURL
	preview["service_kind"] = conn.Kind
	raw, err := json.Marshal(preview)
	if err != nil {
		return
	}
	bind := func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE agent_actions SET preview_json=$1 WHERE id=$2 AND preview_json=$3`, string(raw), a.ActionID, string(a.Preview))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return agent.ErrActionDecided
		}
		return nil
	}
	_ = cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem, Remember: bind})
}

// A grant completion is a status notification, never permission to grant
// another connection that happens to share a slug or a display name.
func (cp *ControlPlane) autoResolvePendingGrantGate(ctx context.Context, caller tenant.Principal, botID string, conn ecosystem.AppConnection) {
	if cp.Agent == nil || botID == "" || conn.ConnectionID == "" {
		return
	}
	apps := cp.ensureAppStore()
	if apps == nil {
		return
	}
	grants, err := apps.ListBotGrants(ctx, caller, botID)
	if err != nil {
		return
	}
	for _, g := range grants {
		if g.ConnectionID != conn.ConnectionID || !g.Enabled {
			continue
		}
		a := cp.pendingAppCard(ctx, caller, office.ToolAppGrant, botID, func(a agent.Action) bool {
			var frozen struct {
				Kind         string `json:"kind"`
				BotID        string `json:"bot_id"`
				ConnectionID string `json:"connection_id"`
			}
			return json.Unmarshal(a.Preview, &frozen) == nil && frozen.Kind == "app_grant" && frozen.BotID == botID && frozen.ConnectionID == conn.ConnectionID
		})
		if a != nil {
			_ = cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
		}
		return
	}
}

func namedConnection(conns []ecosystem.AppConnection, ref string) (*ecosystem.AppConnection, error) {
	ref = strings.TrimSpace(ref)
	for i := range conns {
		if conns[i].ConnectionID == ref {
			return &conns[i], nil
		}
	}
	var found *ecosystem.AppConnection
	for i := range conns {
		if strings.EqualFold(conns[i].Slug, ref) || strings.EqualFold(conns[i].Name, ref) {
			if found != nil {
				return nil, fmt.Errorf("存在多个同名连接 %q，请核对目标账号并使用 connection_id", ref)
			}
			found = &conns[i]
		}
	}
	return found, nil
}

func (cp *ControlPlane) prepareAppCatalogTool(
	ctx context.Context,
	caller tenant.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolAppRevoke:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolAppConnect:
		apps := cp.ensureAppStore()
		if apps == nil {
			return true, "", "", nil, errors.New("app store unavailable")
		}
		cat, err := connectionCatalog(ctx, apps, rawArgs)
		if err != nil {
			return true, "", "", nil, err
		}
		conns, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return true, "", "", nil, err
		}
		var existingID string
		for _, c := range conns {
			if !matchesService(cat, c, cat.EndpointURL) {
				continue
			}
			if existingID != "" {
				return true, "", "", nil, fmt.Errorf("已连接多个「%s」账号，请核对目标并使用 connection_id", cat.Title)
			}
			existingID = c.ConnectionID
		}
		if existingID != "" {
			return true, "", "", nil, fmt.Errorf("用户已连接「%s」，如需申请授权请使用 app_grant(app=%q)", cat.Title, existingID)
		}
		// The card collects the credential itself (apps.catalog.connect /
		// apps.oauth.start), so it never passes through tool arguments or the
		// event log; connecting resolves this gate.
		preview := map[string]any{
			"kind":              "app_connect",
			"bot_id":            prof.BotID,
			"service_kind":      cat.Kind,
			"app_id":            cat.AppID,
			"slug":              cat.Slug,
			"title":             cat.Title,
			"auth_type":         cat.AuthType,
			"description":       cat.Description,
			"token_hint":        cat.TokenHint,
			"endpoint_url":      cat.EndpointURL,
			"needs_user_client": cat.AuthType == "oauth" && (cat.NeedsUserClient || cat.OAuthClientID == ""),
		}
		if cat.AuthType == "none" {
			return true, policy.VerdictAllow, "", preview, nil
		}
		return true, policy.VerdictAsk, fmt.Sprintf("连接外部应用「%s」（在下方连接卡片中填入凭据或登录后将自动继续）", cat.Title), preview, nil

	case office.ToolAppGrant:
		apps := cp.ensureAppStore()
		if apps == nil {
			return true, "", "", nil, errors.New("app store unavailable")
		}
		var p struct {
			App string `json:"app"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil || strings.TrimSpace(p.App) == "" {
			return true, "", "", nil, errors.New("app_grant requires app")
		}
		conns, err := apps.ListConnections(ctx, caller)
		if err != nil {
			return true, "", "", nil, err
		}
		matched, err := namedConnection(conns, p.App)
		if err != nil {
			return true, "", "", nil, err
		}
		if matched == nil {
			return true, "", "", nil, fmt.Errorf("用户尚未连接应用 %q，请先调用 app_connect 引导用户连接", p.App)
		}
		grants, err := apps.ListBotGrants(ctx, caller, prof.BotID)
		if err != nil {
			return true, "", "", nil, err
		}
		preview := map[string]any{
			"kind":                "app_grant",
			"connection_id":       matched.ConnectionID,
			"connection_revision": matched.UpdatedAtMs,
			"grant_revision":      int64(0),
			"app":                 matched.Slug,
			"slug":                matched.Slug,
			"title":               matched.Name,
			"bot_id":              prof.BotID,
		}
		for _, g := range grants {
			if g.ConnectionID == matched.ConnectionID {
				preview["grant_revision"] = g.UpdatedAtMs
				if g.Enabled {
					preview["already_granted"] = true
					return true, policy.VerdictAllow, "", preview, nil
				}
				break
			}
		}
		return true, policy.VerdictAsk, fmt.Sprintf("授权同事「%s」使用外部应用「%s」", prof.Name, matched.Name), preview, nil

	case office.ToolPRResolveThread:
		apps := cp.ensureAppStore()
		if apps == nil {
			return true, "", "", nil, errors.New("app store unavailable")
		}
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ThreadID     string `json:"thread_id"`
			Note         string `json:"note"`
			ConnectionID string `json:"connection_id"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", "", nil, fmt.Errorf("invalid pr_resolve_thread arguments: %w", jerr)
		}
		if _, _, rerr := gitforge.ValidateRepoSlug(p.Repo); rerr != nil {
			return true, "", "", nil, rerr
		}
		if p.PRNumber <= 0 || strings.TrimSpace(p.ThreadID) == "" {
			return true, "", "", nil, errors.New("repo, pr_number, and thread_id are required")
		}
		conn, ferr := apps.LookupGrantedForgeConnection(ctx, caller, prof.BotID, p.ConnectionID)
		if ferr != nil {
			return true, "", "", nil, ferr
		}
		preview := map[string]any{
			"kind":            "pr_resolve_thread",
			"connection_name": conn.Name,
			"repo":            p.Repo,
			"pr_number":       p.PRNumber,
			"thread_id":       p.ThreadID,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("将 %s#%d 评审线程 %s 标记为已解决", p.Repo, p.PRNumber, p.ThreadID), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeAppCatalogTool(
	ctx context.Context,
	caller tenant.Principal,
	_, _ string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	apps := cp.ensureAppStore()

	switch toolName {
	case office.ToolAppRevoke:
		if apps == nil {
			return true, "", true, false, errors.New("app store unavailable")
		}
		var p struct {
			App string `json:"app"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		conns, _ := apps.ListConnections(ctx, caller)
		q := strings.ToLower(strings.TrimSpace(p.App))
		for _, c := range conns {
			if strings.ToLower(c.Slug) == q || strings.ToLower(c.Name) == q || c.ConnectionID == p.App {
				_ = apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
					BotID:        prof.BotID,
					ConnectionID: c.ConnectionID,
					Enabled:      false,
				})
				return true, fmt.Sprintf("已取消对外部应用「%s」的访问授权。", c.Name), false, false, nil
			}
		}
		return true, "该应用当前未授权给本 Bot。", false, false, nil

	case office.ToolPRResolveThread:
		if apps == nil {
			return true, "", true, false, errors.New("app store unavailable")
		}
		var p struct {
			Repo         string `json:"repo"`
			PRNumber     int    `json:"pr_number"`
			ThreadID     string `json:"thread_id"`
			Note         string `json:"note"`
			ConnectionID string `json:"connection_id"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil {
			return true, "", true, false, jerr
		}
		var msg string
		err := apps.WithGrantedForgeSecret(ctx, caller, prof.BotID, p.ConnectionID, func(conn ecosystem.AppConnection, secret string) error {
			var rerr error
			msg, rerr = cp.ensureForgeClient().ResolveReviewThread(ctx, conn, secret, p.Repo, p.PRNumber, p.ThreadID, p.Note)
			return rerr
		})
		if err != nil {
			return true, "", true, false, err
		}
		return true, msg, false, false, nil
	}
	return false, "", false, false, nil
}

func (cp *ControlPlane) serveMcpOAuthCallbackHTTP(w http.ResponseWriter, r *http.Request) {
	apps := cp.ensureAppStore()
	if apps == nil {
		http.Error(w, "ecosystem store unavailable", http.StatusServiceUnavailable)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	conn, returnOrigin, err := apps.CompleteOAuthCallback(r.Context(), state, code)
	if err != nil {
		http.Error(w, "OAuth 授权失败: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(returnOrigin) != "" {
		if safeOrigin, oerr := sso.SanitizeAllowedReturnOrigin(returnOrigin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0); oerr == nil && safeOrigin != "" {
			http.Redirect(w, r, safeOrigin, http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h3>✅ 已成功连接外部应用：%s</h3><p>可以关闭此窗口返回 VBot 工作台。</p></body></html>", conn.Name)
}

func (cp *ControlPlane) handleAppCatalogRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	apps := cp.ensureAppStore()

	switch method {
	case "apps.catalog.list":
		if apps == nil {
			return map[string]any{"apps": []ecosystem.CatalogApp{}}, nil, true
		}
		list, err := apps.ListCatalogForUser(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"apps": list}, nil, true

	case "apps.catalog.connect":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			Slug        string  `json:"slug"`
			Token       string  `json:"token"`
			EndpointURL *string `json:"endpoint_url"`
			BotID       string  `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.Slug) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "请指定要连接的应用标识（slug）"}, true
		}
		endpointOverride := ""
		if p.EndpointURL != nil {
			endpointOverride = strings.TrimSpace(*p.EndpointURL)
			if endpointOverride == "" {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "请填写连接服务地址"}, true
			}
		}
		botID := strings.TrimSpace(p.BotID)
		if botID != "" {
			bots := cp.ensureBotStore()
			if bots == nil {
				return nil, mapDomainError(tenant.ErrForbidden), true
			}
			if _, err := bots.GetBot(ctx, caller, botID); err != nil {
				return nil, mapDomainError(tenant.ErrForbidden), true
			}
		}
		saveCtx := context.WithValue(ctx, deferCatalogWake{}, true)
		conn, err := apps.ConnectCatalogApp(saveCtx, caller, p.Slug, p.Token, endpointOverride)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if botID != "" {
			if err := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
				BotID: botID, ConnectionID: conn.ConnectionID, Enabled: true, ExpectedConnectionRevision: conn.UpdatedAtMs,
			}); err != nil {
				return nil, mapDomainError(err), true
			}
			cp.autoResolvePendingGrantGate(ctx, caller, botID, conn)
		}
		cp.resolveAppConnection(ctx, caller, conn.Slug, conn.ConnectionID, botID, endpointOverride)
		return conn, nil, true

	case "apps.oauth.start":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			Slug         string `json:"slug"`
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			RedirectURI  string `json:"redirect_uri"`
			ReturnOrigin string `json:"return_origin"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.Slug) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "slug is required"}, true
		}
		authURL, err := apps.BeginOAuthFlow(ctx, caller, p.Slug, p.ClientID, p.ClientSecret, p.RedirectURI, p.ReturnOrigin)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"authorize_url": authURL}, nil, true

	case "apps.device.start":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			ClientID string `json:"client_id"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		st, err := apps.StartGitHubDeviceFlow(ctx, caller, p.ClientID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return st, nil, true

	case "apps.device.status":
		if apps == nil {
			return ecosystem.DeviceFlowStatus{State: "none"}, nil, true
		}
		var p struct {
			Slug string `json:"slug"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		return apps.GetDeviceFlowStatus(caller, p.Slug), nil, true

	case "apps.device.cancel":
		if apps != nil {
			var p struct {
				Slug string `json:"slug"`
			}
			_ = json.Unmarshal(params, &p)
			apps.CancelDeviceFlow(caller, p.Slug)
		}
		return map[string]any{"cancelled": true}, nil, true
	}
	return nil, nil, false
}
