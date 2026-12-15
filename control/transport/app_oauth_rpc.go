package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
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

// autoResolvePendingToolGate approves the user's pending toolName actions for
// appSlug once the app got connected out of band.
func (cp *ControlPlane) autoResolvePendingToolGate(ctx context.Context, caller tenant.Principal, toolName, appSlug string) {
	if cp.Agent == nil {
		return
	}
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
	if err != nil {
		return
	}
	apps := cp.ensureAppStore()
	for _, a := range acts {
		if a.ToolName != toolName {
			continue
		}
		if appSlug != "" {
			matched := false
			if pv := a.PreviewView(); pv != nil && strings.EqualFold(strings.TrimSpace(pv.Slug), appSlug) {
				matched = true
			}
			if !matched {
				var p struct {
					App string `json:"app"`
				}
				_ = json.Unmarshal(a.Arguments, &p)
				argApp := strings.TrimSpace(p.App)
				if strings.EqualFold(argApp, appSlug) {
					matched = true
				} else if apps != nil && argApp != "" {
					if cat, cerr := apps.GetCatalogApp(ctx, argApp); cerr == nil && strings.EqualFold(cat.Slug, appSlug) {
						matched = true
					}
				}
			}
			if !matched {
				continue
			}
		}
		_ = cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
	}
}

// autoResolvePendingGrantGate approves waiting app_grant actions for botID once
// the user granted that connection out of band (e.g. from bot settings).
func (cp *ControlPlane) autoResolvePendingGrantGate(ctx context.Context, caller tenant.Principal, botID string, conn ecosystem.AppConnection) {
	if cp.Agent == nil || strings.TrimSpace(botID) == "" {
		return
	}
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
	if err != nil {
		return
	}
	for _, a := range acts {
		if a.ToolName != office.ToolAppGrant {
			continue
		}
		pv := a.PreviewView()
		actionBotID := ""
		if pv != nil {
			actionBotID = strings.TrimSpace(pv.BotID)
		}
		if actionBotID == "" {
			if sess, serr := cp.Agent.Store().GetSession(ctx, a.SessionID); serr == nil {
				actionBotID = strings.TrimSpace(sess.BotID)
			}
		}
		if actionBotID != botID {
			continue
		}
		matched := pv != nil && conn.Slug != "" && strings.EqualFold(strings.TrimSpace(pv.Slug), conn.Slug)
		if !matched {
			var p struct {
				App string `json:"app"`
			}
			_ = json.Unmarshal(a.Arguments, &p)
			q := strings.ToLower(strings.TrimSpace(p.App))
			matched = q != "" && (strings.ToLower(conn.Slug) == q || strings.ToLower(conn.Name) == q || conn.ConnectionID == strings.TrimSpace(p.App))
		}
		if !matched {
			continue
		}
		_ = cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
	}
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
		var p struct {
			App string `json:"app"`
		}
		if jerr := json.Unmarshal(rawArgs, &p); jerr != nil || strings.TrimSpace(p.App) == "" {
			return true, "", "", nil, errors.New("app_connect requires app slug")
		}
		cat, cerr := apps.GetCatalogApp(ctx, p.App)
		if cerr != nil {
			return true, "", "", nil, fmt.Errorf("未找到平台预置应用 %q", p.App)
		}
		if conns, _ := apps.ListConnections(ctx, caller); len(conns) > 0 {
			for _, c := range conns {
				if strings.EqualFold(c.Slug, cat.Slug) {
					return true, "", "", nil, fmt.Errorf("用户已连接「%s」，无需再弹连接卡片，请直接调用 app_grant(app=%q) 申请授权", cat.Title, cat.Slug)
				}
			}
		}
		if cat.AuthType == "none" {
			return true, policy.VerdictAllow, "", nil, nil
		}
		// The card collects the credential itself (apps.catalog.connect /
		// apps.oauth.start), so it never passes through tool arguments or the
		// event log; connecting resolves this gate.
		preview := map[string]any{
			"kind":              "app_connect",
			"app_id":            cat.AppID,
			"slug":              cat.Slug,
			"title":             cat.Title,
			"auth_type":         cat.AuthType,
			"description":       cat.Description,
			"token_hint":        cat.TokenHint,
			"endpoint_url":      cat.EndpointURL,
			"needs_user_client": cat.AuthType == "oauth" && (cat.NeedsUserClient || cat.OAuthClientID == ""),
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
		conns, _ := apps.ListConnections(ctx, caller)
		var matched *ecosystem.AppConnection
		q := strings.ToLower(strings.TrimSpace(p.App))
		for i := range conns {
			if strings.ToLower(conns[i].Slug) == q || strings.ToLower(conns[i].Name) == q || conns[i].ConnectionID == p.App {
				matched = &conns[i]
				break
			}
		}
		if matched == nil {
			return true, "", "", nil, fmt.Errorf("用户尚未连接应用 %q，请先调用 app_connect 引导用户连接", p.App)
		}
		if grants, gerr := apps.ListBotGrants(ctx, caller, prof.BotID); gerr == nil {
			for _, g := range grants {
				if g.ConnectionID == matched.ConnectionID && g.Enabled {
					return true, policy.VerdictAllow, "", nil, nil
				}
			}
		}
		preview := map[string]any{
			"kind":          "app_grant",
			"connection_id": matched.ConnectionID,
			"app":           matched.Slug,
			"slug":          matched.Slug,
			"title":         matched.Name,
			"bot_id":        prof.BotID,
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
	case office.ToolAppConnect:
		if apps == nil {
			return true, "", true, false, errors.New("app store unavailable")
		}
		var p struct {
			App string `json:"app"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		cat, cerr := apps.GetCatalogApp(ctx, p.App)
		if cerr != nil {
			return true, "", true, false, cerr
		}
		if cat.AuthType == "none" {
			if _, err := apps.ConnectCatalogApp(ctx, caller, cat.Slug, "", ""); err != nil {
				return true, "", true, false, err
			}
		}
		conns, _ := apps.ListConnections(ctx, caller)
		for _, c := range conns {
			if strings.EqualFold(c.Slug, cat.Slug) {
				if grants, gerr := apps.ListBotGrants(ctx, caller, prof.BotID); gerr == nil {
					for _, g := range grants {
						if g.ConnectionID == c.ConnectionID && g.Enabled {
							return true, fmt.Sprintf(`{"status":"connected","app":%q,"granted":true}。已连接并授权「%s」，下一轮起即可调用其工具。`, cat.Slug, cat.Title), false, false, nil
						}
					}
				}
				return true, fmt.Sprintf(`{"status":"connected","app":%q}。已连接「%s」，请继续调用 app_grant(app=%q) 申请授权。`, cat.Slug, cat.Title, cat.Slug), false, false, nil
			}
		}
		return true, `{"status":"cancelled"}`, false, false, nil

	case office.ToolAppGrant:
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
				if err := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
					BotID:        prof.BotID,
					ConnectionID: c.ConnectionID,
					Enabled:      true,
				}); err != nil {
					return true, "", true, false, err
				}
				return true, fmt.Sprintf("已获得外部应用「%s」的访问授权，下一轮起即可调用其工具。", c.Name), false, false, nil
			}
		}
		return true, "", true, false, fmt.Errorf("未找到已连接应用 %q", p.App)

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
	// 桌面端本地服务器（回环地址）会拒绝来自第三方站点的跨站导航，跳过去只会看到 403；
	// 这类来源直接展示成功页，网页端（非回环地址）仍按原逻辑跳回。
	if strings.TrimSpace(returnOrigin) != "" && !ecosystem.IsLoopbackOrigin(returnOrigin) {
		if safeOrigin, oerr := sso.SanitizeAllowedReturnOrigin(returnOrigin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0); oerr == nil && safeOrigin != "" {
			http.Redirect(w, r, safeOrigin, http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, oauthSuccessPageHTML, html.EscapeString(conn.Name))
}

// oauthSuccessPageHTML 是 OAuth 授权完成后的提示页（唯一的 %s 为已转义的应用名称）。
// 样式全部内联，不依赖外部资源；深色模式跟随系统。
const oauthSuccessPageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>连接成功 - VBot</title>
<style>
  :root { color-scheme: light dark; --bg:#f6f7f9; --card:#fff; --fg:#1f2329; --muted:#646a73; --ok:#16a34a; --ok-bg:#dcfce7; --btn:#1f2329; --btn-fg:#fff; --line:#e5e6eb; }
  @media (prefers-color-scheme: dark) { :root { --bg:#141414; --card:#1f1f1f; --fg:#f2f3f5; --muted:#a0a4ab; --ok:#4ade80; --ok-bg:#14301f; --btn:#f2f3f5; --btn-fg:#141414; --line:#2f2f2f; } }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; background:var(--bg); color:var(--fg); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; }
  .card { width:100%%; max-width:380px; padding:36px 28px 28px; text-align:center; background:var(--card); border:1px solid var(--line); border-radius:16px; box-shadow:0 8px 30px rgba(0,0,0,.08); }
  .icon { width:56px; height:56px; margin:0 auto 18px; border-radius:50%%; background:var(--ok-bg); color:var(--ok); display:flex; align-items:center; justify-content:center; }
  .icon svg { width:28px; height:28px; }
  h1 { margin:0 0 8px; font-size:18px; font-weight:600; }
  .app { margin:0 0 6px; font-size:15px; font-weight:500; word-break:break-all; }
  p { margin:0; font-size:13px; line-height:1.6; color:var(--muted); }
  button { margin-top:24px; height:38px; padding:0 22px; border:0; border-radius:999px; background:var(--btn); color:var(--btn-fg); font-size:14px; cursor:pointer; }
  button:hover { opacity:.88; }
  .tip { margin-top:14px; min-height:20px; font-size:12px; }
</style>
</head>
<body>
  <main class="card">
    <div class="icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>
    </div>
    <h1>连接成功</h1>
    <p class="app">%s</p>
    <p>授权已完成，请返回 VBot 工作台继续使用。</p>
    <button type="button" onclick="closeWin()">关闭此页面</button>
    <p class="tip" id="tip"></p>
  </main>
<script>
  function closeWin() {
    window.close();
    // 浏览器不允许脚本关闭非脚本打开的标签页时，给出手动关闭的提示。
    setTimeout(function () { document.getElementById('tip').textContent = '浏览器未允许自动关闭，请手动关闭此标签页。'; }, 300);
  }
</script>
</body>
</html>`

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
		conn, err := apps.ConnectCatalogApp(ctx, caller, p.Slug, p.Token, endpointOverride)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if strings.TrimSpace(p.BotID) != "" {
			botID := strings.TrimSpace(p.BotID)
			if err := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
				BotID:        botID,
				ConnectionID: conn.ConnectionID,
				Enabled:      true,
			}); err == nil {
				cp.autoResolvePendingGrantGate(ctx, caller, botID, conn)
			}
		}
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
		// 回调地址优先级：调用方显式传入 > 配置的对外地址 VBOT_PUBLIC_URL > 客户端连接来源。
		// 都没有时授权链接里没有 redirect_uri，飞书等会报「重定向 URL 有误」(20029)。
		redirectURI := ecosystem.ResolveOAuthRedirectURI(p.RedirectURI, cp.PublicURL, requestOriginFrom(ctx))
		authURL, err := apps.BeginOAuthFlow(ctx, caller, p.Slug, p.ClientID, p.ClientSecret, redirectURI, p.ReturnOrigin)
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
