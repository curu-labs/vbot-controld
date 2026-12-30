package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/connectors/gitforge"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
)

// AutoResolvePendingToolGate approves the user's pending toolName actions for
// appSlug once the app got connected out of band.
func (cp *ControlPlane) AutoResolvePendingToolGate(ctx context.Context, caller auth.Principal, toolName, appSlug string) {
	if cp.Agent == nil {
		return
	}
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.UserID)
	if err != nil {
		return
	}
	apps := cp.Apps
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
		_, _ = cp.Agent.RespondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
	}
}

// AutoResolvePendingGrantGate approves waiting app_grant actions for botID once
// the user granted that connection out of band (e.g. from bot settings).
func (cp *ControlPlane) AutoResolvePendingGrantGate(ctx context.Context, caller auth.Principal, botID string, conn ecosystem.AppConnection) {
	if cp.Agent == nil || strings.TrimSpace(botID) == "" {
		return
	}
	acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.UserID)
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
		_, _ = cp.Agent.RespondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaSystem})
	}
}

func (cp *ControlPlane) prepareAppCatalogTool(
	ctx context.Context,
	caller auth.Principal,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolAppRevoke:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolAppConnect:
		apps := cp.Apps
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
		preview := map[string]any{
			"kind":                 "app_connect",
			"app_id":               cat.AppID,
			"slug":                 cat.Slug,
			"title":                cat.Title,
			"auth_type":            cat.AuthType,
			"description":          cat.Description,
			"token_hint":           cat.TokenHint,
			"token_create_url":     cat.TokenCreateURL,
			"endpoint_url":         cat.EndpointURL,
			"endpoint_ready":       cat.EndpointReady,
			"auth_ready":           cat.AuthReady,
			"supports_device_flow": cat.SupportsDeviceFlow,
			"needs_user_client":    cat.AuthType == "oauth" && (cat.NeedsUserClient || cat.OAuthClientID == ""),
		}
		return true, policy.VerdictAsk, fmt.Sprintf("连接外部应用「%s」（在下方连接卡片中填入凭据或登录后将自动继续）", cat.Title), preview, nil

	case office.ToolAppGrant:
		apps := cp.Apps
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
		apps := cp.Apps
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
	caller auth.Principal,
	_, _ string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	apps := cp.Apps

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
			msg, rerr = cp.Forge.ResolveReviewThread(ctx, conn, secret, p.Repo, p.PRNumber, p.ThreadID, p.Note)
			return rerr
		})
		if err != nil {
			return true, "", true, false, err
		}
		return true, msg, false, false, nil
	}
	return false, "", false, false, nil
}
