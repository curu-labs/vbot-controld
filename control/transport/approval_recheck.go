package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Connection cards collect credentials outside the model. Their completion
// reads the current status. Reissuing their setup check would create another
// pairing code or reject the connection that just fulfilled the request.
func (cp *ControlPlane) recheckConnectionCard(ctx context.Context, c agent.Call) (agent.Preflight, bool, error) {
	if c.Approved == nil {
		return agent.Preflight{}, false, nil
	}
	pv := c.Approved.PreviewView()
	if pv == nil {
		return agent.Preflight{}, false, nil
	}
	readStatus := agent.Preflight{Effect: protocol.EffectNone}
	switch c.Name {
	case office.ToolRequestFeishuConnect, office.ToolRequestFeishuPair:
		return readStatus, true, nil
	case office.ToolAppConnect:
		apps := cp.ensureAppStore()
		if apps != nil {
			cat, err := connectionCatalog(ctx, apps, c.Args)
			if err == nil {
				if card, ok := matchConnectionCard(*c.Approved, cat); ok && (card.BotID == "" || card.BotID == c.Session.BotID) {
					if cat.AuthType == "none" {
						return agent.Preflight{}, false, nil
					}
					if _, err := checkedConnection(ctx, apps, c.Session.Principal(), cat, card); err == nil {
						return readStatus, true, nil
					}
				}
			}
		}
		return agent.Preflight{}, true, &agent.DeniedError{Reason: "连接配置已变更或无法核实，请重新确认。"}
	}
	return agent.Preflight{}, false, nil
}

// The catalog endpoint is part of the original card. A user-specified
// alternative is recorded only by the callback that verified the account.
type connectionCard struct {
	Kind               string `json:"kind"`
	AppID              string `json:"app_id"`
	BotID              string `json:"bot_id"`
	Slug               string `json:"slug"`
	AuthType           string `json:"auth_type"`
	ServiceKind        string `json:"service_kind"`
	EndpointURL        string `json:"endpoint_url"`
	ConnectionID       string `json:"connection_id"`
	ConnectedEndpoint  string `json:"connected_endpoint"`
	ConnectionRevision int64  `json:"connection_revision"`
}

func matchConnectionCard(a agent.Action, cat ecosystem.CatalogApp) (connectionCard, bool) {
	var card connectionCard
	ok := a.ToolName == office.ToolAppConnect && json.Unmarshal(a.Preview, &card) == nil && card.Kind == "app_connect" && cat.Enabled &&
		card.AppID != "" && card.AppID == cat.AppID && card.Slug == cat.Slug && card.AuthType == cat.AuthType &&
		(card.ServiceKind == "" || card.ServiceKind == cat.Kind) && card.EndpointURL == cat.EndpointURL
	return card, ok
}

func matchesService(cat ecosystem.CatalogApp, conn ecosystem.AppConnection, endpoint string) bool {
	return cat.Enabled && conn.Kind == cat.Kind && conn.Slug == cat.Slug && conn.Status == "ok" &&
		conn.EndpointURL == strings.TrimRight(strings.TrimSpace(endpoint), "/") &&
		conn.HasSecret == (cat.AuthType != "none")
}

func connectionCatalog(ctx context.Context, apps *ecosystem.AppStore, args json.RawMessage) (ecosystem.CatalogApp, error) {
	var p struct {
		App string `json:"app"`
	}
	if json.Unmarshal(args, &p) != nil || strings.TrimSpace(p.App) == "" {
		return ecosystem.CatalogApp{}, errors.New("app_connect requires app slug")
	}
	cat, err := apps.GetCatalogApp(ctx, p.App)
	if errors.Is(err, ecosystem.ErrConnectionNotFound) {
		return ecosystem.CatalogApp{}, fmt.Errorf("未找到平台预置应用 %q", p.App)
	}
	if err != nil {
		return ecosystem.CatalogApp{}, err
	}
	if !cat.Enabled {
		return ecosystem.CatalogApp{}, errors.New("应用已下架或未启用")
	}
	return cat, nil
}

func checkedConnection(ctx context.Context, apps *ecosystem.AppStore, caller tenant.Principal, cat ecosystem.CatalogApp, card connectionCard) (ecosystem.AppConnection, error) {
	if card.ConnectionID != "" {
		conn, err := apps.GetConnection(ctx, caller, card.ConnectionID)
		if err == nil && conn.UpdatedAtMs == card.ConnectionRevision && matchesService(cat, conn, card.ConnectedEndpoint) {
			return conn, nil
		}
	}
	return ecosystem.AppConnection{}, &agent.DeniedError{Reason: "没有与当前连接卡匹配的账号，请重新确认。"}
}

func (cp *ControlPlane) executeAppConnect(ctx context.Context, caller tenant.Principal, prof office.BotRuntimeProfile, args json.RawMessage, approved ...*agent.Action) (string, bool, bool, error) {
	apps := cp.ensureAppStore()
	if apps == nil {
		return "", true, false, errors.New("app store unavailable")
	}
	cat, err := connectionCatalog(ctx, apps, args)
	if err != nil {
		return "", true, false, err
	}
	var card connectionCard
	if len(approved) > 0 && approved[0] != nil {
		var ok bool
		card, ok = matchConnectionCard(*approved[0], cat)
		if !ok || (card.BotID != "" && card.BotID != prof.BotID) {
			return "", true, false, &agent.DeniedError{Reason: "应用服务或批准对象已变化，请重新确认。"}
		}
	}
	var conn ecosystem.AppConnection
	if cat.AuthType == "none" {
		conn, err = apps.ConnectCatalogApp(ctx, caller, cat.Slug, "", "")
	} else {
		conn, err = checkedConnection(ctx, apps, caller, cat, card)
	}
	if err != nil {
		return "", true, false, err
	}
	grants, err := apps.ListBotGrants(ctx, caller, prof.BotID)
	if err != nil {
		return "", true, false, err
	}
	for _, g := range grants {
		if g.ConnectionID == conn.ConnectionID && g.Enabled {
			return fmt.Sprintf(`{"status":"connected","app":%q,"connection_id":%q,"granted":true}。已连接并授权「%s」，具体操作仍受工具权限限制。`, cat.Slug, conn.ConnectionID, cat.Title), false, false, nil
		}
	}
	return fmt.Sprintf(`{"status":"connected","app":%q,"connection_id":%q}。已连接「%s」，如需申请授权请使用 app_grant(app=%q)。`, cat.Slug, conn.ConnectionID, cat.Title, conn.ConnectionID), false, false, nil
}

// A tool name can survive a connection being replaced or a route being
// renamed. Compare the private IDs, not the public labels on the card.
func sameApprovalTarget(a *agent.Action, current any) bool {
	if a == nil || len(a.Preview) == 0 {
		return true
	}
	var before struct {
		Kind               string `json:"kind"`
		ConnectionID       string `json:"connection_id"`
		BotID              string `json:"bot_id"`
		ToolName           string `json:"tool_name"`
		Revision           string `json:"revision"`
		ConnectionRevision int64  `json:"connection_revision"`
	}
	if json.Unmarshal(a.Preview, &before) != nil {
		return false
	}
	if before.Kind != "app_grant" && before.Kind != "mcp_call" {
		return true
	}
	now, ok := current.(map[string]any)
	if !ok || before.ConnectionID == "" || before.Kind != now["kind"] ||
		before.ConnectionID != now["connection_id"] || before.BotID != now["bot_id"] {
		return false
	}
	if before.Kind == "mcp_call" {
		return before.ToolName == now["tool_name"] && before.Revision != "" && before.Revision == now["revision"]
	}
	// An out-of-band grant can refresh a cold tool cache and update the
	// connection timestamp. A status check cannot create another grant.
	return now["already_granted"] == true || (before.ConnectionRevision > 0 && before.ConnectionRevision == now["connection_revision"])
}

// An already enabled grant is a status check: never replace the user's
// per-tool permissions. Enabling a grant requires an approval bound to the
// same connection and grant revisions, checked atomically by SaveBotGrant.
func (cp *ControlPlane) executeAppGrant(ctx context.Context, caller tenant.Principal, prof office.BotRuntimeProfile, args json.RawMessage, approved ...*agent.Action) (string, bool, bool, error) {
	_, verdict, _, preview, err := cp.prepareAppCatalogTool(ctx, caller, prof, office.ToolAppGrant, args)
	if err != nil {
		return "", true, false, err
	}
	now, ok := preview.(map[string]any)
	denied := &agent.DeniedError{Reason: "应用连接或授权已变化，请按当前状态重新确认。"}
	if !ok || len(approved) > 0 && !sameApprovalTarget(approved[0], now) {
		return "", true, false, denied
	}
	if verdict == policy.VerdictAllow {
		return fmt.Sprintf("已获得外部应用「%s」的访问授权。", now["title"]), false, false, nil
	}
	var before struct {
		Kind               string `json:"kind"`
		ConnectionID       string `json:"connection_id"`
		ConnectionRevision int64  `json:"connection_revision"`
		GrantRevision      *int64 `json:"grant_revision"`
	}
	if verdict != policy.VerdictAsk || len(approved) == 0 || approved[0] == nil ||
		approved[0].ToolName != office.ToolAppGrant || json.Unmarshal(approved[0].Preview, &before) != nil ||
		before.Kind != "app_grant" || before.GrantRevision == nil || *before.GrantRevision != now["grant_revision"] {
		return "", true, false, denied
	}
	err = cp.ensureAppStore().SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
		BotID: prof.BotID, ConnectionID: before.ConnectionID, Enabled: true,
		ExpectedConnectionRevision: before.ConnectionRevision, ExpectedGrantRevision: before.GrantRevision,
	})
	if err != nil {
		return "", true, false, err
	}
	return fmt.Sprintf("已获得外部应用「%s」的访问授权，下一轮起即可调用其工具。", now["title"]), false, false, nil
}
