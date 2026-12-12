package transport

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

type authorization struct {
	Kind  string `json:"action_kind"`
	Scope string `json:"scope"`
}
type availableScope struct {
	authorization
	Label string `json:"label"`
}

// Scope uses the immutable connection id, never a user-editable server slug.
func mcpScope(rt ecosystem.ResolvedMcpRoute) authorization {
	return authorization{Kind: "mcp_call", Scope: rt.ConnectionID + ":" + rt.RemoteTool}
}
func (cp *ControlPlane) botAuthorized(ctx context.Context, p tenant.Principal, botID string, a authorization) bool {
	var ok bool
	err := cp.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bot_authorizations WHERE org_id=$1 AND user_id=$2 AND bot_id=$3 AND action_kind=$4 AND scope=$5)`, p.OrgID, p.UserID, botID, a.Kind, a.Scope).Scan(&ok)
	return err == nil && ok
}

func writeAuthorization(ctx context.Context, tx *sql.Tx, p tenant.Principal, botID string, a authorization) error {
	connID, tool, ok := strings.Cut(a.Scope, ":")
	if !ok || tool == "" || a.Kind != "mcp_call" {
		return tenant.ErrForbidden
	}
	var perms string
	err := tx.QueryRowContext(ctx, `UPDATE bot_app_grants SET enabled=enabled WHERE org_id=$1 AND user_id=$2 AND bot_id=$3 AND connection_id=$4 AND enabled=1 RETURNING tool_perms_json`, p.OrgID, p.UserID, botID, connID).Scan(&perms)
	if err == sql.ErrNoRows {
		return tenant.ErrForbidden
	}
	if err != nil {
		return err
	}
	var current map[string]string
	if json.Unmarshal([]byte(perms), &current) != nil || current[tool] == ecosystem.PermModeDeny {
		return tenant.ErrForbidden
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bot_authorizations(org_id,user_id,bot_id,action_kind,scope,created_at_ms)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, p.OrgID, p.UserID, botID, a.Kind, a.Scope, time.Now().UnixMilli())
	return err
}

func (cp *ControlPlane) saveAuthorizations(ctx context.Context, p tenant.Principal, id string, items []authorization) error {
	tx, err := cp.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE bots SET bot_id=bot_id WHERE org_id=$1 AND user_id=$2 AND bot_id=$3", p.OrgID, p.UserID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return tenant.ErrForbidden
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM bot_authorizations WHERE org_id=$1 AND user_id=$2 AND bot_id=$3", p.OrgID, p.UserID, id); err != nil {
		return err
	}
	for _, a := range items {
		if err = writeAuthorization(ctx, tx, p, id, a); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (cp *ControlPlane) handleAuthorizationsRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	if method != "bot.authorizations.list" && method != "bot.authorizations.save" {
		return nil, nil, false
	}
	var p struct {
		BotID string          `json:"bot_id"`
		Items []authorization `json:"authorizations"`
	}
	if json.Unmarshal(params, &p) != nil || p.BotID == "" {
		return nil, invalidParams("missing bot_id"), true
	}
	st := cp.ensureBotStore()
	if st == nil {
		return nil, mapDomainError(tenant.ErrForbidden), true
	}
	if _, err := st.GetBot(ctx, caller, p.BotID); err != nil {
		return nil, mapDomainError(tenant.ErrForbidden), true
	}
	_, routes := cp.ensureAppStore().ResolveBotMcpTools(ctx, caller, p.BotID)
	allowed := map[authorization]bool{}
	scopes := []availableScope{}
	for _, rt := range routes {
		if rt.Mode != ecosystem.PermModeAsk {
			continue
		}
		a := mcpScope(rt)
		allowed[a] = true
		scopes = append(scopes, availableScope{a, rt.ServerName + " / " + rt.RemoteTool})
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Scope < scopes[j].Scope })
	if method == "bot.authorizations.save" {
		if p.Items == nil {
			return nil, invalidParams("authorizations must be an array"), true
		}
		for _, a := range p.Items {
			if !allowed[a] {
				return nil, invalidParams("unavailable authorization scope"), true
			}
			delete(allowed, a)
		}
		if err := cp.saveAuthorizations(ctx, caller, p.BotID, p.Items); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"authorizations": p.Items}, nil, true
	}
	rows, err := cp.DB.QueryContext(ctx, "SELECT action_kind,scope FROM bot_authorizations WHERE org_id=$1 AND user_id=$2 AND bot_id=$3 ORDER BY action_kind,scope", caller.OrgID, caller.UserID, p.BotID)
	if err != nil {
		return nil, mapDomainError(err), true
	}
	defer rows.Close()
	items := []authorization{}
	for rows.Next() {
		var a authorization
		if err = rows.Scan(&a.Kind, &a.Scope); err != nil {
			return nil, mapDomainError(err), true
		}
		items = append(items, a)
	}
	if err = rows.Err(); err != nil {
		return nil, mapDomainError(err), true
	}
	return map[string]any{"authorizations": items, "available_scopes": scopes}, nil, true
}

func (cp *ControlPlane) rememberApproval(ctx context.Context, p tenant.Principal, a agent.Action, scope string) (agent.RememberApproval, *protocol.RpcError) {
	pv := a.PreviewView()
	if pv == nil || a.Tainted {
		return nil, mapDomainError(tenant.ErrForbidden)
	}
	s, err := cp.authorizedSession(ctx, p, a.SessionID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	b, err := cp.ensureBotStore().GetBot(ctx, p, s.BotID)
	if err != nil {
		return nil, mapDomainError(tenant.ErrForbidden)
	}
	rules := policy.Rules{RequireRules: b.RequireRules}
	switch pv.Kind {
	case "device_call":
		if scope != "" && scope != api.RememberDeviceRule {
			return nil, invalidParams("expected device_rule")
		}
		op, ok := desktopOps[a.ToolName]
		if !ok || pv.DeviceRunnerID == "" || pv.DeviceRevision == "" {
			return nil, mapDomainError(tenant.ErrForbidden)
		}
		// Even an all-granted device may not remember mandatory approvals.
		d := &policy.Device{RunnerID: pv.DeviceRunnerID, Grant: policy.GrantAll}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Op: op, Device: d}, rules).Verdict != policy.VerdictAllow {
			return nil, mapDomainError(tenant.ErrForbidden)
		}
		rule := policy.DeviceRule(a.ToolName, a.Arguments)
		if rule == "" {
			return nil, invalidParams("invalid device arguments")
		}
		return func(ctx context.Context, tx *sql.Tx) error {
			return devices.Remember(ctx, tx, p, d.RunnerID, pv.DeviceRevision, rule)
		}, nil
	case "mcp_call":
		if scope != "" && scope != api.RememberBotAuthorization {
			return nil, invalidParams("expected bot_authorization")
		}
		var frozen struct {
			ConnectionID string `json:"connection_id"`
			BotID        string `json:"bot_id"`
		}
		if json.Unmarshal(a.Preview, &frozen) != nil || frozen.BotID != b.BotID {
			return nil, mapDomainError(tenant.ErrForbidden)
		}
		_, routes := cp.ensureAppStore().ResolveBotMcpTools(ctx, p, b.BotID)
		rt, ok := routes[a.ToolName]
		if !ok || rt.ConnectionID != frozen.ConnectionID || rt.RemoteTool != pv.ToolName || rt.Mode != ecosystem.PermModeAsk {
			return nil, mapDomainError(tenant.ErrForbidden)
		}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Effect: protocol.EffectSandbox}, rules).Verdict != policy.VerdictAllow {
			return nil, mapDomainError(tenant.ErrForbidden)
		}
		return func(ctx context.Context, tx *sql.Tx) error {
			return writeAuthorization(ctx, tx, p, b.BotID, mcpScope(rt))
		}, nil
	}
	return nil, invalidParams("this action cannot be remembered")
}
