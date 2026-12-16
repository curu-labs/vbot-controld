package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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
	gdb, ok := cp.gormDatabase()
	if !ok {
		return false
	}
	var count int64
	err := gdb.WithContext(ctx).
		Model(&controldb.BotAuthorizationRecord{}).
		Where("org_id = ? AND user_id = ? AND bot_id = ? AND action_kind = ? AND scope = ?",
			p.OrgID, p.UserID, botID, a.Kind, a.Scope).
		Limit(1).
		Count(&count).Error
	return err == nil && count > 0
}

func writeAuthorization(ctx context.Context, tx *gorm.DB, p tenant.Principal, botID string, a authorization) error {
	connID, tool, ok := strings.Cut(a.Scope, ":")
	if !ok || tool == "" || a.Kind != "mcp_call" {
		return tenant.ErrForbidden
	}
	var grant controldb.BotAppGrantRecord
	res := tx.WithContext(ctx).
		Model(&grant).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "tool_perms_json"}}}).
		Where("org_id = ? AND user_id = ? AND bot_id = ? AND connection_id = ? AND enabled = 1",
			p.OrgID, p.UserID, botID, connID).
		UpdateColumn("enabled", gorm.Expr("enabled"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return tenant.ErrForbidden
	}
	var current map[string]string
	if json.Unmarshal([]byte(grant.ToolPermsJSON), &current) != nil || current[tool] == ecosystem.PermModeDeny {
		return tenant.ErrForbidden
	}
	rec := controldb.BotAuthorizationRecord{
		OrgID:       p.OrgID,
		UserID:      p.UserID,
		BotID:       botID,
		ActionKind:  a.Kind,
		Scope:       a.Scope,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	return tx.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&rec).Error
}

func (cp *ControlPlane) saveAuthorizations(ctx context.Context, p tenant.Principal, id string, items []authorization) error {
	gdb, ok := cp.gormDatabase()
	if !ok {
		return tenant.ErrForbidden
	}
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&controldb.BotRecord{}).
			Where("org_id = ? AND user_id = ? AND bot_id = ?", p.OrgID, p.UserID, id).
			UpdateColumn("bot_id", gorm.Expr("bot_id"))
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return tenant.ErrForbidden
		}
		if err := tx.Where("org_id = ? AND user_id = ? AND bot_id = ?", p.OrgID, p.UserID, id).
			Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
			return err
		}
		for _, a := range items {
			if err := writeAuthorization(ctx, tx, p, id, a); err != nil {
				return err
			}
		}
		return nil
	})
}

func (cp *ControlPlane) resolveBotAuthScopes(ctx context.Context, caller tenant.Principal, botID string) (map[authorization]bool, []availableScope, *httpError) {
	st := cp.Bots
	if st == nil || cp.Apps == nil {
		return nil, nil, domainHTTPError(tenant.ErrForbidden)
	}
	if _, err := st.GetBot(ctx, caller, botID); err != nil {
		return nil, nil, domainHTTPError(tenant.ErrForbidden)
	}
	_, routes := cp.Apps.ResolveBotMcpTools(ctx, caller, botID)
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
	return allowed, scopes, nil
}

func (cp *ControlPlane) handleBotAuthorizationsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	_, scopes, herr := cp.resolveBotAuthScopes(ctx, caller, botID)
	if herr != nil {
		abortHTTPError(c, herr)
		return
	}
	gdb, ok := cp.gormDatabase()
	if !ok {
		abortDomainError(c, tenant.ErrForbidden)
		return
	}
	var rows []controldb.BotAuthorizationRecord
	if err := gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ? AND bot_id = ?", caller.OrgID, caller.UserID, botID).
		Order("action_kind ASC, scope ASC").
		Find(&rows).Error; err != nil {
		abortDomainError(c, err)
		return
	}
	items := make([]authorization, 0, len(rows))
	for _, r := range rows {
		items = append(items, authorization{Kind: r.ActionKind, Scope: r.Scope})
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": items, "available_scopes": scopes})
}

func (cp *ControlPlane) handleBotAuthorizationsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	var p struct {
		BotID string          `json:"bot_id"`
		Items []authorization `json:"authorizations"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	allowed, _, herr := cp.resolveBotAuthScopes(ctx, caller, p.BotID)
	if herr != nil {
		abortHTTPError(c, herr)
		return
	}
	if p.Items == nil {
		abortHTTPError(c, badRequestErr("authorizations must be an array"))
		return
	}
	for _, a := range p.Items {
		if !allowed[a] {
			abortHTTPError(c, badRequestErr("unavailable authorization scope"))
			return
		}
		delete(allowed, a)
	}
	if err := cp.saveAuthorizations(ctx, caller, p.BotID, p.Items); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": p.Items})
}

func (cp *ControlPlane) rememberApproval(ctx context.Context, p tenant.Principal, a agent.Action, scope string) (agent.RememberApproval, *httpError) {
	pv := a.PreviewView()
	if pv == nil || a.Tainted {
		return nil, domainHTTPError(tenant.ErrForbidden)
	}
	s, err := cp.authorizedSession(ctx, p, a.SessionID)
	if err != nil {
		return nil, domainHTTPError(err)
	}
	if cp.Bots == nil {
		return nil, domainHTTPError(tenant.ErrForbidden)
	}
	b, err := cp.Bots.GetBot(ctx, p, s.BotID)
	if err != nil {
		return nil, domainHTTPError(tenant.ErrForbidden)
	}
	rules := policy.Rules{RequireRules: b.RequireRules}
	switch pv.Kind {
	case "device_call":
		if scope != "" && scope != api.RememberDeviceRule {
			return nil, badRequestErr("expected device_rule")
		}
		op, ok := desktopOps[a.ToolName]
		if !ok || pv.DeviceRunnerID == "" || pv.DeviceRevision == "" {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		// Even an all-granted device may not remember mandatory approvals.
		d := &policy.Device{RunnerID: pv.DeviceRunnerID, Grant: policy.GrantAll}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Op: op, Device: d}, rules).Verdict != policy.VerdictAllow {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		rule := policy.DeviceRule(a.ToolName, a.Arguments)
		if rule == "" {
			return nil, badRequestErr("invalid device arguments")
		}
		return func(ctx context.Context, tx *gorm.DB) error {
			return devices.Remember(ctx, tx, p, d.RunnerID, pv.DeviceRevision, rule)
		}, nil
	case "mcp_call":
		if scope != "" && scope != api.RememberBotAuthorization {
			return nil, badRequestErr("expected bot_authorization")
		}
		var frozen struct {
			ConnectionID string `json:"connection_id"`
			BotID        string `json:"bot_id"`
		}
		if json.Unmarshal(a.Preview, &frozen) != nil || frozen.BotID != b.BotID {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		if cp.Apps == nil {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		_, routes := cp.Apps.ResolveBotMcpTools(ctx, p, b.BotID)
		rt, ok := routes[a.ToolName]
		if !ok || rt.ConnectionID != frozen.ConnectionID || rt.RemoteTool != pv.ToolName || rt.Mode != ecosystem.PermModeAsk {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Effect: protocol.EffectSandbox}, rules).Verdict != policy.VerdictAllow {
			return nil, domainHTTPError(tenant.ErrForbidden)
		}
		return func(ctx context.Context, tx *gorm.DB) error {
			return writeAuthorization(ctx, tx, p, b.BotID, mcpScope(rt))
		}, nil
	}
	return nil, badRequestErr("this action cannot be remembered")
}
