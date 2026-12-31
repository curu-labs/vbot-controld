package service

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RememberBadRequestError indicates a client-side invalid remember_scope or action payload.
type RememberBadRequestError struct {
	Msg string
}

func (e RememberBadRequestError) Error() string { return e.Msg }

// Authorization represents a remembered per-bot tool authorization scope.
type Authorization struct {
	Kind  string `json:"action_kind"`
	Scope string `json:"scope"`
}

// AvailableScope pairs an Authorization with its human-readable label.
type AvailableScope struct {
	Authorization
	Label string `json:"label"`
}

// McpScope uses the immutable connection id, never a user-editable server slug.
func McpScope(rt ecosystem.ResolvedMcpRoute) Authorization {
	return Authorization{Kind: "mcp_call", Scope: rt.ConnectionID + ":" + rt.RemoteTool}
}

func (cp *ControlPlane) botAuthorized(ctx context.Context, p auth.Principal, botID string, a Authorization) bool {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return false
	}
	var count int64
	err := gdb.WithContext(ctx).
		Model(&controldb.BotAuthorizationRecord{}).
		Where("user_id = ? AND bot_id = ? AND action_kind = ? AND scope = ?",
			p.UserID, botID, a.Kind, a.Scope).
		Limit(1).
		Count(&count).Error
	return err == nil && count > 0
}

// ListBotAuthorizations returns remembered authorizations and available scopes for a bot.
func (cp *ControlPlane) ListBotAuthorizations(ctx context.Context, caller auth.Principal, botID string) ([]Authorization, []AvailableScope, error) {
	_, scopes, err := cp.ResolveBotAuthScopes(ctx, caller, botID)
	if err != nil {
		return nil, nil, err
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return nil, nil, auth.ErrForbidden
	}
	var rows []controldb.BotAuthorizationRecord
	if err := gdb.WithContext(ctx).
		Where("user_id = ? AND bot_id = ?", caller.UserID, botID).
		Order("action_kind ASC, scope ASC").
		Find(&rows).Error; err != nil {
		return nil, nil, err
	}
	items := make([]Authorization, 0, len(rows))
	for _, r := range rows {
		items = append(items, Authorization{Kind: r.ActionKind, Scope: r.Scope})
	}
	return items, scopes, nil
}

func WriteAuthorization(ctx context.Context, tx *gorm.DB, p auth.Principal, botID string, a Authorization) error {
	connID, tool, ok := strings.Cut(a.Scope, ":")
	if !ok || tool == "" || a.Kind != "mcp_call" {
		return auth.ErrForbidden
	}
	var grant controldb.BotAppGrantRecord
	res := tx.WithContext(ctx).
		Model(&grant).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "tool_perms_json"}}}).
		Where("user_id = ? AND bot_id = ? AND connection_id = ? AND enabled = 1",
			p.UserID, botID, connID).
		UpdateColumn("enabled", gorm.Expr("enabled"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return auth.ErrForbidden
	}
	var current map[string]string
	if json.Unmarshal([]byte(grant.ToolPermsJSON), &current) != nil || current[tool] == ecosystem.PermModeDeny {
		return auth.ErrForbidden
	}
	rec := controldb.BotAuthorizationRecord{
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

func (cp *ControlPlane) SaveAuthorizations(ctx context.Context, p auth.Principal, id string, items []Authorization) error {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return auth.ErrForbidden
	}
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&controldb.BotRecord{}).
			Where("user_id = ? AND bot_id = ?", p.UserID, id).
			UpdateColumn("bot_id", gorm.Expr("bot_id"))
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return auth.ErrForbidden
		}
		if err := tx.Where("user_id = ? AND bot_id = ?", p.UserID, id).
			Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
			return err
		}
		for _, a := range items {
			if err := WriteAuthorization(ctx, tx, p, id, a); err != nil {
				return err
			}
		}
		return nil
	})
}

func (cp *ControlPlane) ResolveBotAuthScopes(ctx context.Context, caller auth.Principal, botID string) (map[Authorization]bool, []AvailableScope, error) {
	st := cp.Bots
	if st == nil || cp.Apps == nil {
		return nil, nil, auth.ErrForbidden
	}
	if _, err := st.GetBot(ctx, caller, botID); err != nil {
		return nil, nil, auth.ErrForbidden
	}
	_, routes := cp.Apps.ResolveBotMcpTools(ctx, caller, botID)
	allowed := map[Authorization]bool{}
	scopes := []AvailableScope{}
	for _, rt := range routes {
		if rt.Mode != ecosystem.PermModeAsk || rt.AlwaysConfirm || rt.PlatformShared {
			continue
		}
		a := McpScope(rt)
		allowed[a] = true
		scopes = append(scopes, AvailableScope{a, rt.ServerName + " / " + rt.RemoteTool})
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Scope < scopes[j].Scope })
	return allowed, scopes, nil
}

// BuildRememberApproval validates whether an approval action may be remembered permanently
// and returns the transactional persistence hook to execute alongside action approval.
func (cp *ControlPlane) BuildRememberApproval(ctx context.Context, p auth.Principal, a agent.Action, scope string) (agent.RememberApproval, error) {
	pv := a.PreviewView()
	if pv == nil || a.Tainted {
		return nil, auth.ErrForbidden
	}
	s, err := cp.AuthorizedSession(ctx, p, a.SessionID)
	if err != nil {
		return nil, err
	}
	if cp.Bots == nil {
		return nil, auth.ErrForbidden
	}
	b, err := cp.Bots.GetBot(ctx, p, s.BotID)
	if err != nil {
		return nil, auth.ErrForbidden
	}
	rules := policy.Rules{RequireRules: b.RequireRules}
	switch pv.Kind {
	case "device_call":
		if scope != "" && scope != api.RememberDeviceRule {
			return nil, RememberBadRequestError{Msg: "expected device_rule"}
		}
		op, ok := DesktopOps[a.ToolName]
		if !ok || pv.DeviceRunnerID == "" || pv.DeviceRevision == "" {
			return nil, auth.ErrForbidden
		}
		// Even an all-granted device may not remember mandatory approvals.
		d := &policy.Device{RunnerID: pv.DeviceRunnerID, Grant: policy.GrantAll}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Op: op, Device: d}, rules).Verdict != policy.VerdictAllow {
			return nil, auth.ErrForbidden
		}
		rule := policy.DeviceRule(a.ToolName, a.Arguments)
		if rule == "" {
			return nil, RememberBadRequestError{Msg: "invalid device arguments"}
		}
		return func(ctx context.Context, tx *gorm.DB) error {
			return devices.Remember(ctx, tx, p, d.RunnerID, pv.DeviceRevision, rule)
		}, nil

	case "mcp_call":
		if scope != "" && scope != api.RememberBotAuthorization {
			return nil, RememberBadRequestError{Msg: "expected bot_authorization"}
		}
		var frozen struct {
			ConnectionID string `json:"connection_id"`
			BotID        string `json:"bot_id"`
		}
		if json.Unmarshal(a.Preview, &frozen) != nil || frozen.BotID != b.BotID {
			return nil, auth.ErrForbidden
		}
		if cp.Apps == nil {
			return nil, auth.ErrForbidden
		}
		_, routes := cp.Apps.ResolveBotMcpTools(ctx, p, b.BotID)
		rt, ok := routes[a.ToolName]
		if !ok && a.ToolName == office.ToolMcpCallTool {
			for _, cand := range routes {
				if cand.ConnectionID == frozen.ConnectionID && cand.RemoteTool == pv.ToolName {
					rt = cand
					ok = true
					break
				}
			}
		}
		if !ok || rt.AlwaysConfirm || rt.PlatformShared || rt.ConnectionID != frozen.ConnectionID || rt.RemoteTool != pv.ToolName || rt.Mode != ecosystem.PermModeAsk {
			return nil, auth.ErrForbidden
		}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Effect: protocol.EffectSandbox}, rules).Verdict != policy.VerdictAllow ||
			(rt.ExposedName != a.ToolName && policy.Decide(policy.Call{Name: rt.ExposedName, Args: a.Arguments, Effect: protocol.EffectSandbox}, rules).Verdict != policy.VerdictAllow) {
			return nil, auth.ErrForbidden
		}
		return func(ctx context.Context, tx *gorm.DB) error {
			return WriteAuthorization(ctx, tx, p, b.BotID, McpScope(rt))
		}, nil
	}
	return nil, RememberBadRequestError{Msg: "this action cannot be remembered"}
}

// IsRememberBadRequest reports whether err is a client validation error from BuildRememberApproval.
func IsRememberBadRequest(err error) bool {
	var target RememberBadRequestError
	return errors.As(err, &target)
}
