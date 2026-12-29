package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (cp *Server) handleBotAuthorizationsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	_, scopes, err := cp.ResolveBotAuthScopes(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		abortDomainError(c, auth.ErrForbidden)
		return
	}
	var rows []controldb.BotAuthorizationRecord
	if err := gdb.WithContext(ctx).
		Where("user_id = ? AND bot_id = ?", caller.UserID, botID).
		Order("action_kind ASC, scope ASC").
		Find(&rows).Error; err != nil {
		abortDomainError(c, err)
		return
	}
	items := make([]service.Authorization, 0, len(rows))
	for _, r := range rows {
		items = append(items, service.Authorization{Kind: r.ActionKind, Scope: r.Scope})
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": items, "available_scopes": scopes})
}

func (cp *Server) handleBotAuthorizationsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	var p struct {
		BotID string                  `json:"bot_id"`
		Items []service.Authorization `json:"authorizations"`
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
	allowed, _, err := cp.ResolveBotAuthScopes(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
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
	if err := cp.SaveAuthorizations(ctx, caller, p.BotID, p.Items); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorizations": p.Items})
}

func (cp *Server) rememberApproval(ctx context.Context, p auth.Principal, a agent.Action, scope string) (agent.RememberApproval, *httpError) {
	pv := a.PreviewView()
	if pv == nil || a.Tainted {
		return nil, domainHTTPError(auth.ErrForbidden)
	}
	s, err := cp.AuthorizedSession(ctx, p, a.SessionID)
	if err != nil {
		return nil, domainHTTPError(err)
	}
	if cp.Bots == nil {
		return nil, domainHTTPError(auth.ErrForbidden)
	}
	b, err := cp.Bots.GetBot(ctx, p, s.BotID)
	if err != nil {
		return nil, domainHTTPError(auth.ErrForbidden)
	}
	rules := policy.Rules{RequireRules: b.RequireRules}
	switch pv.Kind {
	case "device_call":
		if scope != "" && scope != api.RememberDeviceRule {
			return nil, badRequestErr("expected device_rule")
		}
		op, ok := service.DesktopOps[a.ToolName]
		if !ok || pv.DeviceRunnerID == "" || pv.DeviceRevision == "" {
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		// Even an all-granted device may not remember mandatory approvals.
		d := &policy.Device{RunnerID: pv.DeviceRunnerID, Grant: policy.GrantAll}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Op: op, Device: d}, rules).Verdict != policy.VerdictAllow {
			return nil, domainHTTPError(auth.ErrForbidden)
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
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		if cp.Apps == nil {
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		_, routes := cp.Apps.ResolveBotMcpTools(ctx, p, b.BotID)
		route, ok := routes[a.ToolName]
		if !ok {
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		// 别名工具可能合并了多个连接，按预览里冻结的连接找到实际调用的那个。
		var rt ecosystem.ResolvedMcpRoute
		for _, t := range route.Targets() {
			if t.ConnectionID == frozen.ConnectionID {
				rt, ok = t, true
				break
			}
			ok = false
		}
		// 必须确认的工具（插件声明或危险操作）永远不能"记住"。
		if !ok || rt.RemoteTool != pv.ToolName || rt.Mode != ecosystem.PermModeAsk || rt.AlwaysConfirm {
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		if policy.Decide(policy.Call{Name: a.ToolName, Args: a.Arguments, Effect: protocol.EffectSandbox}, rules).Verdict != policy.VerdictAllow {
			return nil, domainHTTPError(auth.ErrForbidden)
		}
		return func(ctx context.Context, tx *gorm.DB) error {
			return service.WriteAuthorization(ctx, tx, p, b.BotID, service.McpScope(rt))
		}, nil
	}
	return nil, badRequestErr("this action cannot be remembered")
}
