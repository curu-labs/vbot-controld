package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/sandbox"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

// ensureTakeoverCoordinator returns the desktop takeover leases, kept in the
// runtime's database; nil without a runtime.
func (cp *ControlPlane) ensureTakeoverCoordinator() *devices.Coordinator {
	cp.subsysMu.Lock()
	defer cp.subsysMu.Unlock()
	if cp.Takeovers == nil && cp.Agent != nil {
		gdb, ok := cp.gormDatabase()
		if !ok {
			return nil
		}
		c, err := devices.NewCoordinator(gdb, devices.DefaultIdleTimeout)
		if err != nil {
			log.Printf("[controld] desktop takeovers: %v", err)
			return nil
		}
		cp.Takeovers = c
	}
	return cp.Takeovers
}

// reapIdleTakeovers ends desktop takeovers left idle and tells clients. The
// takeover action stays pending: only the user handing back completes it.
func (cp *ControlPlane) reapIdleTakeovers(ctx context.Context, now time.Time) {
	tk := cp.ensureTakeoverCoordinator()
	if tk == nil {
		return
	}
	idle, err := tk.ReapIdle(ctx, now)
	if err != nil {
		log.Printf("[controld] reap idle takeovers: %v", err)
	}
	for _, l := range idle {
		if l.SessionID != "" {
			cp.emitEvent(ctx, l.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: l.BotID, ConnID: l.ConnID, Reason: "idle"})
		}
	}
}

// takeoverUnavailable is the error when no lease store exists.
var takeoverUnavailable = &protocol.RpcError{Code: protocol.CodeInternalError, Message: "desktop takeover unavailable"}

func (cp *ControlPlane) executeBrowserToolOnRunner(
	ctx context.Context,
	sessionID, botID, runnerID, op string,
	rawArgs json.RawMessage,
) (string, error) {
	if cp.BrowserExecutor != nil {
		return cp.BrowserExecutor(ctx, runnerID, op, rawArgs)
	}
	exec := cp.resolveRunnerExecutor()
	if exec == nil || runnerID == "" {
		return "", errors.New("browser tools require an active persistent Cloud Machine runner")
	}
	var parsed sandbox.ActionArgs
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &parsed)
	}
	reqBytes, _ := json.Marshal(map[string]any{
		"bot_id": botID,
		"op":     op,
		"args":   parsed,
	})
	escapedJSON := strings.ReplaceAll(string(reqBytes), "'", `'\''`)
	curlCmd := fmt.Sprintf("curl -sS -X POST http://127.0.0.1:9330/v1/browser/do -H 'Content-Type: application/json' -d '%s'", escapedJSON)
	bashArgs, _ := json.Marshal(map[string]any{"command": curlCmd})
	res, err := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ExecutionID: "brw_" + uuid.NewString()[:8],
		SessionID:   sessionID,
		ToolName:    "Bash",
		Arguments:   bashArgs,
		TimeoutMs:   30_000,
	}, nil)
	if err != nil {
		return "", err
	}
	if res.Status != protocol.ToolStatusOk {
		return "", fmt.Errorf("sandboxd invocation failed: %s", strings.TrimSpace(res.Output))
	}
	var bRes sandbox.ActionResult
	if json.Unmarshal([]byte(res.Output), &bRes) == nil && bRes.Snapshot != "" {
		return bRes.Snapshot, nil
	}
	return res.Output, nil
}

func (cp *ControlPlane) handleTakeoverRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	switch method {
	case "takeover.status":
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if bots := cp.ensureBotStore(); bots != nil {
			if _, err := bots.GetBot(ctx, caller, p.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		tk := cp.ensureTakeoverCoordinator()
		if tk == nil {
			return nil, takeoverUnavailable, true
		}
		return tk.Status(ctx, p.BotID, time.Now()), nil, true

	case "takeover.acquire":
		var p struct {
			BotID     string `json:"bot_id"`
			ConnID    string `json:"conn_id"`
			TargetURL string `json:"target_url"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.ConnID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id or conn_id"}, true
		}
		bots := cp.ensureBotStore()
		tk := cp.ensureTakeoverCoordinator()
		if bots == nil || tk == nil {
			return nil, takeoverUnavailable, true
		}
		b, err := bots.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		lease, err := tk.Acquire(ctx, b.BotID, b.SessionID, p.ConnID, p.TargetURL, time.Now())
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.emitEvent(ctx, b.SessionID, "", api.EventDesktopTaken, api.DesktopTakeover{BotID: b.BotID, ConnID: lease.ConnID})
		return lease, nil, true

	case "takeover.touch":
		var p struct {
			BotID  string `json:"bot_id"`
			ConnID string `json:"conn_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if bots := cp.ensureBotStore(); bots != nil {
			if _, err := bots.GetBot(ctx, caller, p.BotID); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		tk := cp.ensureTakeoverCoordinator()
		if tk == nil {
			return nil, takeoverUnavailable, true
		}
		lease, ok, err := tk.Touch(ctx, p.BotID, p.ConnID, time.Now())
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"ok": ok, "lease_until_ms": lease.LeaseUntilMs}, nil, true

	case "takeover.release":
		var p api.TakeoverReleaseParams
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.ConnID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id or conn_id"}, true
		}
		bots := cp.ensureBotStore()
		tk := cp.ensureTakeoverCoordinator()
		if bots == nil || tk == nil {
			return nil, takeoverUnavailable, true
		}
		b, err := bots.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		released, err := tk.Release(ctx, b.BotID, p.ConnID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		resolved := []string{}
		if !released {
			// Not this window's lease (or none): nothing is handed back.
			return map[string]any{"released": false, "resolved_action_ids": resolved}, nil, true
		}
		cp.emitEvent(ctx, b.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: b.BotID, ConnID: p.ConnID, Reason: "manual"})
		// Handing the desktop back is the only way a takeover action completes.
		if cp.Agent != nil {
			if pending, perr := cp.Agent.Store().PendingActions(ctx, b.SessionID); perr == nil {
				for _, a := range pending {
					if a.Kind != agent.ActionTakeover {
						continue
					}
					if cp.respondAction(ctx, a.ActionID, agent.Decision{Allow: true, Via: api.ViaDesktop, Feedback: p.Note}) == nil {
						resolved = append(resolved, a.ActionID)
					}
				}
			}
		}
		return map[string]any{"released": released, "resolved_action_ids": resolved}, nil, true
	}
	return nil, nil, false
}
