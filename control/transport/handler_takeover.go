package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/sandbox"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// reapIdleTakeovers ends desktop takeovers left idle and tells clients. The
// takeover action stays pending: only the user handing back completes it.
func (cp *ControlPlane) reapIdleTakeovers(ctx context.Context, now time.Time) {
	tk := cp.Takeovers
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

var takeoverUnavailable = internalErr("desktop takeover unavailable")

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

func (cp *ControlPlane) handleTakeoverStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if bots := cp.Bots; bots != nil {
		if _, err := bots.GetBot(ctx, caller, botID); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	tk := cp.Takeovers
	if tk == nil {
		abortHTTPError(c, takeoverUnavailable)
		return
	}
	c.JSON(http.StatusOK, tk.Status(ctx, botID, time.Now()))
}

func (cp *ControlPlane) handleTakeoverAcquire(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		BotID     string `json:"bot_id"`
		ConnID    string `json:"conn_id"`
		TargetURL string `json:"target_url"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id or conn_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" || p.ConnID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id or conn_id"))
		return
	}
	bots := cp.Bots
	tk := cp.Takeovers
	if bots == nil || tk == nil {
		abortHTTPError(c, takeoverUnavailable)
		return
	}
	b, err := bots.GetBot(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	lease, err := tk.Acquire(ctx, b.BotID, b.SessionID, p.ConnID, p.TargetURL, time.Now())
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.emitEvent(ctx, b.SessionID, "", api.EventDesktopTaken, api.DesktopTakeover{BotID: b.BotID, ConnID: lease.ConnID})
	c.JSON(http.StatusOK, lease)
}

func (cp *ControlPlane) handleTakeoverTouch(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		BotID  string `json:"bot_id"`
		ConnID string `json:"conn_id"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if bots := cp.Bots; bots != nil {
		if _, err := bots.GetBot(ctx, caller, p.BotID); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	tk := cp.Takeovers
	if tk == nil {
		abortHTTPError(c, takeoverUnavailable)
		return
	}
	lease, ok, err := tk.Touch(ctx, p.BotID, p.ConnID, time.Now())
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": ok, "lease_until_ms": lease.LeaseUntilMs})
}

func (cp *ControlPlane) handleTakeoverRelease(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p api.TakeoverReleaseParams
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id or conn_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" || p.ConnID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id or conn_id"))
		return
	}
	bots := cp.Bots
	tk := cp.Takeovers
	if bots == nil || tk == nil {
		abortHTTPError(c, takeoverUnavailable)
		return
	}
	b, err := bots.GetBot(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	released, err := tk.Release(ctx, b.BotID, p.ConnID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	resolved := []string{}
	if !released {
		c.JSON(http.StatusOK, gin.H{"released": false, "resolved_action_ids": resolved})
		return
	}
	cp.emitEvent(ctx, b.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: b.BotID, ConnID: p.ConnID, Reason: "manual"})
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
	c.JSON(http.StatusOK, gin.H{"released": released, "resolved_action_ids": resolved})
}
