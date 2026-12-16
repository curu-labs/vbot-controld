package controlhttp

import (
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/gin-gonic/gin"
)

var takeoverUnavailable = internalErr("desktop takeover unavailable")

func (cp *Server) handleTakeoverStatus(c *gin.Context) {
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

func (cp *Server) handleTakeoverAcquire(c *gin.Context) {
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
	cp.EmitEvent(ctx, b.SessionID, "", api.EventDesktopTaken, api.DesktopTakeover{BotID: b.BotID, ConnID: lease.ConnID})
	c.JSON(http.StatusOK, lease)
}

func (cp *Server) handleTakeoverTouch(c *gin.Context) {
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

func (cp *Server) handleTakeoverRelease(c *gin.Context) {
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
	cp.EmitEvent(ctx, b.SessionID, "", api.EventDesktopReleased, api.DesktopTakeover{BotID: b.BotID, ConnID: p.ConnID, Reason: "manual"})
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
