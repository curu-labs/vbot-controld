package controlhttp

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleBotSchedulesList(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	scheds, err := cp.Bots.ListSchedules(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	reminders := []api.ReminderView{}
	if b, err := cp.Bots.GetBot(ctx, caller, botID); err == nil && b.SessionID != "" && cp.Agent != nil {
		if items, err := cp.Agent.Store().PendingInbox(ctx, b.SessionID); err == nil {
			now := time.Now().UnixMilli()
			for _, it := range items {
				if it.Kind == agent.KindReminder && it.DeliverAtMs > now {
					reminders = append(reminders, it.ReminderView())
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"schedules": scheds, "reminders": reminders})
}

func (cp *Server) handleBotSchedulesSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	var in bot.SaveScheduleInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr("invalid bot.schedules.save"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		in.BotID = botID
	}
	if in.BotID == "" {
		abortHTTPError(c, badRequestErr("invalid bot.schedules.save"))
		return
	}
	sc, err := cp.Bots.SaveSchedule(ctx, caller, in, time.Now())
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sc)
}

func (cp *Server) handleBotSchedulesDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	botID := strings.TrimSpace(c.Param("botID"))
	scheduleID := strings.TrimSpace(c.Param("scheduleID"))
	if botID == "" || scheduleID == "" {
		abortHTTPError(c, badRequestErr("invalid bot.schedules.delete"))
		return
	}
	if err := cp.Bots.DeleteSchedule(ctx, caller, botID, scheduleID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleBotSchedulesRunNow(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	scheduleID := strings.TrimSpace(c.Param("scheduleID"))
	if botID == "" || scheduleID == "" {
		abortHTTPError(c, badRequestErr("bot_id and schedule_id are required"))
		return
	}
	b, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	sc, err := st.GetSchedule(ctx, caller, botID, scheduleID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	it, err := cp.Agent.Deliver(ctx, agent.InboxItem{
		SessionID: b.SessionID,
		Kind:      agent.KindReminder,
		Text:      fmt.Sprintf("例行任务「%s」试跑（用户手动触发）：\n%s", sc.Name, sc.Prompt),
	})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"turn_id": "", "queued": true, "message_id": it.ID, "session_id": b.SessionID})
}

func (cp *Server) handleBotDeliverablesList(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"deliverables": []bot.Deliverable{}})
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	list, err := st.ListDeliverables(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deliverables": list})
}

func (cp *Server) handleBotDeliverablesDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		botID = strings.TrimSpace(c.Query("bot_id"))
	}
	deliverableID := strings.TrimSpace(c.Param("id"))
	if botID == "" || deliverableID == "" {
		abortHTTPError(c, badRequestErr("bot_id and deliverable_id are required"))
		return
	}
	if err := st.DeleteDeliverable(ctx, caller, botID, deliverableID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleBotUsageGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, bot.BotUsageSummary{})
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	sum, err := st.GetBotUsageSummary(ctx, caller, botID, time.Now())
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sum)
}

func (cp *Server) handleBotUsageSetLimit(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		BotID           string `json:"bot_id"`
		DailyTokenLimit int64  `json:"daily_token_limit"`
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
	if err := st.SetDailyTokenLimit(ctx, caller, p.BotID, p.DailyTokenLimit); err != nil {
		abortDomainError(c, err)
		return
	}
	sum, err := st.GetBotUsageSummary(ctx, caller, p.BotID, time.Now())
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sum)
}
