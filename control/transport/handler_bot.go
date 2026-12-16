package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// StartScheduler runs the runtime tick (due inbox items, remote tasks, stale
// actions) and turns due routines into reminders.
func (cp *ControlPlane) StartScheduler(ctx context.Context, interval time.Duration) {
	if cp == nil || interval <= 0 || cp.Agent == nil {
		return
	}
	go cp.runMemoryJobs(ctx, min(interval, time.Second))
	go func() {
		cp.TickScheduler(ctx, time.Now())
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				cp.TickScheduler(ctx, now)
			}
		}
	}()
}

// TickScheduler delivers due routines (bot_schedules) as reminders and ticks
// the runtime. It returns the number of routines delivered.
func (cp *ControlPlane) TickScheduler(ctx context.Context, now time.Time) int {
	if cp.Agent == nil {
		return 0
	}
	fired := 0
	if st := cp.Bots; st != nil {
		fired = st.DispatchDue(ctx, now, func(tctx context.Context, sessionID, _, name, prompt string) error {
			sum := sha256.Sum256([]byte(name + "\x00" + prompt))
			_, err := cp.Agent.Deliver(tctx, agent.InboxItem{
				SessionID: sessionID,
				Kind:      agent.KindReminder,
				Text:      fmt.Sprintf("定时任务「%s」到点了：\n%s\n（若任务要求仅在有变化时汇报，无变化则不必 send；否则请按指令执行并回复。）", name, prompt),
				DedupeKey: fmt.Sprintf("routine:%s:%s:%d", sessionID, hex.EncodeToString(sum[:6]), now.Unix()/60),
			})
			return err
		})
	}
	cp.Agent.Tick(ctx, now)
	cp.dispatchDelayedFeishuPushes(ctx, now)
	cp.reapIdleTakeovers(ctx, now)
	return fired
}

// A managed employee always uses its owner's persistent machine. Without a
// pool, an operator may supply an already registered cloud VM explicitly.
func (cp *ControlPlane) resolveDefaultBotRunner(ctx context.Context, caller tenant.Principal, requested string) (string, error) {
	id := strings.TrimSpace(requested)
	auto := id == "" || id == "auto:machine" || id == "auto:vm"
	if cp.Sandboxes != nil {
		cp.bindSandboxStore()
		if !auto && id != providersvc.UserMachineID(caller) {
			return "", fmt.Errorf("%w: 仅可使用用户的持久云电脑", tenant.ErrForbidden)
		}
		inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
		if err != nil {
			return "", fmt.Errorf("云电脑暂不可用，请稍后重试: %w", err)
		}
		id = inst.SandboxID
	} else if auto {
		id = providersvc.UserMachineID(caller)
		if _, online := cp.Runners.RunnerInfo(ctx, id); !online {
			return id, nil
		}
	}
	if err := cp.checkCloudRunner(ctx, caller, id); err != nil {
		return "", err
	}
	return id, nil
}

func (cp *ControlPlane) checkCloudRunner(ctx context.Context, caller tenant.Principal, id string) error {
	if err := cp.authorizeRunner(ctx, caller, id); err != nil {
		return err
	}
	info, online := cp.Runners.RunnerInfo(ctx, id)
	if online && !info.IsCloud() {
		return fmt.Errorf("%w: 本机设备不能作为员工主电脑", tenant.ErrForbidden)
	}
	if cp.Sandboxes != nil {
		if id != providersvc.UserMachineID(caller) {
			return fmt.Errorf("%w: 员工需绑定用户的持久云电脑", tenant.ErrForbidden)
		}
		return nil
	}
	if !online {
		return fmt.Errorf("%w: 无法确认云电脑身份，请检查云电脑连接", tenant.ErrForbidden)
	}
	return nil
}

func (cp *ControlPlane) createBotWithPrimarySession(ctx context.Context, caller tenant.Principal, in bot.CreateBotInput) (bot.Bot, error) {
	st := cp.Bots
	if st == nil {
		return bot.Bot{}, bot.ErrBotNotFound
	}
	runnerID, err := cp.resolveDefaultBotRunner(ctx, caller, in.RunnerID)
	if err != nil {
		return bot.Bot{}, err
	}
	in.RunnerID = runnerID

	sessions := cp.Agent.Store()
	meta, err := sessions.CreateSession(ctx, agent.Session{
		OrgID:    caller.OrgID,
		UserID:   caller.UserID,
		RunnerID: runnerID,
	})
	if err != nil {
		return bot.Bot{}, err
	}
	created, err := st.CreateBot(ctx, caller, meta.SessionID, in)
	if err != nil {
		_ = sessions.DeleteSession(ctx, meta.SessionID)
		return bot.Bot{}, err
	}
	_ = sessions.SetBot(ctx, meta.SessionID, created.BotID)
	created.TurnStatus = meta.Status
	return created, nil
}

func (cp *ControlPlane) handleBotTemplates(c *gin.Context) {
	ctx, _ := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"templates": []bot.BotTemplate{}})
		return
	}
	tpls, err := st.ListOfficialTemplates(ctx)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"templates": tpls})
}

func (cp *ControlPlane) handleBotList(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"bots": []bot.Bot{}})
		return
	}
	autoBootstrap := queryBool(c, "auto_bootstrap")
	list, err := st.ListBots(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if len(list) == 0 && autoBootstrap {
		bootIn := bot.CreateBotInput{
			TemplateID: "chief-assistant",
			IsPrimary:  true,
		}
		if _, ok := st.ResolveTemplate(ctx, "chief-assistant"); !ok {
			bootIn.TemplateID = ""
			bootIn.Name = "首席助理"
			bootIn.Avatar = "👑"
			bootIn.Role = "chief"
			bootIn.FirstSkill = "assistant-getting-started"
		}
		seeded, serr := cp.createBotWithPrimarySession(ctx, caller, bootIn)
		if serr != nil {
			abortDomainError(c, serr)
			return
		}
		_, _, _ = cp.startBotOnboarding(ctx, caller, &seeded, true, false)
		list = []bot.Bot{seeded}
	}

	sessions := cp.Agent.Store()
	for i := range list {
		sid := list[i].SessionID
		meta, merr := sessions.GetSession(ctx, sid)
		if merr != nil {
			continue
		}
		list[i].TurnStatus = meta.Status
		list[i].ActiveTurnID = meta.ActiveRunID
		if acts, _ := sessions.PendingActions(ctx, sid); len(acts) > 0 {
			list[i].HasPending = true
		}
		if msgs, _ := sessions.ListMessages(ctx, sid, agent.SenderUser, "", 0, 1); len(msgs) > 0 {
			list[i].Preview = protocol.ShortLine(msgs[0].Text, 80)
		}
		list[i].HasUnread = list[i].LastFinishedSeq > 0 && list[i].LastFinishedSeq > list[i].LastQuietSeq
	}
	c.JSON(http.StatusOK, gin.H{"bots": list})
}

func (cp *ControlPlane) handleBotCreate(c *gin.Context) {
	ctx, caller := requestContext(c)
	var body struct {
		bot.CreateBotInput
		Model string `json:"model"`
	}
	if err := bindJSON(c, &body); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if herr := rejectBotModel(body.Model); herr != nil {
		abortHTTPError(c, herr)
		return
	}
	created, err := cp.createBotWithPrimarySession(ctx, caller, body.CreateBotInput)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	_, _, _ = cp.startBotOnboarding(ctx, caller, &created, true, false)
	c.JSON(http.StatusOK, created)
}

func (cp *ControlPlane) handleBotOnboardingStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		BotID string `json:"bot_id"`
		Skill string `json:"skill"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if strings.TrimSpace(p.BotID) == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	target, err := st.GetBot(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	candidateSkill := strings.TrimSpace(p.Skill)
	if candidateSkill == "" && strings.TrimSpace(target.FirstSkill) == "" {
		candidateSkill = defaultOnboardingSkillForRole(target.Role)
	}
	if candidateSkill != "" {
		if savedName, _ := st.SetFirstSkill(ctx, caller, target.BotID, candidateSkill); savedName != "" {
			target.FirstSkill = savedName
		}
	}
	started, turnID, err := cp.startBotOnboarding(ctx, caller, &target, true, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"started": started,
		"turn_id": turnID,
		"bot":     target,
	})
}

func (cp *ControlPlane) handleBotUpdate(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var body struct {
		bot.UpdateBotInput
		Model string `json:"model"`
	}
	if err := bindJSON(c, &body); err != nil {
		abortHTTPError(c, badRequestErr("invalid bot.update"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		body.BotID = botID
	}
	if body.BotID == "" {
		abortHTTPError(c, badRequestErr("invalid bot.update"))
		return
	}
	if herr := rejectBotModel(body.Model); herr != nil {
		abortHTTPError(c, herr)
		return
	}
	in := body.UpdateBotInput
	if in.RunnerID != nil {
		current, err := st.GetBot(ctx, caller, in.BotID)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		if *in.RunnerID != current.RunnerID || current.RunnerID == "" {
			abortDomainError(c, fmt.Errorf("%w: 员工主电脑不可切换", tenant.ErrForbidden))
			return
		}
		if err := cp.checkCloudRunner(ctx, caller, current.RunnerID); err != nil {
			abortDomainError(c, err)
			return
		}
		in.RunnerID = nil
	}
	updated, err := st.UpdateBot(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (cp *ControlPlane) handleBotDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	force := queryBool(c, "force")
	cur, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if meta, merr := cp.authorizedSession(ctx, caller, cur.SessionID); merr == nil {
		busy := meta.Status != agent.SessionIdle
		if busy && !force {
			abortHTTPError(c, conflictErr("bot is currently working; confirm force=true to abort and delete"))
			return
		}
		if busy {
			cp.Agent.Cancel(ctx, cur.SessionID)
		}
	}
	sessID, err := st.DeleteBot(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	_ = cp.Agent.Store().DeleteSession(ctx, sessID)
	c.JSON(http.StatusOK, gin.H{"deleted": true, "session_id": sessID})
}

func (cp *ControlPlane) handleUserFactsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	facts, err := cp.Bots.ListUserFacts(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"facts": facts})
}

func (cp *ControlPlane) handleUserFactsSet(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Key) == "" {
		abortHTTPError(c, badRequestErr("invalid user.facts.set"))
		return
	}
	if err := cp.Bots.SetUserFact(ctx, caller, p.Key, p.Value); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *ControlPlane) handleBotSchedulesList(c *gin.Context) {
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

func (cp *ControlPlane) handleBotSchedulesSave(c *gin.Context) {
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

func (cp *ControlPlane) handleBotSchedulesDelete(c *gin.Context) {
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

func (cp *ControlPlane) handleBotSchedulesRunNow(c *gin.Context) {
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

func (cp *ControlPlane) handleBotDeliverablesList(c *gin.Context) {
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

func (cp *ControlPlane) handleBotDeliverablesDelete(c *gin.Context) {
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

func (cp *ControlPlane) handleBotUsageGet(c *gin.Context) {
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

func (cp *ControlPlane) handleBotUsageSetLimit(c *gin.Context) {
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

func (cp *ControlPlane) handleBotSpecExport(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	includeMemories := queryBool(c, "include_memories")
	includeChats := queryBool(c, "include_chats")
	var messageIDs []string
	if rawIDs := strings.TrimSpace(c.Query("message_ids")); rawIDs != "" {
		messageIDs = strings.Split(rawIDs, ",")
	}
	spec, err := st.ExportBotSpec(ctx, caller, botID, includeMemories)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if includeChats || len(messageIDs) > 0 {
		if chats, cerr := cp.collectRedactedBotChats(ctx, caller, botID, messageIDs); cerr == nil && len(chats) > 0 {
			spec.Chats = bot.CleanSharedChats(chats)
		}
	}
	rawBytes, _ := json.MarshalIndent(spec, "", "  ")
	c.JSON(http.StatusOK, gin.H{"spec": spec, "raw_json": string(rawBytes)})
}

func (cp *ControlPlane) handleBotSpecImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		RawJSON      string `json:"raw_json"`
		RunnerID     string `json:"runner_id"`
		IncludeChats *bool  `json:"include_chats"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.RawJSON) == "" {
		abortHTTPError(c, badRequestErr("raw_json is required"))
		return
	}
	pkg, err := bot.ParseBotSpecPackage([]byte(p.RawJSON))
	if err != nil {
		abortDomainError(c, err)
		return
	}
	includeChats := p.IncludeChats == nil || *p.IncludeChats
	created, err := cp.importBotPackage(ctx, caller, pkg, p.RunnerID, includeChats)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, created)
}

func (cp *ControlPlane) handlePendingList(c *gin.Context) {
	ctx, caller := requestContext(c)
	items := []api.PendingActionItem{}
	botBySession := make(map[string]bot.Bot)
	if st := cp.Bots; st != nil {
		if bots, err := st.ListBots(ctx, caller); err == nil {
			for _, b := range bots {
				botBySession[b.SessionID] = b
			}
		}
	}
	if cp.Agent != nil {
		acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		for _, a := range acts {
			item := api.PendingActionItem{PendingActionView: a.View()}
			if b, ok := botBySession[a.SessionID]; ok {
				item.BotID, item.BotName, item.BotAvatar = b.BotID, b.Name, b.Avatar
			}
			items = append(items, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (cp *ControlPlane) handleMachineStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	machineID := providersvc.UserMachineID(caller)
	var machine *providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		for _, inst := range cp.Sandboxes.ListForUser(caller) {
			if inst.SandboxID == machineID || inst.Persistent {
				copyInst := inst
				machine = &copyInst
				break
			}
		}
	}
	var localRunners any = []any{}
	if cp.Runners != nil {
		localRunners = cp.Runners.ListRunners(ctx, caller)
	}
	c.JSON(http.StatusOK, gin.H{
		"machine_id":    machineID,
		"pool_enabled":  cp.Sandboxes != nil,
		"machine":       machine,
		"local_runners": localRunners,
	})
}

func (cp *ControlPlane) handleMachineWake(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("cloud machine pool is not enabled on this server"))
		return
	}
	inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, inst)
}
