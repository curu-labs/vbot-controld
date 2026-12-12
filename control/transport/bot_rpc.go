package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ensureBotStore() *bot.SQLStore {
	cp.botsMu.Lock()
	if cp.Bots != nil {
		st := cp.Bots
		cp.botsMu.Unlock()
		return st
	}
	cp.botsMu.Unlock()

	db, pg, ok := cp.sqlDatabase()
	if !ok {
		return nil
	}
	st, err := bot.NewSQLStore(db, pg)
	if err != nil {
		return nil
	}

	cp.botsMu.Lock()
	if cp.Bots == nil {
		cp.Bots = st
		if cp.Sandboxes != nil && cp.Agent != nil {
			cp.Sandboxes.SetActivityGuard(cp.Agent.Store().HasRunningTaskOnRunner)
		}
	} else {
		st = cp.Bots
	}
	cp.botsMu.Unlock()
	return st
}

// StartScheduler runs the runtime tick (due inbox items, remote tasks, stale
// actions) and turns due routines into reminders.
func (cp *ControlPlane) StartScheduler(ctx context.Context, interval time.Duration) {
	if cp == nil || interval <= 0 || cp.Agent == nil {
		return
	}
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
	if st := cp.ensureBotStore(); st != nil {
		fired = st.DispatchDue(ctx, now, func(tctx context.Context, sessionID, _, name, prompt string) error {
			_, err := cp.Agent.Deliver(tctx, agent.InboxItem{
				SessionID: sessionID,
				Kind:      agent.KindReminder,
				Text:      fmt.Sprintf("例行任务「%s」到点了：\n%s\n（没有需要汇报的变化就不必 send。）", name, prompt),
				DedupeKey: fmt.Sprintf("routine:%s:%d", sessionID, now.Unix()/60),
			})
			return err
		})
	}
	cp.Agent.Tick(ctx, now)
	cp.reapIdleTakeovers(ctx, now)
	return fired
}

// --- Client RPC handlers (`bot.*`, `user.facts.*`, `pending.list`, `machine.*`) ---

// A managed employee always uses its owner's persistent machine. Without a
// pool, an operator may supply an already registered cloud VM explicitly.
func (cp *ControlPlane) resolveDefaultBotRunner(ctx context.Context, caller tenant.Principal, requested string) (string, error) {
	id := strings.TrimSpace(requested)
	auto := id == "" || id == "auto:machine" || id == "auto:vm"
	if cp.Sandboxes != nil {
		cp.bindSandboxStore()
		if !auto && id != sandboxprovider.UserMachineID(caller) {
			return "", fmt.Errorf("%w: 仅可使用用户的持久云电脑", tenant.ErrForbidden)
		}
		inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
		if err != nil {
			return "", fmt.Errorf("云电脑暂不可用，请稍后重试: %w", err)
		}
		id = inst.SandboxID
	} else if auto {
		// A separately provisioned VM can connect later. Retain the stable
		// target so the first message waits in the inbox while it is offline.
		id = sandboxprovider.UserMachineID(caller)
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
		if id != sandboxprovider.UserMachineID(caller) {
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
	st := cp.ensureBotStore()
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
		Model:    in.Model,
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

func (cp *ControlPlane) handleBotRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	st := cp.ensureBotStore()
	switch method {
	case "bot.templates":
		if st == nil {
			return map[string]any{"templates": []bot.BotTemplate{}}, nil, true
		}
		tpls, err := st.ListOfficialTemplates(ctx)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"templates": tpls}, nil, true

	case "bot.list":
		if st == nil {
			return map[string]any{"bots": []bot.Bot{}}, nil, true
		}
		var p struct {
			AutoBootstrap bool `json:"auto_bootstrap"`
		}
		if len(params) > 0 {
			_ = json.Unmarshal(params, &p)
		}
		list, err := st.ListBots(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if len(list) == 0 && p.AutoBootstrap {
			bootIn := bot.CreateBotInput{
				TemplateID: "chief-assistant",
				IsPrimary:  true,
			}
			if _, ok := st.ResolveTemplate(ctx, "chief-assistant"); !ok {
				// Graceful minimal primary assistant fallback (`bot-lite` `bootstrap.go` parity) when no Hub directory is configured.
				bootIn.TemplateID = ""
				bootIn.Name = "首席助理"
				bootIn.Avatar = "👑"
				bootIn.Role = "chief"
				bootIn.FirstSkill = "assistant-getting-started"
			}
			seeded, serr := cp.createBotWithPrimarySession(ctx, caller, bootIn)
			if serr != nil {
				return nil, mapDomainError(serr), true
			}
			_, _, _ = cp.startBotOnboarding(ctx, caller, &seeded, true, false)
			list = []bot.Bot{seeded}
		}

		// Live loop state, the last message to the user, and pending actions.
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
		return map[string]any{"bots": list}, nil, true

	case "bot.create":
		var in bot.CreateBotInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		model, rpcErr := cp.platformModel(ctx, caller, in.Model)
		if rpcErr != nil {
			return nil, rpcErr, true
		}
		in.Model = model
		created, err := cp.createBotWithPrimarySession(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		_, _, _ = cp.startBotOnboarding(ctx, caller, &created, true, false)
		return created, nil, true

	case "bot.onboarding.start":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID string `json:"bot_id"`
			Skill string `json:"skill"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.BotID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		target, err := st.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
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
			return nil, mapDomainError(err), true
		}
		return map[string]any{
			"started": started,
			"turn_id": turnID,
			"bot":     target,
		}, nil, true

	case "bot.update":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var in bot.UpdateBotInput
		if err := json.Unmarshal(params, &in); err != nil || in.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.update"}, true
		}
		if in.Model != nil {
			model, rpcErr := cp.platformModel(ctx, caller, *in.Model)
			if rpcErr != nil {
				return nil, rpcErr, true
			}
			in.Model = &model
		}
		if in.RunnerID != nil {
			current, err := st.GetBot(ctx, caller, in.BotID)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			if *in.RunnerID != current.RunnerID || current.RunnerID == "" {
				return nil, mapDomainError(fmt.Errorf("%w: 员工主电脑不可切换", tenant.ErrForbidden)), true
			}
			if err := cp.checkCloudRunner(ctx, caller, current.RunnerID); err != nil {
				return nil, mapDomainError(err), true
			}
			in.RunnerID = nil
		}
		updated, err := st.UpdateBot(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if in.Model != nil {
			_ = cp.Agent.Store().SetModel(ctx, updated.SessionID, strings.TrimSpace(*in.Model))
		}
		return updated, nil, true

	case "bot.delete":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID string `json:"bot_id"`
			Force bool   `json:"force"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		cur, err := st.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if meta, merr := cp.authorizedSession(ctx, caller, cur.SessionID); merr == nil {
			busy := meta.Status != agent.SessionIdle
			if busy && !p.Force {
				return nil, &protocol.RpcError{Code: -32009, Message: "bot is currently working; confirm force=true to abort and delete"}, true
			}
			if busy {
				cp.Agent.Cancel(ctx, cur.SessionID)
			}
		}
		sessID, err := st.DeleteBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		_ = cp.Agent.Store().DeleteSession(ctx, sessID)
		return map[string]any{"deleted": true, "session_id": sessID}, nil, true

	case "bot.memories.list":
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		mems, err := st.ListBotMemories(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"memories": mems}, nil, true

	case "bot.memories.save":
		var p struct {
			BotID   string `json:"bot_id"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.memories.save"}, true
		}
		mem, err := st.SaveBotMemory(ctx, caller, p.BotID, p.Content)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return mem, nil, true

	case "bot.memories.delete":
		var p struct {
			BotID    string `json:"bot_id"`
			MemoryID string `json:"memory_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.MemoryID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.memories.delete"}, true
		}
		if err := st.DeleteBotMemory(ctx, caller, p.BotID, p.MemoryID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "user.facts.list":
		facts, err := st.ListUserFacts(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"facts": facts}, nil, true

	case "user.facts.set":
		var p struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.Key) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid user.facts.set"}, true
		}
		if err := st.SetUserFact(ctx, caller, p.Key, p.Value); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"ok": true}, nil, true

	case "bot.schedules.list":
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		scheds, err := st.ListSchedules(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		reminders := []api.ReminderView{}
		if b, err := st.GetBot(ctx, caller, p.BotID); err == nil && b.SessionID != "" && cp.Agent != nil {
			if items, err := cp.Agent.Store().PendingInbox(ctx, b.SessionID); err == nil {
				now := time.Now().UnixMilli()
				for _, it := range items {
					if it.Kind == agent.KindReminder && it.DeliverAtMs > now {
						reminders = append(reminders, it.ReminderView())
					}
				}
			}
		}
		return map[string]any{"schedules": scheds, "reminders": reminders}, nil, true

	case "bot.schedules.save":
		var in bot.SaveScheduleInput
		if err := json.Unmarshal(params, &in); err != nil || in.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.schedules.save"}, true
		}
		sc, err := st.SaveSchedule(ctx, caller, in, time.Now())
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sc, nil, true

	case "bot.schedules.delete":
		var p struct {
			BotID      string `json:"bot_id"`
			ScheduleID string `json:"schedule_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.ScheduleID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.schedules.delete"}, true
		}
		if err := st.DeleteSchedule(ctx, caller, p.BotID, p.ScheduleID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "bot.schedules.run_now":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID      string `json:"bot_id"`
			ScheduleID string `json:"schedule_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.ScheduleID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "bot_id and schedule_id are required"}, true
		}
		b, err := st.GetBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		sc, err := st.GetSchedule(ctx, caller, p.BotID, p.ScheduleID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		it, err := cp.Agent.Deliver(ctx, agent.InboxItem{
			SessionID: b.SessionID,
			Kind:      agent.KindReminder,
			Text:      fmt.Sprintf("例行任务「%s」试跑（用户手动触发）：\n%s", sc.Name, sc.Prompt),
		})
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"turn_id": "", "queued": true, "message_id": it.ID, "session_id": b.SessionID}, nil, true

	case "bot.deliverables.list":
		if st == nil {
			return map[string]any{"deliverables": []bot.Deliverable{}}, nil, true
		}
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		list, err := st.ListDeliverables(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deliverables": list}, nil, true

	case "bot.deliverables.delete":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID         string `json:"bot_id"`
			DeliverableID string `json:"deliverable_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.DeliverableID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "bot_id and deliverable_id are required"}, true
		}
		if err := st.DeleteDeliverable(ctx, caller, p.BotID, p.DeliverableID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"deleted": true}, nil, true

	case "bot.usage.get":
		if st == nil {
			return bot.BotUsageSummary{}, nil, true
		}
		var p struct {
			BotID string `json:"bot_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		sum, err := st.GetBotUsageSummary(ctx, caller, p.BotID, time.Now())
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sum, nil, true

	case "bot.usage.set_limit":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID           string `json:"bot_id"`
			DailyTokenLimit int64  `json:"daily_token_limit"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		if err := st.SetDailyTokenLimit(ctx, caller, p.BotID, p.DailyTokenLimit); err != nil {
			return nil, mapDomainError(err), true
		}
		sum, err := st.GetBotUsageSummary(ctx, caller, p.BotID, time.Now())
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return sum, nil, true

	case "bot.spec.export":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			BotID           string   `json:"bot_id"`
			IncludeMemories bool     `json:"include_memories"`
			IncludeChats    bool     `json:"include_chats"`
			MessageIDs      []string `json:"message_ids"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "missing bot_id"}, true
		}
		spec, err := st.ExportBotSpec(ctx, caller, p.BotID, p.IncludeMemories)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if p.IncludeChats || len(p.MessageIDs) > 0 {
			if chats, cerr := cp.collectRedactedBotChats(ctx, caller, p.BotID, p.MessageIDs); cerr == nil && len(chats) > 0 {
				spec.Chats = bot.CleanSharedChats(chats)
			}
		}
		rawBytes, _ := json.MarshalIndent(spec, "", "  ")
		return map[string]any{"spec": spec, "raw_json": string(rawBytes)}, nil, true

	case "bot.spec.import":
		if st == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			RawJSON      string `json:"raw_json"`
			Model        string `json:"model"`
			RunnerID     string `json:"runner_id"`
			IncludeChats *bool  `json:"include_chats"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.RawJSON) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "raw_json is required"}, true
		}
		pkg, err := bot.ParseBotSpecPackage([]byte(p.RawJSON))
		if err != nil {
			return nil, mapDomainError(err), true
		}
		includeChats := p.IncludeChats == nil || *p.IncludeChats
		created, err := cp.importBotPackage(ctx, caller, pkg, p.Model, p.RunnerID, includeChats)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return created, nil, true

	case "pending.list":
		items := []api.PendingActionItem{}
		botBySession := make(map[string]bot.Bot)
		if st != nil {
			if bots, err := st.ListBots(ctx, caller); err == nil {
				for _, b := range bots {
					botBySession[b.SessionID] = b
				}
			}
		}
		if cp.Agent != nil {
			acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.OrgID, caller.UserID)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			for _, a := range acts {
				item := api.PendingActionItem{PendingActionView: a.View()}
				if b, ok := botBySession[a.SessionID]; ok {
					item.BotID, item.BotName, item.BotAvatar = b.BotID, b.Name, b.Avatar
				}
				items = append(items, item)
			}
		}
		return map[string]any{"items": items}, nil, true

	case "machine.status":
		machineID := sandboxprovider.UserMachineID(caller)
		var machine *sandboxprovider.SandboxInstance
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
		return map[string]any{
			"machine_id":    machineID,
			"pool_enabled":  cp.Sandboxes != nil,
			"machine":       machine,
			"local_runners": localRunners,
		}, nil, true

	case "machine.wake":
		if cp.Sandboxes == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "cloud machine pool is not enabled on this server"}, true
		}
		inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return inst, nil, true
	}

	return nil, nil, false
}
