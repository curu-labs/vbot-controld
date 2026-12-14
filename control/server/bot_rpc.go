package server

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/office"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
)

type PendingInboxItem struct {
	GateID          string          `json:"gate_id"`
	GateKind        string          `json:"gate_kind"` // "approval" | "question"
	SessionID       string          `json:"session_id"`
	TurnID          string          `json:"turn_id"`
	BotID           string          `json:"bot_id,omitempty"`
	BotName         string          `json:"bot_name,omitempty"`
	BotAvatar       string          `json:"bot_avatar,omitempty"`
	ToolCallID      string          `json:"tool_call_id"`
	ToolName        string          `json:"tool_name"`
	Reason          string          `json:"reason,omitempty"`
	Tainted         bool            `json:"tainted,omitempty"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	OutboundRequest json.RawMessage `json:"outbound_request,omitempty"`
	CreatedAtMs     int64           `json:"created_at_ms"`
}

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
		if cp.Engine != nil {
			_ = cp.Engine.SetProfiles(cp.ProfileResolver())
		}
		if cp.Sandboxes != nil {
			cp.Sandboxes.SetActivityGuard(st.HasActiveProcessWakeupForRunner)
		}
	} else {
		st = cp.Bots
	}
	cp.botsMu.Unlock()
	return st
}

// StartScheduler runs startup crash recovery, an immediate due-task catch-up tick, and periodic multi-pod safe scanning.
func (cp *ControlPlane) StartScheduler(ctx context.Context, interval time.Duration) {
	if cp == nil || interval <= 0 {
		return
	}
	st := cp.ensureBotStore()
	if st == nil {
		return
	}
	cp.RecoverOrphanedState(ctx, time.Now(), true)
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

// RecoverOrphanedState reaps expired checkpoints and orphaned `running` turns (from crashed pods or process restarts),
// emits terminal events, wakes waiting parent Bot delegations, and drains queued messages.
func (cp *ControlPlane) RecoverOrphanedState(ctx context.Context, now time.Time, startup bool) int {
	if cp == nil || cp.Store == nil {
		return 0
	}
	var allReaped []session.ReapedTurn
	if detailed, ok := cp.Store.(interface {
		ExpireStaleCheckpointsDetailed(context.Context, int64) ([]session.ReapedTurn, error)
		ReapOrphanedTurns(context.Context, int64, bool) ([]session.ReapedTurn, error)
	}); ok {
		if exp, err := detailed.ExpireStaleCheckpointsDetailed(ctx, now.Add(-24*time.Hour).UnixMilli()); err == nil {
			allReaped = append(allReaped, exp...)
		}
		if orph, err := detailed.ReapOrphanedTurns(ctx, now.UnixMilli(), startup); err == nil {
			allReaped = append(allReaped, orph...)
		}
	} else if expirer, ok := cp.Store.(interface {
		ExpireStaleCheckpoints(context.Context, int64) (int, error)
	}); ok {
		n, _ := expirer.ExpireStaleCheckpoints(ctx, now.Add(-24*time.Hour).UnixMilli())
		return n
	}

	for _, rt := range allReaped {
		if rt.FinalStatus == session.TurnCancelled {
			_, _ = cp.Store.AppendEvent(ctx, rt.SessionID, rt.TurnID, "turn_cancelled", map[string]any{"reason": rt.Reason})
		} else {
			_, _ = cp.Store.AppendEvent(ctx, rt.SessionID, rt.TurnID, "turn_failed", map[string]any{"error": rt.Reason})
		}
		if rt.GateID != "" && rt.GateKind != "delegation" {
			cp.syncFeishuApprovalResolved(ctx, rt.GateID, "desktop", "expired")
		}
		cp.OnBotTurnTerminated(ctx, rt.SessionID, rt.TurnID, rt.FinalStatus)
		if rt.FinalStatus != session.TurnCancelled && cp.Engine != nil {
			cp.Engine.DrainQueuedTurn(rt.SessionID)
		}
	}
	return len(allReaped)
}

func (cp *ControlPlane) TickScheduler(ctx context.Context, now time.Time) int {
	cp.RecoverOrphanedState(ctx, now, false)
	st := cp.ensureBotStore()
	if st == nil || cp.Engine == nil {
		return 0
	}
	probe := func(pctx context.Context, runnerID, processID string) (bool, int, bool) {
		if sessionID, ok := strings.CutPrefix(runnerID, "vcoder_task:"); ok {
			return cp.probeVCoderTaskWakeup(pctx, sessionID, processID)
		}
		if cp.Runners == nil {
			return false, 0, false
		}
		rawArgs, _ := json.Marshal(map[string]any{
			"task_id": processID,
			"block":   false,
			"offset":  1_000_000_000,
		})
		probeCtx, cancel := context.WithTimeout(pctx, 3*time.Second)
		defer cancel()
		res, err := cp.Runners.ExecuteTool(probeCtx, runnerID, protocol.ToolExecuteParams{
			ToolName:  "TaskOutput",
			Arguments: rawArgs,
			TimeoutMs: 3_000,
		}, nil)
		if err != nil {
			return false, 0, false
		}
		if res.Status == protocol.ToolStatusError && strings.Contains(res.Output, "background task not found") {
			return false, 0, true
		}
		if res.Status == protocol.ToolStatusOk && res.ExitCode != nil {
			return true, *res.ExitCode, false
		}
		return false, 0, false
	}
	return st.DispatchDueWithProbe(ctx, now, probe, func(tctx context.Context, sessionID, runnerID, prompt string) error {
		if cp.Sandboxes != nil && strings.HasPrefix(runnerID, "vm-") {
			if _, _, werr := cp.Sandboxes.WakeIfStopped(tctx, runnerID); werr != nil {
				return werr
			}
		}
		_, err := cp.Engine.Submit(tctx, protocol.TurnSubmitParams{
			SessionID: sessionID,
			Prompt:    prompt,
			Priority:  protocol.PriorityNext,
		})
		return err
	})
}

// --- `office.BotHooks` implementation ---

func (cp *ControlPlane) ResolveSessionBot(ctx context.Context, sessionID string) (office.BotRuntimeProfile, bool) {
	st := cp.ensureBotStore()
	if st == nil {
		return office.BotRuntimeProfile{}, false
	}
	b, ok, err := st.GetBotBySession(ctx, sessionID)
	if err != nil || !ok {
		return office.BotRuntimeProfile{}, false
	}
	promptSec := st.BuildSystemPromptSection(ctx, b)
	if apps := cp.ensureAppStore(); apps != nil {
		if appSec := apps.BuildBotAppsPromptSection(ctx, tenant.Principal{OrgID: b.OrgID, UserID: b.UserID}, b.BotID); appSec != "" {
			promptSec += appSec
		}
	}
	return office.BotRuntimeProfile{
		BotID:          b.BotID,
		Name:           b.Name,
		Role:           b.Role,
		PromptSection:  promptSec,
		ToolsAllowlist: b.ToolsAllowlist,
		RequireRules:   b.RequireRules,
		AllowRules:     b.AllowRules,
	}, true
}

func (cp *ControlPlane) SaveMemory(ctx context.Context, caller tenant.Principal, botID, content string) (string, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return "", bot.ErrBotNotFound
	}
	mem, err := st.SaveBotMemory(ctx, caller, botID, content)
	return mem.MemoryID, err
}

func (cp *ControlPlane) ForgetMemory(ctx context.Context, caller tenant.Principal, botID, memoryID string) error {
	st := cp.ensureBotStore()
	if st == nil {
		return bot.ErrBotNotFound
	}
	return st.DeleteBotMemory(ctx, caller, botID, memoryID)
}

func (cp *ControlPlane) RegisterWakeup(ctx context.Context, sessionID, eventKind, processID string, minutes int, note, originPrompt string) (string, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return "", bot.ErrBotNotFound
	}
	w, err := st.RegisterWakeup(ctx, bot.RegisterWakeupInput{
		SessionID:    sessionID,
		EventKind:    eventKind,
		TargetID:     processID,
		Minutes:      minutes,
		Note:         note,
		OriginPrompt: originPrompt,
	}, time.Now())
	return w.WakeupID, err
}

func (cp *ControlPlane) MarkBotTurnFinished(ctx context.Context, sessionID string, seq uint64, quiet bool) {
	st := cp.ensureBotStore()
	if st != nil {
		_ = st.MarkTurnFinished(ctx, sessionID, seq, quiet)
	}
	cp.resumeCompletedDelegations(ctx, sessionID, false)
	if !quiet {
		cp.schedulePrivateAutoTidy(sessionID)
	}
}

func (cp *ControlPlane) OnBotTurnTerminated(ctx context.Context, sessionID, turnID string, _ session.TurnStatus) {
	if delegs := cp.ensureDelegateStore(); delegs != nil && turnID != "" {
		delegs.FailWaitingByParentTurn(ctx, turnID)
	}
	cp.resumeCompletedDelegations(ctx, sessionID, true)
}

func (cp *ControlPlane) CheckBotDailyBudget(ctx context.Context, sessionID string) error {
	st := cp.ensureBotStore()
	if st == nil {
		return nil
	}
	return st.CheckSessionDailyBudget(ctx, sessionID, time.Now())
}

func (cp *ControlPlane) RecordBotUsage(ctx context.Context, sessionID, model string, usage llm.Usage) {
	st := cp.ensureBotStore()
	if st != nil {
		st.RecordSessionCallUsage(ctx, bot.RecordUsageCallInput{
			SessionID:       sessionID,
			Model:           model,
			InputTokens:     usage.InputTokens,
			CacheReadTokens: usage.CacheReadTokens,
			OutputTokens:    usage.OutputTokens,
			Now:             time.Now(),
		})
	}
}

func (cp *ControlPlane) EnsureRunnerAwake(ctx context.Context, sessionID, turnID, runnerID string) error {
	if cp.Sandboxes == nil || !strings.HasPrefix(runnerID, "vm-") {
		return nil
	}
	_, didWake, err := cp.Sandboxes.WakeIfStopped(ctx, runnerID)
	if err != nil {
		return err
	}
	if didWake && cp.Store != nil {
		_, _ = cp.Store.AppendEvent(ctx, sessionID, turnID, "machine_woken", map[string]any{
			"runner_id": runnerID,
		})
	}
	return nil
}

// --- Client RPC handlers (`bot.*`, `user.facts.*`, `pending.list`, `machine.*`) ---

func (cp *ControlPlane) resolveDefaultBotRunner(ctx context.Context, caller tenant.Principal, requested string) (string, error) {
	req := strings.TrimSpace(requested)
	if req != "" && req != "auto:machine" && req != "auto:vm" {
		if err := cp.authorizeRunner(ctx, caller, req); err != nil {
			return "", err
		}
		return req, nil
	}
	if cp.Sandboxes != nil {
		inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
		if err == nil {
			return inst.SandboxID, nil
		}
		if req == "auto:machine" || req == "auto:vm" {
			return "", err
		}
	}
	if cp.Runners != nil {
		if online := cp.Runners.ListRunners(ctx, caller); len(online) > 0 {
			return online[0].RunnerID, nil
		}
	}
	return "", nil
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

	meta, err := cp.Store.CreateSession(ctx, session.SessionMeta{
		OrgID:          caller.OrgID,
		UserID:         caller.UserID,
		RunnerID:       runnerID,
		Model:          in.Model,
		PermissionMode: protocol.PermissionModeDefault,
	})
	if err != nil {
		return bot.Bot{}, err
	}
	created, err := st.CreateBot(ctx, caller, meta.SessionID, in)
	if err != nil {
		_ = cp.Store.DeleteSession(ctx, caller, meta.SessionID)
		return bot.Bot{}, err
	}
	created.TurnStatus = string(meta.TurnStatus)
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
			if seeded, serr := cp.createBotWithPrimarySession(ctx, caller, bootIn); serr == nil {
				_, _, _ = cp.startBotOnboarding(ctx, caller, &seeded, true, false)
				list = []bot.Bot{seeded}
			}
		}

		// Enrich with live session turn state & latest preview
		summaries, _ := cp.Store.ListSessions(ctx, caller, 200)
		sumBySession := make(map[string]session.SessionSummary, len(summaries))
		for _, s := range summaries {
			sumBySession[s.SessionID] = s
		}
		for i := range list {
			if sum, ok := sumBySession[list[i].SessionID]; ok {
				list[i].TurnStatus = string(sum.TurnStatus)
				list[i].Preview = sum.Title
				list[i].HasPending = sum.TurnStatus == session.TurnAwaitingApproval || sum.TurnStatus == session.TurnAwaitingQuestion
			} else if meta, merr := cp.Store.GetSessionAuthorized(ctx, caller, list[i].SessionID); merr == nil {
				list[i].TurnStatus = string(meta.TurnStatus)
				list[i].ActiveTurnID = meta.ActiveTurnID
				list[i].HasPending = meta.TurnStatus == session.TurnAwaitingApproval || meta.TurnStatus == session.TurnAwaitingQuestion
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
		if in.RunnerID != nil && *in.RunnerID != "" {
			resolved, err := cp.resolveDefaultBotRunner(ctx, caller, *in.RunnerID)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			in.RunnerID = &resolved
		}
		updated, err := st.UpdateBot(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if in.Model != nil {
			_ = cp.Store.UpdateModel(ctx, updated.SessionID, strings.TrimSpace(*in.Model))
		}
		if in.RunnerID != nil && updated.RunnerID != "" {
			_ = cp.Store.UpdateRunnerID(ctx, updated.SessionID, updated.RunnerID)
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
		if meta, merr := cp.Store.GetSessionAuthorized(ctx, caller, cur.SessionID); merr == nil {
			busy := meta.TurnStatus == session.TurnRunning || meta.TurnStatus == session.TurnAwaitingApproval || meta.TurnStatus == session.TurnAwaitingQuestion
			if busy && !p.Force {
				return nil, &protocol.RpcError{Code: -32009, Message: "bot is currently working; confirm force=true to abort and delete"}, true
			}
			if busy && cp.Engine != nil {
				cp.Engine.Cancel(ctx, cur.SessionID)
			}
		}
		sessID, err := st.DeleteBot(ctx, caller, p.BotID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		_ = cp.Store.DeleteSession(ctx, caller, sessID)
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
		wakes, _ := st.ListWakeups(ctx, caller, p.BotID)
		return map[string]any{"schedules": scheds, "wakeups": wakes}, nil, true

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

	case "bot.wakeups.cancel":
		var p struct {
			BotID    string `json:"bot_id"`
			WakeupID string `json:"wakeup_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.BotID == "" || p.WakeupID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid bot.wakeups.cancel"}, true
		}
		if err := st.CancelWakeup(ctx, caller, p.BotID, p.WakeupID); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"cancelled": true}, nil, true

	case "bot.schedules.run_now":
		if st == nil || cp.Engine == nil {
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
		res, err := cp.Engine.Submit(ctx, protocol.TurnSubmitParams{
			SessionID: b.SessionID,
			Prompt:    "【例行任务试跑（Dry Run）：" + sc.Name + "】\n" + sc.Prompt,
			Priority:  protocol.PriorityNext,
		})
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"turn_id": res.TurnID, "queued": res.Queued, "session_id": b.SessionID}, nil, true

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
		items := []PendingInboxItem{}
		botBySession := make(map[string]bot.Bot)
		if st != nil {
			if bots, err := st.ListBots(ctx, caller); err == nil {
				for _, b := range bots {
					botBySession[b.SessionID] = b
				}
			}
		}
		sessions, _ := cp.Store.ListSessions(ctx, caller, 200)
		for _, s := range sessions {
			if s.TurnStatus != session.TurnAwaitingApproval && s.TurnStatus != session.TurnAwaitingQuestion {
				continue
			}
			activeCP, err := cp.Store.ActiveCheckpoint(ctx, s.SessionID)
			if err != nil || activeCP == nil || activeCP.GateKind == "delegation" {
				continue
			}
			tainted := false
			if len(activeCP.OutboundRequest) > 0 {
				var outMap map[string]any
				if json.Unmarshal(activeCP.OutboundRequest, &outMap) == nil {
					tainted, _ = outMap["tainted"].(bool)
				}
			}
			item := PendingInboxItem{
				GateID:          activeCP.GateID,
				GateKind:        activeCP.GateKind,
				SessionID:       activeCP.SessionID,
				TurnID:          activeCP.TurnID,
				ToolCallID:      activeCP.GatedCall.ID,
				ToolName:        activeCP.GatedCall.Name,
				Reason:          activeCP.Reason,
				Tainted:         tainted,
				Arguments:       activeCP.GatedCall.Arguments,
				OutboundRequest: activeCP.OutboundRequest,
				CreatedAtMs:     activeCP.CreatedAtMs,
			}
			if b, ok := botBySession[s.SessionID]; ok {
				item.BotID = b.BotID
				item.BotName = b.Name
				item.BotAvatar = b.Avatar
			}
			items = append(items, item)
		}
		return map[string]any{"items": items}, nil, true

	case "machine.status":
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
