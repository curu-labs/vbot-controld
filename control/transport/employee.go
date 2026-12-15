package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/agent/websearch"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/tenant"
)

// ControlPlane is the agent.Host: it resolves employees from bots and connects
// the runtime to budgets, channels and the computers.
var _ agent.Host = (*ControlPlane)(nil)

var errNoEmployee = errors.New("session has no employee")

func (cp *ControlPlane) botProfile(ctx context.Context, st *bot.SQLStore, b bot.Bot) office.BotRuntimeProfile {
	section := st.BuildSystemPromptSection(ctx, b)
	if apps := cp.ensureAppStore(); apps != nil {
		section += apps.BuildBotAppsPromptSection(ctx, tenant.Principal{OrgID: b.OrgID, UserID: b.UserID}, b.BotID)
	}
	return office.BotRuntimeProfile{
		BotID:          b.BotID,
		Name:           b.Name,
		Role:           b.Role,
		PromptSection:  section,
		ToolsAllowlist: b.ToolsAllowlist,
		RequireRules:   b.RequireRules,
		AllowRules:     b.AllowRules,
	}
}

// Employee resolves the bot behind a session for the next step.
func (cp *ControlPlane) Employee(ctx context.Context, s agent.Session) (agent.Employee, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return agent.Employee{}, errors.New("bot store unavailable")
	}
	b, ok, err := st.GetBotBySession(ctx, s.SessionID)
	if err != nil {
		return agent.Employee{}, err
	}
	if !ok {
		return agent.Employee{}, errNoEmployee
	}
	prof := cp.botProfile(ctx, st, b)
	caller := s.Principal()

	tools := cp.serviceTools(ctx, caller, s.RunnerID, prof)
	local, err := cp.desktopTools(ctx, caller, prof)
	if err != nil {
		return agent.Employee{}, err
	}
	tools = append(tools, local...)
	var runnerTools []llm.ToolSpec
	for _, spec := range office.ComputerToolSpecs() {
		if office.IsToolPermittedForBot(spec.Name, prof) {
			runnerTools = append(runnerTools, spec)
		}
	}
	offered := make(map[string]bool, len(tools)+len(runnerTools))
	for _, t := range tools {
		offered[t.Spec.Name] = true
	}
	for _, spec := range runnerTools {
		offered[spec.Name] = true
	}

	rules := policy.Rules{AllowRules: prof.AllowRules, RequireRules: prof.RequireRules}
	if offered[office.ToolVCoderTaskDispatch] {
		rules.ProtectedPushReason = "禁止向保护分支推送或强制推送，请通过 vcoder_task_dispatch 委托研发任务。"
	}
	emp := agent.Employee{
		Managed: agent.ManagedAccess{Search: office.IsToolPermittedForBot("mcp_search", prof),
			HTTP: office.IsToolPermittedForBot("mcp_http_get", prof), Remote: office.IsToolPermittedForBot("mcp_remote_call", prof)},
		BotID:        b.BotID,
		Name:         b.Name,
		Role:         b.Role,
		IsChief:      b.Role == "chief" || b.IsPrimary,
		Instructions: strings.TrimSpace(office.RolePrompt(func(n string) bool { return offered[n] }) + "\n\n" + prof.PromptSection),
		Tools:        tools,
		RunnerTools:  runnerTools,
		Rules:        rules,
	}
	if apps := cp.ensureAppStore(); apps != nil && office.IsToolPermittedForBot("component_read", prof) {
		emp.Source = cp.issueSource(ctx, apps, caller, b.BotID)
	}
	gateway, err := cp.gateway(ctx, s)
	if err != nil {
		return agent.Employee{}, err
	}
	emp.Provider = gateway
	emp.ContextWindow = gateway.models[llm.PurposeMain].ContextWindow
	return emp, nil
}

// serviceTools are the employee's tools served by controld itself.
func (cp *ControlPlane) serviceTools(ctx context.Context, caller tenant.Principal, runnerID string, prof office.BotRuntimeProfile) []agent.Tool {
	specs := office.BotIntrinsicToolSpecs()
	specs = append(specs, cp.ResolveBotCloudTools(ctx, caller, runnerID, prof)...)
	seen := make(map[string]bool, len(specs))
	var out []agent.Tool
	for _, spec := range specs {
		if spec.Name == "" || seen[spec.Name] || !office.IsToolPermittedForBot(spec.Name, prof) {
			continue
		}
		seen[spec.Name] = true
		switch spec.Name {
		case office.ToolMemorySave, office.ToolMemoryForget, office.ToolMemoryList, office.ToolMemoryRecall:
			out = append(out, cp.memoryTool(spec, prof))
		default:
			out = append(out, cp.cloudTool(spec, prof))
		}
	}
	if apps := cp.ensureAppStore(); apps != nil {
		out = append(out, appDiscoverTool(apps, prof))
	}
	if cp.WebSearch != nil && cp.WebSearch.Enabled() && office.IsToolPermittedForBot(websearch.ToolName, prof) {
		out = append(out, cp.webSearchTool())
	}
	return out
}

func (cp *ControlPlane) memoryTool(spec llm.ToolSpec, prof office.BotRuntimeProfile) agent.Tool {
	return agent.Tool{
		Spec: spec,
		Prepare: func(context.Context, agent.Call) (agent.Preflight, error) {
			return agent.Preflight{Effect: protocol.EffectNone}, nil
		},
		Run: func(ctx context.Context, c agent.Call) (agent.Result, error) {
			out, err := cp.ExecuteScopedMemoryTool(ctx, c.Session.Principal(), c.Session.SessionID, c.RunID, prof, c.Name, c.Args)
			return agent.Result{Output: out}, err
		},
	}
}

var readOnlyCloudTools = map[string]bool{
	office.ToolScheduleList: true,
	office.ToolRepoList:     true, office.ToolPRList: true, office.ToolPRFetch: true,
	office.ToolSkillList: true, office.ToolSkillLoad: true, office.ToolCoderWorkspacesList: true, office.ToolVCoderTaskStatus: true,
}

var alwaysConfirmTools = map[string]bool{
	office.ToolPRComment:            true,
	office.ToolRequestTakeover:      true,
	office.ToolScheduleCreate:       true,
	office.ToolScheduleUpdate:       true,
	office.ToolScheduleDelete:       true,
	office.ToolAppConnect:           true,
	office.ToolAppGrant:             true,
	office.ToolRequestFeishuConnect: true,
	office.ToolRequestFeishuPair:    true,
}

func (cp *ControlPlane) cloudTool(spec llm.ToolSpec, prof office.BotRuntimeProfile) agent.Tool {
	return agent.Tool{
		Spec: spec,
		Prepare: func(ctx context.Context, c agent.Call) (agent.Preflight, error) {
			if pf, ok, err := cp.recheckConnectionCard(ctx, c); ok {
				return pf, err
			}
			handled, verdict, reason, preview, err := cp.PrepareBotCloudTool(ctx, c.Session.Principal(), c.Session.SessionID, c.Session.RunnerID, prof, c.Name, c.Args)
			if handled && err != nil {
				return agent.Preflight{}, classifyAppError(err, false)
			}
			if !sameApprovalTarget(c.Approved, preview) {
				return agent.Preflight{}, &agent.DeniedError{Reason: "审批期间应用连接或操作对象已变化，请按新目标重新确认。"}
			}
			if !handled {
				verdict, reason, preview = policy.VerdictAsk, "tool execution requires confirmation: "+c.Name, nil
			}
			switch {
			case verdict == policy.VerdictDeny:
				return agent.Preflight{}, &agent.DeniedError{Reason: reason}
			case verdict == policy.VerdictAsk:
				pf := agent.Preflight{Effect: protocol.EffectExternal, Reason: reason, Preview: preview, AlwaysConfirm: alwaysConfirmTools[c.Name] || strings.HasPrefix(c.Name, "mcp__")}
				if c.Name == office.ToolRequestTakeover {
					pf.Kind = agent.ActionTakeover
				}
				return pf, nil
			case readOnlyCloudTools[c.Name]:
				return agent.Preflight{Effect: protocol.EffectNone, Preview: preview}, nil
			}
			return agent.Preflight{Effect: protocol.EffectSandbox, Preview: preview}, nil
		},
		Run: func(ctx context.Context, c agent.Call) (agent.Result, error) {
			if c.Name == office.ToolRequestTakeover {
				return agent.Result{Output: office.TakeoverHandedBack}, nil
			}
			if office.IsBrowserTool(c.Name) || c.Name == office.ToolDeliverFile {
				if err := cp.PrepareComputer(ctx, c.Session, c.RunID, true); err != nil {
					return agent.Result{Failure: agent.FailureUnavailable}, errors.New("云电脑暂不可用，未执行该操作")
				}
			}
			out, isErr, taint, err := cp.ExecuteBotCloudTool(ctx, c.Session.Principal(), c.Session.SessionID, c.RunID, c.Session.RunnerID, prof, c.Name, c.Args, c.Approved)
			return agent.Result{Output: out, IsError: isErr, Taint: taint}, classifyAppError(err, true)
		},
	}
}

func (cp *ControlPlane) webSearchTool() agent.Tool {
	return agent.Tool{
		Spec: cp.WebSearch.Spec(time.Now()), Background: true,
		Prepare: func(_ context.Context, c agent.Call) (agent.Preflight, error) {
			preview, err := cp.WebSearch.Check(c.Args)
			if err != nil {
				return agent.Preflight{}, &agent.DeniedError{Reason: err.Error()}
			}
			return agent.Preflight{Effect: protocol.EffectNone, Preview: preview}, nil
		},
		Run: func(ctx context.Context, c agent.Call) (agent.Result, error) {
			out, err := cp.WebSearch.Run(ctx, c.Args)
			return agent.Result{Output: out, Taint: true}, err
		},
	}
}

// BeforeRun runs under the loop lease. Repair the binding and invalidate old
// approvals before claiming work, even if the machine has not been provisioned.
func (cp *ControlPlane) BeforeRun(ctx context.Context, s agent.Session, _ string) error {
	st := cp.ensureBotStore()
	if st == nil {
		return errors.New("bot store unavailable")
	}
	if err := st.CheckSessionDailyBudget(ctx, s.SessionID, time.Now()); err != nil {
		return err
	}
	caller := s.Principal()
	machineID := sandboxprovider.UserMachineID(caller)
	restore := cp.Sandboxes != nil && s.RunnerID != machineID
	if cp.Sandboxes == nil && s.RunnerID != machineID {
		current, ok := cp.Runners.RunnerInfo(ctx, s.RunnerID)
		restore = (!ok || !current.IsCloud()) && cp.checkCloudRunner(ctx, caller, machineID) == nil && (s.RunnerID == "" || ok || strings.Contains(s.RunnerID, "::workspace::"))
	}
	if restore {
		return st.RestoreCloudBinding(ctx, caller, s.SessionID, s.RunnerID, machineID)
	}
	return nil
}

// PrepareComputer runs only for work on the employee's primary computer.
// Never substitute a desktop or change an approved operation's target.
func (cp *ControlPlane) PrepareComputer(ctx context.Context, s agent.Session, runID string, wake bool) error {
	caller := s.Principal()
	if s.RunnerID == "" {
		return errors.New("未绑定云电脑")
	}
	if !wake {
		if _, online := cp.Runners.RunnerInfo(ctx, s.RunnerID); !online {
			return errors.New("云电脑离线")
		}
		return cp.checkCloudRunner(ctx, caller, s.RunnerID)
	}
	if err := cp.checkCloudRunner(ctx, caller, s.RunnerID); err != nil {
		if cp.Sandboxes == nil || s.RunnerID != sandboxprovider.UserMachineID(caller) {
			return err
		}
		// Recover a missing persistent VM, but never replace a connected
		// runner that failed the owner or mode check.
		if _, online := cp.Runners.RunnerInfo(ctx, s.RunnerID); online {
			return err
		}
		if _, err := cp.resolveDefaultBotRunner(ctx, caller, s.RunnerID); err != nil {
			return err
		}
	}
	if err := cp.EnsureRunnerAwake(ctx, s.SessionID, runID, s.RunnerID); err != nil {
		return err
	}
	return cp.checkCloudRunner(ctx, caller, s.RunnerID)
}

func (cp *ControlPlane) EnsureRunnerAwake(ctx context.Context, sessionID, runID, runnerID string) error {
	if cp.Sandboxes == nil || !strings.HasPrefix(runnerID, "vm-") {
		return nil
	}
	_, didWake, err := cp.Sandboxes.WakeIfStopped(ctx, runnerID)
	if err != nil {
		return err
	}
	if didWake {
		cp.emitEvent(ctx, sessionID, runID, api.EventMachineWoken, api.MachineWoken{RunnerID: runnerID})
	}
	return nil
}

// ResolveBot finds a colleague of the same user by id, name or role.
func (cp *ControlPlane) ResolveBot(ctx context.Context, s agent.Session, name string) (string, string, string, error) {
	st := cp.ensureBotStore()
	if st == nil {
		return "", "", "", errors.New("bot store unavailable")
	}
	ref := strings.TrimSpace(name)
	list, err := st.ListBots(ctx, s.Principal())
	if err != nil {
		return "", "", "", err
	}
	for _, match := range []func(bot.Bot) bool{
		func(b bot.Bot) bool { return b.BotID == ref },
		func(b bot.Bot) bool { return b.Name == ref },
		func(b bot.Bot) bool { return strings.EqualFold(b.Name, ref) || strings.EqualFold(b.Role, ref) },
	} {
		for _, b := range list {
			if b.SessionID != "" && match(b) {
				return b.BotID, b.Name, b.SessionID, nil
			}
		}
	}
	return "", "", "", fmt.Errorf("花名册里没有 %q", ref)
}

// SentToUser pushes the message to Feishu while the user is away from the desk
// (unless the user disabled proactive Feishu push notifications).
func (cp *ControlPlane) SentToUser(ctx context.Context, s agent.Session, botName, text string) {
	fb := cp.ensureFeishuBridge()
	if fb == nil {
		return
	}
	if cfg, err := fb.GetConfig(ctx, s.Principal()); err == nil && cfg.PushEnabled && cfg.Away && cfg.BoundOpenID != "" {
		_ = fb.SendPrivateText(ctx, s.Principal(), botName, text)
	}
}

// ActionResolved closes the action's Feishu card when it was handled
// anywhere, or expired.
func (cp *ControlPlane) ActionResolved(ctx context.Context, a agent.Action, decision, via string) {
	cp.syncFeishuApprovalResolved(ctx, a.ActionID, via, decision)
}

func shouldSkipFeishuActionPush(a agent.Action) bool {
	switch a.ToolName {
	case office.ToolRequestFeishuConnect, office.ToolRequestFeishuPair, office.ToolAppConnect:
		return true
	}
	return false
}

func (cp *ControlPlane) isUserActiveOnFeishu(ctx context.Context, caller tenant.Principal) bool {
	if cp.Agent == nil {
		return false
	}
	latest := cp.Agent.Store().LatestInboundUserMessageText(ctx, caller.OrgID, caller.UserID)
	return strings.HasPrefix(strings.TrimSpace(latest), "【来自用户飞书私聊】")
}

func (cp *ControlPlane) pushActionToFeishu(ctx context.Context, caller tenant.Principal, sessionID, botName string, a agent.Action) bool {
	fb := cp.ensureFeishuBridge()
	if fb == nil || shouldSkipFeishuActionPush(a) {
		return false
	}
	if !fb.ClaimActionPush(ctx, caller, sessionID, a.ActionID) {
		return false
	}
	switch a.Kind {
	case agent.ActionQuestion:
		msgID, err := fb.PushQuestionCard(ctx, caller, sessionID, a.ActionID, botName, agent.QuestionsOf(a))
		if err != nil || msgID == "" {
			fb.ReleaseActionPush(ctx, a.ActionID)
			return false
		}
		return true
	case agent.ActionTakeover:
		if err := fb.SendPrivateText(ctx, caller, botName, "需要你在桌面端接管云电脑："+a.Reason+"\n完成后在远程桌面窗口点「交还控制」，我会继续。"); err != nil {
			fb.ReleaseActionPush(ctx, a.ActionID)
			return false
		}
		fb.MarkActionNotified(ctx, a.ActionID, "notified_takeover")
		return true
	default:
		msgID, err := fb.PushApprovalCard(ctx, caller, sessionID, a.ActionID, botName, a.ToolName, a.Reason)
		if err != nil || msgID == "" {
			fb.ReleaseActionPush(ctx, a.ActionID)
			return false
		}
		return true
	}
}

// ActionCreated pushes pending actions to Feishu immediately only when Feishu
// push is enabled AND (user is in away mode, delay is 0, or the user's latest
// message came from Feishu DM). Otherwise, while the user is in the App, the
// scheduler pushes only if the action remains unanswered past `push_delay_sec`.
func (cp *ControlPlane) ActionCreated(ctx context.Context, s agent.Session, botName string, a agent.Action) {
	fb := cp.ensureFeishuBridge()
	if fb == nil || shouldSkipFeishuActionPush(a) {
		return
	}
	caller := s.Principal()
	cfg, err := fb.GetConfig(ctx, caller)
	if err != nil || !cfg.PushEnabled || cfg.BoundOpenID == "" || !cfg.HasSecret {
		return
	}
	if cfg.Away || cfg.PushDelaySec <= 0 || cp.isUserActiveOnFeishu(ctx, caller) {
		cp.pushActionToFeishu(ctx, caller, s.SessionID, botName, a)
	}
}

// dispatchDelayedFeishuPushes forwards still-pending approvals, questions, and
// takeovers to Feishu once they have waited unanswered past the user's
// configured `push_delay_sec`.
func (cp *ControlPlane) dispatchDelayedFeishuPushes(ctx context.Context, now time.Time) int {
	fb := cp.ensureFeishuBridge()
	if fb == nil || cp.Agent == nil {
		return 0
	}
	configs, err := fb.ListPushEnabledConfigs(ctx)
	if err != nil || len(configs) == 0 {
		return 0
	}
	bots := cp.ensureBotStore()
	nowMs := now.UnixMilli()
	pushed := 0
	for _, cfg := range configs {
		caller := tenant.Principal{OrgID: cfg.OrgID, UserID: cfg.UserID}
		acts, aerr := cp.Agent.Store().PendingActionsForUser(ctx, cfg.OrgID, cfg.UserID)
		if aerr != nil || len(acts) == 0 {
			continue
		}
		delayMs := int64(cfg.PushDelaySec) * 1000
		if cfg.Away || delayMs < 0 {
			delayMs = 0
		}
		for _, a := range acts {
			if shouldSkipFeishuActionPush(a) {
				continue
			}
			if nowMs-a.CreatedAtMs < delayMs {
				continue
			}
			if _, exists := fb.GetCardRecord(ctx, a.ActionID); exists {
				continue
			}
			botName := "VBot"
			if bots != nil {
				if b, ok, berr := bots.GetBotBySession(ctx, a.SessionID); berr == nil && ok && strings.TrimSpace(b.Name) != "" {
					botName = b.Name
				}
			}
			if cp.pushActionToFeishu(ctx, caller, a.SessionID, botName, a) {
				pushed++
			}
		}
	}
	return pushed
}

// RunEnded updates the unread marker and schedules memory tidying.
func (cp *ControlPlane) RunEnded(ctx context.Context, s agent.Session, lastSeq uint64, spoke bool) {
	if st := cp.ensureBotStore(); st != nil {
		_ = st.MarkTurnFinished(ctx, s.SessionID, lastSeq, !spoke)
	}
	if spoke {
		cp.schedulePrivateAutoTidy(ctx, s.SessionID)
	}
}

// emitEvent appends a client event to a session's stream.
func (cp *ControlPlane) emitEvent(ctx context.Context, sessionID, runID, kind string, payload any) {
	if cp.Agent == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	_, _ = cp.Agent.Store().AppendEvent(ctx, sessionID, runID, kind, payload)
}

// authorizedSession loads a session the caller owns.
func (cp *ControlPlane) authorizedSession(ctx context.Context, caller tenant.Principal, sessionID string) (agent.Session, error) {
	if cp.Agent == nil {
		return agent.Session{}, errors.New("agent runtime unavailable")
	}
	s, err := cp.Agent.Store().GetSession(ctx, sessionID)
	if err != nil {
		return s, err
	}
	if s.OrgID != caller.OrgID || s.UserID != caller.UserID {
		return agent.Session{}, fmt.Errorf("%w: session belongs to another user", tenant.ErrForbidden)
	}
	return s, nil
}

// deliverFromUser puts the user's message in an employee's inbox. A repeated
// clientMessageID returns the item already delivered.
func (cp *ControlPlane) deliverFromUser(ctx context.Context, caller tenant.Principal, sessionID, text string, attachments []api.AttachmentInput, clientMessageID string) (agent.InboxItem, error) {
	name := caller.DisplayName
	if name == "" {
		name = "用户"
	}
	it := agent.InboxItem{SessionID: sessionID, Kind: agent.KindMessage, Sender: agent.SenderUser, SenderName: name, Text: text}
	if clientMessageID != "" {
		it.DedupeKey = "client:" + sessionID + ":" + clientMessageID
		if prev, ok, err := cp.Agent.Store().FindByDedupe(ctx, it.DedupeKey); err != nil || ok {
			return prev, err
		}
	}
	if len(attachments) > 0 {
		views := make([]api.AttachmentView, 0, len(attachments))
		for _, a := range attachments {
			kind := a.Kind
			if kind == "" {
				kind = "file"
			}
			views = append(views, api.AttachmentView{Kind: kind, Name: a.Name, Path: a.Path, DeliverableID: a.DeliverableID, URL: a.URL, MimeType: a.MimeType, SizeBytes: a.SizeBytes})
		}
		raw, _ := json.Marshal(views)
		it.Data = rawJSON(agent.MessageData{Attachments: raw})
	}
	return cp.Agent.Deliver(ctx, it)
}

func rawJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
