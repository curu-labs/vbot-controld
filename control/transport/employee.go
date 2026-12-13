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
	if offered[office.ToolSWEProposePR] {
		rules.ProtectedPushReason = "direct git push to protected branch or force-push is forbidden; use swe_propose_pr for controlled branch PR publishing"
	}
	emp := agent.Employee{
		BotID:        b.BotID,
		Name:         b.Name,
		Role:         b.Role,
		IsChief:      b.Role == "chief" || b.IsPrimary,
		Instructions: strings.TrimSpace(office.RolePrompt(func(n string) bool { return offered[n] }) + "\n\n" + prof.PromptSection),
		Tools:        tools,
		RunnerTools:  runnerTools,
		Rules:        rules,
	}
	prov, def := cp.ResolveUserProvider(ctx, caller)
	if prov == nil {
		prov = cp.Provider
	}
	if prov == nil {
		return agent.Employee{}, errors.New("no model provider configured")
	}
	emp.Provider = prov
	emp.Model = strings.TrimSpace(s.Model)
	if emp.Model == "" {
		emp.Model = strings.TrimSpace(def)
	}
	if emp.Model == "" {
		emp.Model = cp.DefaultModel
	}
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
	office.ToolRepoList: true, office.ToolPRList: true, office.ToolPRFetch: true,
	office.ToolSkillList: true, office.ToolSkillLoad: true, office.ToolCoderWorkspacesList: true, office.ToolVCoderTaskStatus: true,
}

var alwaysConfirmTools = map[string]bool{
	office.ToolSWEProposePR: true, office.ToolPRComment: true, office.ToolRequestTakeover: true, office.ToolScheduleCreate: true,
}

func (cp *ControlPlane) cloudTool(spec llm.ToolSpec, prof office.BotRuntimeProfile) agent.Tool {
	return agent.Tool{
		Spec: spec,
		Prepare: func(ctx context.Context, c agent.Call) (agent.Preflight, error) {
			handled, verdict, reason, preview, err := cp.PrepareBotCloudTool(ctx, c.Session.Principal(), c.Session.SessionID, c.Session.RunnerID, prof, c.Name, c.Args)
			if handled && err != nil {
				return agent.Preflight{}, err
			}
			if !handled {
				verdict, reason, preview = policy.VerdictAsk, "tool execution requires confirmation: "+c.Name, nil
			}
			switch {
			case verdict == policy.VerdictDeny:
				return agent.Preflight{}, &agent.DeniedError{Reason: reason}
			case verdict == policy.VerdictAsk:
				pf := agent.Preflight{Effect: protocol.EffectExternal, Reason: reason, Preview: preview, AlwaysConfirm: alwaysConfirmTools[c.Name]}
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
			out, isErr, taint, err := cp.ExecuteBotCloudTool(ctx, c.Session.Principal(), c.Session.SessionID, c.RunID, c.Session.RunnerID, prof, c.Name, c.Args)
			return agent.Result{Output: out, IsError: isErr, Taint: taint}, err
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

// BeforeRun wakes the computer and checks the daily budget.
func (cp *ControlPlane) BeforeRun(ctx context.Context, s agent.Session, runID string) error {
	caller := s.Principal()
	machineID := sandboxprovider.UserMachineID(caller)
	restore := cp.Sandboxes != nil && s.RunnerID != machineID
	if cp.Sandboxes == nil && s.RunnerID != machineID {
		current, ok := cp.Runners.RunnerInfo(ctx, s.RunnerID)
		restore = (!ok || !current.IsCloud()) && cp.checkCloudRunner(ctx, caller, machineID) == nil && (s.RunnerID == "" || ok || strings.Contains(s.RunnerID, "::workspace::"))
	}
	if restore {
		// Recover pre-C2 employees under the loop lease, before processing
		// any pending approval or claiming a user message.
		id, err := cp.resolveDefaultBotRunner(ctx, caller, "")
		if err != nil {
			return err
		}
		st := cp.ensureBotStore()
		if st == nil {
			return errors.New("bot store unavailable")
		}
		if err := st.RestoreCloudBinding(ctx, caller, s.SessionID, s.RunnerID, id); err != nil {
			return err
		}
	} else {
		if err := cp.checkCloudRunner(ctx, caller, s.RunnerID); err != nil {
			if cp.Sandboxes == nil || s.RunnerID != machineID {
				return fmt.Errorf("等待云电脑恢复连接: %w", err)
			}
			if _, err := cp.resolveDefaultBotRunner(ctx, caller, machineID); err != nil {
				return err
			}
		}
		if err := cp.EnsureRunnerAwake(ctx, s.SessionID, runID, s.RunnerID); err != nil {
			return err
		}
	}
	if st := cp.ensureBotStore(); st != nil {
		return st.CheckSessionDailyBudget(ctx, s.SessionID, time.Now())
	}
	return nil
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

func (cp *ControlPlane) RecordUsage(ctx context.Context, s agent.Session, model string, u llm.Usage) {
	if st := cp.ensureBotStore(); st != nil {
		st.RecordSessionCallUsage(ctx, bot.RecordUsageCallInput{
			SessionID:       s.SessionID,
			Model:           model,
			InputTokens:     u.InputTokens,
			CacheReadTokens: u.CacheReadTokens,
			OutputTokens:    u.OutputTokens,
			Now:             time.Now(),
		})
	}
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

// SentToUser pushes the message to Feishu while the user is away from the desk.
func (cp *ControlPlane) SentToUser(ctx context.Context, s agent.Session, botName, text string) {
	fb := cp.ensureFeishuBridge()
	if fb == nil {
		return
	}
	if cfg, err := fb.GetConfig(ctx, s.Principal()); err == nil && cfg.Away && cfg.BoundOpenID != "" {
		_ = fb.SendPrivateText(ctx, s.Principal(), botName, text)
	}
}

// ActionResolved closes the action's Feishu card when it was handled
// anywhere, or expired.
func (cp *ControlPlane) ActionResolved(ctx context.Context, a agent.Action, decision, via string) {
	cp.syncFeishuApprovalResolved(ctx, a.ActionID, via, decision)
}

// ActionCreated pushes approval and question cards to Feishu. A takeover can
// only be completed from the desktop (takeover.release), so Feishu gets a
// notice instead of a card.
func (cp *ControlPlane) ActionCreated(ctx context.Context, s agent.Session, botName string, a agent.Action) {
	fb := cp.ensureFeishuBridge()
	if fb == nil {
		return
	}
	switch a.Kind {
	case agent.ActionQuestion:
		_, _ = fb.PushQuestionCard(ctx, s.Principal(), s.SessionID, a.ActionID, botName, agent.QuestionsOf(a))
	case agent.ActionTakeover:
		if cfg, err := fb.GetConfig(ctx, s.Principal()); err == nil && cfg.BoundOpenID != "" {
			_ = fb.SendPrivateText(ctx, s.Principal(), botName, "需要你在桌面端接管云电脑："+a.Reason+"\n完成后在远程桌面窗口点「交还控制」，我会继续。")
		}
	default:
		_, _ = fb.PushApprovalCard(ctx, s.Principal(), s.SessionID, a.ActionID, botName, a.ToolName, a.Reason)
	}
}

// RunEnded updates the unread marker and schedules memory tidying.
func (cp *ControlPlane) RunEnded(ctx context.Context, s agent.Session, lastSeq uint64, spoke bool) {
	if st := cp.ensureBotStore(); st != nil {
		_ = st.MarkTurnFinished(ctx, s.SessionID, lastSeq, !spoke)
	}
	if spoke {
		cp.schedulePrivateAutoTidy(s.SessionID)
	}
}

// PollTask checks a remote background task (a VCoder Cloud task).
func (cp *ControlPlane) PollTask(ctx context.Context, s agent.Session, t agent.Task) (bool, bool, string, error) {
	if t.Kind != taskKindVCoder {
		return true, true, "未知的后台任务类型：" + t.Kind, nil
	}
	return cp.pollVCoderTask(ctx, s, t.RemoteID)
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
