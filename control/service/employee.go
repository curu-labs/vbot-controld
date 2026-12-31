package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
)

// ControlPlane is the agent.Host: it resolves employees from bots and connects
// the runtime to budgets, channels and the computers.
var _ agent.Host = (*ControlPlane)(nil)

var errNoEmployee = errors.New("session has no employee")

func (cp *ControlPlane) botProfile(ctx context.Context, st *bot.SQLStore, b bot.Bot) office.BotRuntimeProfile {
	section := st.BuildSystemPromptSection(ctx, b)
	if apps := cp.Apps; apps != nil {
		section += apps.BuildBotAppsPromptSection(ctx, auth.Principal{UserID: b.UserID}, b.BotID)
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
	st := cp.Bots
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
	if offered[office.ToolRemoteTaskDispatch] {
		rules.ProtectedPushReason = "禁止向保护分支推送或强制推送，请通过 remote_task_dispatch 委托远程研发任务。"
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
	gateway, err := cp.gateway(ctx, s)
	if err != nil {
		return agent.Employee{}, err
	}
	emp.Provider = gateway
	emp.ContextWindow = gateway.models[llm.PurposeMain].ContextWindow
	return emp, nil
}

// serviceTools are the employee's tools served by controld itself.
func (cp *ControlPlane) serviceTools(ctx context.Context, caller auth.Principal, runnerID string, prof office.BotRuntimeProfile) []agent.Tool {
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
	office.ToolScheduleList:         true,
	office.ToolMcpDiscoverTools:     true,
	office.ToolSkillList:            true,
	office.ToolSkillLoad:            true,
	office.ToolRemoteWorkspacesList: true,
	office.ToolRemoteTaskStatus:     true,
}

var alwaysConfirmTools = map[string]bool{
	office.ToolRequestTakeover: true,
	office.ToolScheduleCreate:  true,
	office.ToolScheduleUpdate:  true,
	office.ToolScheduleDelete:  true,
	office.ToolAppConnect:      true,
	office.ToolAppGrant:        true,
	office.ToolChannelConnect:  true,
	office.ToolChannelPair:     true,
}

func (cp *ControlPlane) cloudTool(spec llm.ToolSpec, prof office.BotRuntimeProfile) agent.Tool {
	return agent.Tool{
		Spec:    spec,
		Aliases: office.ToolAliases(spec.Name),
		Prepare: func(ctx context.Context, c agent.Call) (agent.Preflight, error) {
			handled, verdict, reason, preview, err := cp.PrepareBotCloudTool(ctx, c.Session.Principal(), c.Session.SessionID, c.Session.RunnerID, prof, c.Name, c.Args)
			if handled && err != nil {
				return agent.Preflight{}, err
			}
			if !handled {
				verdict, reason, preview = policy.VerdictAsk, "tool execution requires confirmation: "+c.Name, nil
			}
			canon := office.CanonicalToolName(c.Name)
			switch {
			case verdict == policy.VerdictDeny:
				return agent.Preflight{}, &agent.DeniedError{Reason: reason}
			case verdict == policy.VerdictAsk:
				mustConfirm := alwaysConfirmTools[canon]
				if !mustConfirm {
					if pm, ok := preview.(map[string]any); ok {
						if ac, _ := pm["always_confirm"].(bool); ac {
							mustConfirm = true
						}
					}
				}
				pf := agent.Preflight{Effect: protocol.EffectExternal, Reason: reason, Preview: preview, AlwaysConfirm: mustConfirm}
				if canon == office.ToolRequestTakeover {
					pf.Kind = agent.ActionTakeover
				}
				return pf, nil
			case readOnlyCloudTools[canon]:
				return agent.Preflight{Effect: protocol.EffectNone, Preview: preview}, nil
			}
			if pm, ok := preview.(map[string]any); ok {
				if kind, _ := pm["kind"].(string); kind == "mcp_call" {
					if write, _ := pm["write"].(bool); !write {
						return agent.Preflight{Effect: protocol.EffectNone, Preview: preview}, nil
					}
				}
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

// BeforeRun wakes the computer and checks the daily budget.
func (cp *ControlPlane) BeforeRun(ctx context.Context, s agent.Session, runID string) error {
	caller := s.Principal()
	machineID := providersvc.UserMachineID(caller)
	restore := cp.Sandboxes != nil && s.RunnerID != machineID
	if cp.Sandboxes == nil && s.RunnerID != machineID {
		current, ok := cp.Runners.RunnerInfo(ctx, s.RunnerID)
		restore = (!ok || !current.IsCloud()) && cp.CheckCloudRunner(ctx, caller, machineID) == nil && (s.RunnerID == "" || ok || strings.Contains(s.RunnerID, "::workspace::"))
	}
	if restore {
		// Recover pre-C2 employees under the loop lease, before processing
		// any pending approval or claiming a user message.
		id, err := cp.ResolveDefaultBotRunner(ctx, caller, "")
		if err != nil {
			return err
		}
		st := cp.Bots
		if st == nil {
			return errors.New("bot store unavailable")
		}
		if err := st.RestoreCloudBinding(ctx, caller, s.SessionID, s.RunnerID, id); err != nil {
			return err
		}
	} else {
		if err := cp.CheckCloudRunner(ctx, caller, s.RunnerID); err != nil {
			if cp.Sandboxes == nil || s.RunnerID != machineID {
				return fmt.Errorf("等待云电脑恢复连接: %w", err)
			}
			if _, err := cp.ResolveDefaultBotRunner(ctx, caller, machineID); err != nil {
				return err
			}
		}
		if err := cp.EnsureRunnerAwake(ctx, s.SessionID, runID, s.RunnerID); err != nil {
			return err
		}
	}
	if st := cp.Bots; st != nil {
		return st.CheckSessionDailyBudget(ctx, s.SessionID, time.Now())
	}
	return nil
}

func (cp *ControlPlane) EnsureRunnerAwake(ctx context.Context, sessionID, runID, runnerID string) error {
	if cp.Sandboxes == nil || !providermodel.IsCloudSandboxID(runnerID) {
		return nil
	}
	_, didWake, err := cp.Sandboxes.WakeIfStopped(ctx, runnerID)
	if err != nil {
		return err
	}
	if didWake {
		cp.EmitEvent(ctx, sessionID, runID, api.EventMachineWoken, api.MachineWoken{RunnerID: runnerID})
	}
	return nil
}

// ResolveBot finds a colleague of the same user by id, name or role.
func (cp *ControlPlane) ResolveBot(ctx context.Context, s agent.Session, name string) (string, string, string, error) {
	st := cp.Bots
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

// SentToUser pushes the message to bound external channels while the user is away from the desk
// (unless the user disabled proactive channel push notifications).
func (cp *ControlPlane) SentToUser(ctx context.Context, s agent.Session, botName, text string) {
	gw := cp.Channels
	if gw == nil {
		return
	}
	caller := s.Principal()
	bindings, err := gw.ListBoundChannels(ctx, caller)
	if err != nil {
		return
	}
	msg := text
	if strings.TrimSpace(botName) != "" {
		msg = fmt.Sprintf("【%s】%s", botName, text)
	}
	for _, b := range bindings {
		if b.PushEnabled && b.Away {
			_ = gw.SendText(ctx, caller, b.ChannelID, msg)
		}
	}
}

// ActionResolved closes the action's external channel cards when it was handled
// anywhere, or expired.
func (cp *ControlPlane) ActionResolved(ctx context.Context, a agent.Action, decision, via string) {
	cp.SyncChannelActionResolved(ctx, a.ActionID, via, decision)
}

func shouldSkipChannelActionPush(a agent.Action) bool {
	switch office.CanonicalToolName(a.ToolName) {
	case office.ToolChannelConnect, office.ToolChannelPair, office.ToolAppConnect:
		return true
	}
	return false
}

func (cp *ControlPlane) pushActionToChannel(ctx context.Context, b channel.UserBinding, sessionID, botName string, a agent.Action) bool {
	gw := cp.Channels
	if gw == nil || shouldSkipChannelActionPush(a) {
		return false
	}
	if !gw.ClaimActionDelivery(ctx, a.ActionID, b.ChannelID, b.UserID, sessionID) {
		return false
	}
	caller := auth.Principal{UserID: b.UserID}
	switch a.Kind {
	case agent.ActionQuestion:
		msgID, err := gw.PushQuestion(ctx, b, channel.BuildOutboundQuestion(b, sessionID, a.ActionID, botName, agent.QuestionsOf(a)))
		if err != nil || msgID == "" {
			gw.ReleaseActionClaim(ctx, a.ActionID, b.ChannelID)
			return false
		}
		gw.SaveActionDelivery(ctx, channel.ActionDelivery{
			ActionID: a.ActionID, ChannelID: b.ChannelID, UserID: b.UserID, SessionID: sessionID,
			ExternalMessageID: msgID, Status: channel.DeliveryStatusPending,
		})
		return true
	case agent.ActionTakeover:
		notice := fmt.Sprintf("【%s】需要你在桌面端接管云电脑：%s\n完成后在远程桌面窗口点「交还控制」，我会继续。", botName, a.Reason)
		if err := gw.SendText(ctx, caller, b.ChannelID, notice); err != nil {
			gw.ReleaseActionClaim(ctx, a.ActionID, b.ChannelID)
			return false
		}
		gw.SaveActionDelivery(ctx, channel.ActionDelivery{
			ActionID: a.ActionID, ChannelID: b.ChannelID, UserID: b.UserID, SessionID: sessionID,
			Status: "notified_takeover",
		})
		return true
	default:
		msgID, err := gw.PushApproval(ctx, b, channel.OutboundPushApprovalRequest{
			SessionID: sessionID,
			ActionID:  a.ActionID,
			BotName:   botName,
			ToolName:  a.ToolName,
			Reason:    a.Reason,
			Arguments: a.Arguments,
			Tainted:   a.Tainted,
			Preview:   a.Preview,
		})
		if err != nil || msgID == "" {
			gw.ReleaseActionClaim(ctx, a.ActionID, b.ChannelID)
			return false
		}
		gw.SaveActionDelivery(ctx, channel.ActionDelivery{
			ActionID: a.ActionID, ChannelID: b.ChannelID, UserID: b.UserID, SessionID: sessionID,
			ExternalMessageID: msgID, Status: channel.DeliveryStatusPending,
		})
		return true
	}
}

// ActionCreated pushes pending actions to external channels immediately only when
// push is enabled AND (user is in away mode, delay is 0, or the user's latest
// structured activity came from that channel). Otherwise, while the user is in the App,
// the scheduler pushes only if the action remains unanswered past `push_delay_sec`.
func (cp *ControlPlane) ActionCreated(ctx context.Context, s agent.Session, botName string, a agent.Action) {
	gw := cp.Channels
	if gw == nil || shouldSkipChannelActionPush(a) {
		return
	}
	caller := s.Principal()
	bindings, err := gw.ListBoundChannels(ctx, caller)
	if err != nil || len(bindings) == 0 {
		return
	}
	for _, b := range bindings {
		if !b.PushEnabled {
			continue
		}
		if b.Away || b.PushDelaySec <= 0 || gw.IsUserActiveOnChannel(ctx, caller, b.ChannelID) {
			cp.pushActionToChannel(ctx, b, s.SessionID, botName, a)
		}
	}
}

// dispatchDelayedChannelPushes forwards still-pending approvals, questions, and
// takeovers to bound external channels once they have waited unanswered past
// the user's configured `push_delay_sec`.
func (cp *ControlPlane) dispatchDelayedChannelPushes(ctx context.Context, now time.Time) int {
	gw := cp.Channels
	if gw == nil || cp.Agent == nil {
		return 0
	}
	bindings, err := gw.ListPushEligibleBindings(ctx)
	if err != nil || len(bindings) == 0 {
		return 0
	}
	bots := cp.Bots
	nowMs := now.UnixMilli()
	pushed := 0
	for _, b := range bindings {
		acts, aerr := cp.Agent.Store().PendingActionsForUser(ctx, b.UserID)
		if aerr != nil || len(acts) == 0 {
			continue
		}
		delayMs := int64(b.PushDelaySec) * 1000
		if b.Away || delayMs < 0 {
			delayMs = 0
		}
		for _, a := range acts {
			if shouldSkipChannelActionPush(a) {
				continue
			}
			if nowMs-a.CreatedAtMs < delayMs {
				continue
			}
			botName := "VBot"
			if bots != nil {
				if bt, ok, berr := bots.GetBotBySession(ctx, a.SessionID); berr == nil && ok && strings.TrimSpace(bt.Name) != "" {
					botName = bt.Name
				}
			}
			if cp.pushActionToChannel(ctx, b, a.SessionID, botName, a) {
				pushed++
			}
		}
	}
	return pushed
}

// RunEnded updates the unread marker and schedules memory tidying.
func (cp *ControlPlane) RunEnded(ctx context.Context, s agent.Session, lastSeq uint64, spoke bool) {
	if st := cp.Bots; st != nil {
		_ = st.MarkTurnFinished(ctx, s.SessionID, lastSeq, !spoke)
	}
	if spoke {
		cp.schedulePrivateAutoTidy(ctx, s.SessionID)
	}
}

// EmitEvent appends a client event to a session's stream.
func (cp *ControlPlane) EmitEvent(ctx context.Context, sessionID, runID, kind string, payload any) {
	if cp.Agent == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	_, _ = cp.Agent.Store().AppendEvent(ctx, sessionID, runID, kind, payload)
}

// AuthorizedSession loads a session the caller owns.
func (cp *ControlPlane) AuthorizedSession(ctx context.Context, caller auth.Principal, sessionID string) (agent.Session, error) {
	if cp.Agent == nil {
		return agent.Session{}, errors.New("agent runtime unavailable")
	}
	s, err := cp.Agent.Store().GetSession(ctx, sessionID)
	if err != nil {
		return s, err
	}
	if s.UserID != caller.UserID {
		return agent.Session{}, fmt.Errorf("%w: session belongs to another user", auth.ErrForbidden)
	}
	return s, nil
}

// DeliverFromUser puts the user's message in an employee's inbox. A repeated
// clientMessageID returns the item already delivered.
func (cp *ControlPlane) DeliverFromUser(ctx context.Context, caller auth.Principal, sessionID, text string, attachments []api.AttachmentInput, clientMessageID string) (agent.InboxItem, error) {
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
