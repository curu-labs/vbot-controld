package transport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Client RPCs on an employee's resident session (contract C2 §2.2 (1)–(2)).
// The chat view is the send exchange between the user and the employee;
// thoughts, tools and colleague messages stay in the stream (design §7).

// historyLimit bounds the chat messages returned by session.history.
const historyLimit = 300

// streamLimit bounds the entries returned by one session.stream page.
const streamLimit = 200

func (cp *ControlPlane) sessionHistory(ctx context.Context, s agent.Session) (api.SessionHistoryResult, error) {
	st := cp.Agent.Store()
	id := s.SessionID
	out := api.SessionHistoryResult{
		Session: s.View(), Notes: s.Notes, NotesVersion: s.NotesVersion,
		Messages: []api.ChatMessageView{}, PendingActions: []api.PendingActionView{},
		Queue: []api.QueuedInboxView{}, Reminders: []api.ReminderView{}, Tasks: []api.BackgroundTaskView{},
	}
	lastSeq, err := st.LatestEventSeq(ctx, id)
	if err != nil {
		return out, err
	}
	out.LastSeq = lastSeq
	msgs, err := st.ListMessages(ctx, id, agent.SenderUser, "", 0, historyLimit)
	if err != nil {
		return out, err
	}
	for _, m := range msgs {
		out.Messages = append(out.Messages, m.View())
	}
	items, err := st.PendingInbox(ctx, id)
	if err != nil {
		return out, err
	}
	now := time.Now().UnixMilli()
	for _, it := range items {
		switch {
		case it.Kind == agent.KindReminder && it.DeliverAtMs > now:
			out.Reminders = append(out.Reminders, it.ReminderView())
		case it.Kind == agent.KindMessage && it.Sender == agent.SenderUser:
			out.Queue = append(out.Queue, api.QueuedInboxView{InboxID: it.ID, Prompt: it.Text, CreatedAtMs: it.CreatedAtMs})
		}
	}
	acts, err := st.PendingActions(ctx, id)
	if err != nil {
		return out, err
	}
	for _, a := range acts {
		out.PendingActions = append(out.PendingActions, a.View())
	}
	tasks, err := st.ListTasks(ctx, id, 20)
	if err != nil {
		return out, err
	}
	for _, t := range tasks {
		out.Tasks = append(out.Tasks, t.View())
	}
	if s.Status == agent.SessionRunning && s.ActiveRunID != "" {
		out.Inflight = cp.inflight(ctx, id, s.ActiveRunID, lastSeq)
	}
	return out, nil
}

// inflight rebuilds the running turn's activity line and the message being
// streamed, from the events of that turn still on the bus. Every streamed
// delta takes a seq, so it reads from the turn's start, not a fixed window.
func (cp *ControlPlane) inflight(ctx context.Context, sessionID, turnID string, lastSeq uint64) *api.Inflight {
	in := &api.Inflight{TurnID: turnID}
	from := uint64(0)
	if start := cp.Agent.Store().TurnStartSeq(ctx, sessionID, turnID); start > 0 {
		from = start - 1
	} else if lastSeq > 500 {
		from = lastSeq - 500
	}
	evs, err := cp.Agent.Store().ListEventsSince(ctx, sessionID, from)
	if err != nil {
		return in
	}
	var draft *api.StreamingMessage
	for _, e := range evs {
		if e.TurnID != turnID {
			continue
		}
		switch e.Kind {
		case api.EventActivity:
			var a api.Activity
			if json.Unmarshal(e.Payload, &a) == nil {
				in.Activity = &api.InflightActivity{TurnID: a.TurnID, Step: a.Step, Phase: a.Phase}
			}
		case api.EventMessageDelta:
			var d api.MessageDelta
			if json.Unmarshal(e.Payload, &d) != nil {
				continue
			}
			if draft == nil || draft.MessageID != d.MessageID {
				draft = &api.StreamingMessage{MessageID: d.MessageID}
			}
			draft.Text += d.Delta
		case api.EventMessage:
			var m api.Message
			if json.Unmarshal(e.Payload, &m) == nil && draft != nil && m.ID == draft.MessageID {
				draft = nil
			}
		}
	}
	in.StreamingMessage = draft
	return in
}

// sessionStream is one page of the full stream for the expanded view.
func (cp *ControlPlane) sessionStream(ctx context.Context, s agent.Session, beforeSeq int64, runID string, limit int) (api.SessionStreamResult, error) {
	st := cp.Agent.Store()
	out := api.SessionStreamResult{Entries: []api.StreamEntryView{}, Tasks: []api.BackgroundTaskView{}, WindowStartSeq: s.WindowStartSeq}
	if limit <= 0 || limit > streamLimit {
		limit = streamLimit
	}
	entries, err := st.ListEntriesBefore(ctx, s.SessionID, beforeSeq, runID, limit)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		out.Entries = append(out.Entries, e.View())
	}
	tasks, err := st.ListTasks(ctx, s.SessionID, 50)
	if err != nil {
		return out, err
	}
	for _, t := range tasks {
		out.Tasks = append(out.Tasks, t.View())
	}
	return out, nil
}

func invalidParams(msg string) *protocol.RpcError {
	return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: msg}
}

func decodeParams(params json.RawMessage, v any) *protocol.RpcError {
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	if err := json.Unmarshal(params, v); err != nil {
		return invalidParams(err.Error())
	}
	return nil
}

func (cp *ControlPlane) handleSessionRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError) {
	if cp.Agent == nil {
		return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "agent runtime unavailable"}
	}
	st := cp.Agent.Store()

	switch method {
	case "session.list":
		var p struct {
			Limit int `json:"limit,omitempty"`
		}
		if e := decodeParams(params, &p); e != nil {
			return nil, e
		}
		list, err := st.ListSessions(ctx, caller.OrgID, caller.UserID, p.Limit)
		if err != nil {
			return nil, mapDomainError(err)
		}
		out := make([]api.SessionView, 0, len(list))
		for _, s := range list {
			out = append(out, s.View())
		}
		return map[string]any{"sessions": out}, nil

	case "approval.respond":
		var p api.ApprovalRespondParams
		if e := decodeParams(params, &p); e != nil {
			return nil, e
		}
		return cp.respondApproval(ctx, caller, p)

	case "question.respond":
		var p api.QuestionRespondParams
		if e := decodeParams(params, &p); e != nil {
			return nil, e
		}
		if p.ActionID == "" {
			return nil, invalidParams("missing action_id")
		}
		a, rpcErr := cp.ownedAction(ctx, caller, p.ActionID, api.ActionQuestion)
		if rpcErr != nil {
			return nil, rpcErr
		}
		if err := agent.CheckAnswers(agent.QuestionsOf(a), p.Answers); err != nil {
			return nil, invalidParams(err.Error())
		}
		d := agent.Decision{Via: api.ViaDesktop, Allow: true, Answers: p.Answers, Feedback: p.Feedback}
		if rpcErr := cp.respondAction(ctx, p.ActionID, d); rpcErr != nil {
			return nil, rpcErr
		}
		return api.ActionRespondResult{OK: true, ActionID: p.ActionID, Status: "answered"}, nil
	}

	// The rest address one session.
	var p struct {
		SessionID       string                `json:"session_id"`
		Prompt          string                `json:"prompt"`
		Attachments     []api.AttachmentInput `json:"attachments"`
		ClientMessageID string                `json:"client_message_id"`
		InboxID         string                `json:"inbox_id"`
		Handle          string                `json:"handle"`
		BeforeSeq       int64                 `json:"before_seq"`
		RunID           string                `json:"run_id"`
		Limit           int                   `json:"limit"`
	}
	if e := decodeParams(params, &p); e != nil {
		return nil, e
	}
	if p.SessionID == "" {
		return nil, invalidParams("missing session_id")
	}
	s, err := cp.authorizedSession(ctx, caller, p.SessionID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	id := s.SessionID

	switch method {
	case "session.get":
		return s.View(), nil

	case "session.history":
		h, err := cp.sessionHistory(ctx, s)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return h, nil

	case "session.notes":
		return map[string]any{"notes": s.Notes, "notes_version": s.NotesVersion}, nil

	case "session.stream":
		res, err := cp.sessionStream(ctx, s, p.BeforeSeq, p.RunID, p.Limit)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return res, nil

	case "turn.submit":
		if strings.TrimSpace(p.Prompt) == "" {
			return nil, invalidParams("missing prompt")
		}
		if fb := cp.ensureFeishuBridge(); fb != nil {
			fb.ClearAwayIfActive(ctx, caller)
		}
		if bots := cp.ensureBotStore(); bots != nil {
			_ = bots.ClearFirstSkillBySession(ctx, id)
		}
		it, err := cp.deliverFromUser(ctx, caller, id, p.Prompt, p.Attachments, p.ClientMessageID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return api.TurnSubmitResult{InboxID: it.ID, MessageID: agent.MessageIDOf(it.ID), Queued: true}, nil

	case "turn.cancel":
		return map[string]any{"cancelled": cp.Agent.Cancel(ctx, id)}, nil

	case "queue.remove", "queue.clear":
		var ids []string
		if method == "queue.remove" {
			if p.InboxID == "" {
				return nil, invalidParams("missing inbox_id")
			}
			ids = []string{p.InboxID}
		}
		removed, err := st.CancelInbox(ctx, id, ids)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if len(removed) > 0 {
			cp.emitEvent(ctx, id, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
		}
		if method == "queue.remove" {
			return map[string]any{"removed": len(removed) > 0}, nil
		}
		if removed == nil {
			removed = []string{}
		}
		return map[string]any{"removed_ids": removed}, nil

	case "queue.update":
		if p.InboxID == "" || strings.TrimSpace(p.Prompt) == "" {
			return nil, invalidParams("missing inbox_id or prompt")
		}
		updated, err := st.UpdateInboxText(ctx, id, p.InboxID, p.Prompt)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if updated {
			cp.emitEvent(ctx, id, "", api.EventInboxUpdated, api.InboxUpdated{InboxID: p.InboxID, Prompt: p.Prompt})
		}
		return map[string]any{"updated": updated}, nil

	case "tasks.list":
		rows, err := st.ListTasks(ctx, id, 50)
		if err != nil {
			return nil, mapDomainError(err)
		}
		tasks := make([]api.BackgroundTaskView, 0, len(rows))
		for _, t := range rows {
			tasks = append(tasks, t.View())
		}
		return map[string]any{"tasks": tasks}, nil

	case "tasks.cancel":
		if p.Handle == "" {
			return nil, invalidParams("missing handle")
		}
		t, err := st.GetTask(ctx, p.Handle)
		if err != nil {
			return nil, mapDomainError(err)
		}
		if t.SessionID != id {
			return nil, mapDomainError(agent.ErrTaskNotFound)
		}
		cancelled := cp.Agent.CancelTask(ctx, t)
		current, err := st.GetTask(ctx, t.Handle)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return map[string]any{"cancelled": cancelled, "task": current.View()}, nil
	}
	return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
}

// ownedAction loads a pending action of the caller and checks its kind.
func (cp *ControlPlane) ownedAction(ctx context.Context, caller tenant.Principal, actionID, kind string) (agent.Action, *protocol.RpcError) {
	a, err := cp.Agent.Store().GetAction(ctx, actionID)
	if err != nil {
		return a, mapDomainError(err)
	}
	if _, err := cp.authorizedSession(ctx, caller, a.SessionID); err != nil {
		return a, mapDomainError(err)
	}
	if a.Kind != kind {
		return a, invalidParams("action " + actionID + " is a " + a.Kind + ", not a " + kind)
	}
	return a, nil
}

// respondApproval validates both the decision and any requested standing permission.
func (cp *ControlPlane) respondApproval(ctx context.Context, caller tenant.Principal, p api.ApprovalRespondParams) (any, *protocol.RpcError) {
	if p.ActionID == "" {
		return nil, invalidParams("missing action_id")
	}
	switch p.Decision {
	case api.DecisionAllowOnce, api.DecisionAllowAlways, api.DecisionDeny:
	case api.DecisionAllowWithPatch:
		if len(p.ModifiedArguments) == 0 {
			return nil, invalidParams("allow_with_patch needs modified_arguments")
		}
	default:
		return nil, invalidParams("unknown decision " + p.Decision)
	}
	switch p.RememberScope {
	case "", api.RememberBotAuthorization, api.RememberDeviceRule:
	default:
		return nil, invalidParams("unknown remember_scope " + p.RememberScope)
	}
	a, rpcErr := cp.ownedAction(ctx, caller, p.ActionID, api.ActionApproval)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if a.Tainted && (p.Decision == api.DecisionAllowAlways || p.RememberScope != "") {
		return nil, &protocol.RpcError{Code: CodeForbidden, Message: "an action on untrusted content cannot be allowed permanently"}
	}
	d := agent.Decision{Via: api.ViaDesktop, Allow: p.Decision != api.DecisionDeny, Decision: p.Decision, Feedback: p.Feedback}
	if pv := a.PreviewView(); d.Allow && pv != nil && pv.Kind == "device_call" && a.Status == "pending" {
		records, err := cp.desktopRecords(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err)
		}
		for _, device := range records {
			if device.RunnerID == pv.DeviceRunnerID && device.Revision == pv.DeviceRevision && !device.Online {
				return nil, &protocol.RpcError{Code: api.CodeConflict, Message: "电脑已离线。待办仍保留，请连接设备后再批准。"}
			}
		}
	}
	if p.Decision == api.DecisionAllowWithPatch {
		d.Args = p.ModifiedArguments
	}
	if p.RememberScope != "" && p.Decision != api.DecisionAllowAlways {
		return nil, invalidParams("remember_scope requires allow_always")
	}
	if p.Decision == api.DecisionAllowAlways {
		d.Remember, rpcErr = cp.rememberApproval(ctx, caller, a, p.RememberScope)
		if rpcErr != nil {
			return nil, rpcErr
		}
	}
	if rpcErr := cp.respondAction(ctx, a.ActionID, d); rpcErr != nil {
		return nil, rpcErr
	}
	status := "approved"
	if !d.Allow {
		status = "denied"
	}
	return api.ActionRespondResult{OK: true, ActionID: a.ActionID, Status: status}, nil
}

// respondAction answers a pending action; the runtime's ActionResolved hook
// closes its cards on the other channels.
func (cp *ControlPlane) respondAction(ctx context.Context, actionID string, d agent.Decision) *protocol.RpcError {
	if _, err := cp.Agent.RespondAction(ctx, actionID, d); err != nil {
		if errors.Is(err, agent.ErrActionDecided) {
			return &protocol.RpcError{Code: CodeConflict, Message: "the action was already handled"}
		}
		return mapDomainError(err)
	}
	return nil
}
