package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

// historyLimit bounds the chat messages returned by session history.
const historyLimit = 300

// streamLimit bounds the entries returned by one session stream page.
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

func (cp *ControlPlane) requireSession(c *gin.Context) (context.Context, tenant.Principal, agent.Session, bool) {
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return nil, tenant.Principal{}, agent.Session{}, false
	}
	ctx, caller := requestContext(c)
	sessionID := strings.TrimSpace(c.Param("id"))
	if sessionID == "" {
		abortHTTPError(c, badRequestErr("missing session_id"))
		return nil, tenant.Principal{}, agent.Session{}, false
	}
	s, err := cp.authorizedSession(ctx, caller, sessionID)
	if err != nil {
		abortDomainError(c, err)
		return nil, tenant.Principal{}, agent.Session{}, false
	}
	return ctx, caller, s, true
}

func (cp *ControlPlane) handleSessionList(c *gin.Context) {
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return
	}
	ctx, caller := requestContext(c)
	limit, _, err := queryInt(c, "limit")
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	list, err := cp.Agent.Store().ListSessions(ctx, caller.OrgID, caller.UserID, limit)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	out := make([]api.SessionView, 0, len(list))
	for _, s := range list {
		out = append(out, s.View())
	}
	c.JSON(http.StatusOK, gin.H{"sessions": out})
}

func (cp *ControlPlane) handleSessionGet(c *gin.Context) {
	_, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, s.View())
}

func (cp *ControlPlane) handleSessionHistory(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	h, err := cp.sessionHistory(ctx, s)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, h)
}

func (cp *ControlPlane) handleSessionNotes(c *gin.Context) {
	_, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"notes": s.Notes, "notes_version": s.NotesVersion})
}

func (cp *ControlPlane) handleSessionStream(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	beforeSeq, _, err := queryInt64(c, "before_seq")
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	limit, _, err := queryInt(c, "limit")
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	runID := strings.TrimSpace(c.Query("run_id"))
	res, err := cp.sessionStream(ctx, s, beforeSeq, runID, limit)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *ControlPlane) handleTurnSubmit(c *gin.Context) {
	ctx, caller, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	var p struct {
		Prompt          string                `json:"prompt"`
		Attachments     []api.AttachmentInput `json:"attachments"`
		ClientMessageID string                `json:"client_message_id"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if strings.TrimSpace(p.Prompt) == "" {
		abortHTTPError(c, badRequestErr("missing prompt"))
		return
	}
	if fb := cp.Feishu; fb != nil {
		fb.ClearAwayIfActive(ctx, caller)
	}
	if bots := cp.Bots; bots != nil {
		_ = bots.ClearFirstSkillBySession(ctx, s.SessionID)
	}
	it, err := cp.deliverFromUser(ctx, caller, s.SessionID, p.Prompt, p.Attachments, p.ClientMessageID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, api.TurnSubmitResult{InboxID: it.ID, MessageID: agent.MessageIDOf(it.ID), Queued: true})
}

func (cp *ControlPlane) handleTurnCancel(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"cancelled": cp.Agent.Cancel(ctx, s.SessionID)})
}

func (cp *ControlPlane) handleQueueUpdate(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	inboxID := strings.TrimSpace(c.Param("inboxID"))
	var p struct {
		Prompt string `json:"prompt"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if inboxID == "" || strings.TrimSpace(p.Prompt) == "" {
		abortHTTPError(c, badRequestErr("missing inbox_id or prompt"))
		return
	}
	updated, err := cp.Agent.Store().UpdateInboxText(ctx, s.SessionID, inboxID, p.Prompt)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if updated {
		cp.emitEvent(ctx, s.SessionID, "", api.EventInboxUpdated, api.InboxUpdated{InboxID: inboxID, Prompt: p.Prompt})
	}
	c.JSON(http.StatusOK, gin.H{"updated": updated})
}

func (cp *ControlPlane) handleQueueRemove(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	inboxID := strings.TrimSpace(c.Param("inboxID"))
	if inboxID == "" {
		abortHTTPError(c, badRequestErr("missing inbox_id"))
		return
	}
	removed, err := cp.Agent.Store().CancelInbox(ctx, s.SessionID, []string{inboxID})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if len(removed) > 0 {
		cp.emitEvent(ctx, s.SessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
	}
	c.JSON(http.StatusOK, gin.H{"removed": len(removed) > 0})
}

func (cp *ControlPlane) handleQueueClear(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	removed, err := cp.Agent.Store().CancelInbox(ctx, s.SessionID, nil)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if len(removed) > 0 {
		cp.emitEvent(ctx, s.SessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
	}
	if removed == nil {
		removed = []string{}
	}
	c.JSON(http.StatusOK, gin.H{"removed_ids": removed})
}

func (cp *ControlPlane) handleTasksList(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	rows, err := cp.Agent.Store().ListTasks(ctx, s.SessionID, 50)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	tasks := make([]api.BackgroundTaskView, 0, len(rows))
	for _, t := range rows {
		tasks = append(tasks, t.View())
	}
	c.JSON(http.StatusOK, gin.H{"tasks": tasks})
}

func (cp *ControlPlane) handleTasksCancel(c *gin.Context) {
	ctx, _, s, ok := cp.requireSession(c)
	if !ok {
		return
	}
	handle := strings.TrimSpace(c.Param("handle"))
	if handle == "" {
		abortHTTPError(c, badRequestErr("missing handle"))
		return
	}
	st := cp.Agent.Store()
	t, err := st.GetTask(ctx, handle)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if t.SessionID != s.SessionID {
		abortDomainError(c, agent.ErrTaskNotFound)
		return
	}
	cancelled := cp.Agent.CancelTask(ctx, t)
	current, err := st.GetTask(ctx, t.Handle)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cancelled": cancelled, "task": current.View()})
}

func (cp *ControlPlane) handleApprovalRespond(c *gin.Context) {
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return
	}
	ctx, caller := requestContext(c)
	var p api.ApprovalRespondParams
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if actionID := strings.TrimSpace(c.Param("actionID")); actionID != "" {
		p.ActionID = actionID
	}
	res, herr := cp.respondApproval(ctx, caller, p)
	if herr != nil {
		abortHTTPError(c, herr)
		return
	}
	c.JSON(http.StatusOK, res)
}

func (cp *ControlPlane) handleQuestionRespond(c *gin.Context) {
	if cp.Agent == nil {
		abortHTTPError(c, internalErr("agent runtime unavailable"))
		return
	}
	ctx, caller := requestContext(c)
	var p api.QuestionRespondParams
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if actionID := strings.TrimSpace(c.Param("actionID")); actionID != "" {
		p.ActionID = actionID
	}
	if p.ActionID == "" {
		abortHTTPError(c, badRequestErr("missing action_id"))
		return
	}
	a, herr := cp.ownedAction(ctx, caller, p.ActionID, api.ActionQuestion)
	if herr != nil {
		abortHTTPError(c, herr)
		return
	}
	if err := agent.CheckAnswers(agent.QuestionsOf(a), p.Answers); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	d := agent.Decision{Via: api.ViaDesktop, Allow: true, Answers: p.Answers, Feedback: p.Feedback}
	if herr := cp.respondAction(ctx, p.ActionID, d); herr != nil {
		abortHTTPError(c, herr)
		return
	}
	c.JSON(http.StatusOK, api.ActionRespondResult{OK: true, ActionID: p.ActionID, Status: "answered"})
}

func (cp *ControlPlane) ownedAction(ctx context.Context, caller tenant.Principal, actionID, kind string) (agent.Action, *httpError) {
	a, err := cp.Agent.Store().GetAction(ctx, actionID)
	if err != nil {
		return a, domainHTTPError(err)
	}
	if _, err := cp.authorizedSession(ctx, caller, a.SessionID); err != nil {
		return a, domainHTTPError(err)
	}
	if a.Kind != kind {
		return a, badRequestErr("action " + actionID + " is a " + a.Kind + ", not a " + kind)
	}
	return a, nil
}

func (cp *ControlPlane) respondApproval(ctx context.Context, caller tenant.Principal, p api.ApprovalRespondParams) (any, *httpError) {
	if p.ActionID == "" {
		return nil, badRequestErr("missing action_id")
	}
	switch p.Decision {
	case api.DecisionAllowOnce, api.DecisionAllowAlways, api.DecisionDeny:
	case api.DecisionAllowWithPatch:
		if len(p.ModifiedArguments) == 0 {
			return nil, badRequestErr("allow_with_patch needs modified_arguments")
		}
	default:
		return nil, badRequestErr("unknown decision " + p.Decision)
	}
	switch p.RememberScope {
	case "", api.RememberBotAuthorization, api.RememberDeviceRule:
	default:
		return nil, badRequestErr("unknown remember_scope " + p.RememberScope)
	}
	a, herr := cp.ownedAction(ctx, caller, p.ActionID, api.ActionApproval)
	if herr != nil {
		return nil, herr
	}
	if a.Tainted && (p.Decision == api.DecisionAllowAlways || p.RememberScope != "") {
		return nil, forbiddenErr("an action on untrusted content cannot be allowed permanently")
	}
	d := agent.Decision{Via: api.ViaDesktop, Allow: p.Decision != api.DecisionDeny, Decision: p.Decision, Feedback: p.Feedback}
	if pv := a.PreviewView(); d.Allow && pv != nil && pv.Kind == "device_call" && a.Status == "pending" {
		records, err := cp.desktopRecords(ctx, caller)
		if err != nil {
			return nil, domainHTTPError(err)
		}
		for _, device := range records {
			if device.RunnerID == pv.DeviceRunnerID && device.Revision == pv.DeviceRevision && !device.Online {
				return nil, conflictErr("电脑已离线。待办仍保留，请连接设备后再批准。")
			}
		}
	}
	if p.Decision == api.DecisionAllowWithPatch {
		d.Args = p.ModifiedArguments
	}
	if p.RememberScope != "" && p.Decision != api.DecisionAllowAlways {
		return nil, badRequestErr("remember_scope requires allow_always")
	}
	if p.Decision == api.DecisionAllowAlways {
		d.Remember, herr = cp.rememberApproval(ctx, caller, a, p.RememberScope)
		if herr != nil {
			return nil, herr
		}
	}
	if herr := cp.respondAction(ctx, a.ActionID, d); herr != nil {
		return nil, herr
	}
	status := "approved"
	if !d.Allow {
		status = "denied"
	}
	return api.ActionRespondResult{OK: true, ActionID: a.ActionID, Status: status}, nil
}

func (cp *ControlPlane) respondAction(ctx context.Context, actionID string, d agent.Decision) *httpError {
	if _, err := cp.Agent.RespondAction(ctx, actionID, d); err != nil {
		if errors.Is(err, agent.ErrActionDecided) {
			return conflictErr("the action was already handled")
		}
		return domainHTTPError(err)
	}
	return nil
}
