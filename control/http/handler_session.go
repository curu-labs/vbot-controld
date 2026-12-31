package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Sessions & Actions ---

type listSessionsInput struct {
	Limit int `query:"limit" minimum:"1"`
}

type SessionListBody struct {
	Sessions []api.SessionView `json:"sessions"`
}

type listSessionsOutput struct {
	Body SessionListBody
}

type sessionIDInput struct {
	ID string `path:"id" doc:"常驻会话 ID"`
}

type sessionViewOutput struct {
	Body api.SessionView
}

type sessionHistoryOutput struct {
	Body api.SessionHistoryResult
}

type SessionNotesBody struct {
	Notes        string `json:"notes"`
	NotesVersion int64  `json:"notes_version"`
}

type sessionNotesOutput struct {
	Body SessionNotesBody
}

type sessionStreamInput struct {
	ID        string `path:"id" doc:"常驻会话 ID"`
	BeforeSeq int64  `query:"before_seq"`
	RunID     string `query:"run_id"`
	Limit     int    `query:"limit" minimum:"1"`
}

type sessionStreamOutput struct {
	Body api.SessionStreamResult
}

type TurnSubmitRequest struct {
	Prompt          string                `json:"prompt"`
	Attachments     []api.AttachmentInput `json:"attachments,omitempty"`
	ClientMessageID string                `json:"client_message_id,omitempty"`
}

type submitTurnInput struct {
	ID   string `path:"id" doc:"常驻会话 ID"`
	Body TurnSubmitRequest
}

type TurnSubmitResponse struct {
	InboxID   string `json:"inbox_id"`
	MessageID string `json:"message_id"`
	Queued    bool   `json:"queued"`
}

type submitTurnOutput struct {
	Body TurnSubmitResponse
}

type UpdateQueuedMessageRequest struct {
	Prompt string `json:"prompt"`
}

type updateQueuedMessageInput struct {
	ID      string `path:"id" doc:"常驻会话 ID"`
	InboxID string `path:"inboxID"`
	Body    UpdateQueuedMessageRequest
}

type UpdateQueuedMessageBody struct {
	Updated bool `json:"updated"`
}

type updateQueuedMessageOutput struct {
	Body UpdateQueuedMessageBody
}

type sessionInboxIDInput struct {
	ID      string `path:"id" doc:"常驻会话 ID"`
	InboxID string `path:"inboxID"`
}

type RemoveQueuedMessageBody struct {
	Removed bool `json:"removed"`
}

type removeQueuedMessageOutput struct {
	Body RemoveQueuedMessageBody
}

type ClearSessionQueueBody struct {
	RemovedIDs []string `json:"removed_ids"`
}

type clearSessionQueueOutput struct {
	Body ClearSessionQueueBody
}

type SessionTaskListBody struct {
	Tasks []api.BackgroundTaskView `json:"tasks"`
}

type listSessionTasksOutput struct {
	Body SessionTaskListBody
}

type cancelSessionTaskInput struct {
	ID     string `path:"id" doc:"常驻会话 ID"`
	Handle string `path:"handle"`
}

type CancelSessionTaskBody struct {
	Cancelled bool                   `json:"cancelled"`
	Task      api.BackgroundTaskView `json:"task"`
}

type cancelSessionTaskOutput struct {
	Body CancelSessionTaskBody
}

type ApprovalRespondRequest struct {
	ActionID          string          `json:"action_id,omitempty"`
	Decision          string          `json:"decision" enum:"allow_once,allow_with_patch,allow_always,deny"`
	ModifiedArguments json.RawMessage `json:"modified_arguments,omitempty"`
	Feedback          string          `json:"feedback,omitempty"`
	RememberScope     string          `json:"remember_scope,omitempty" enum:"bot_authorization,device_rule"`
}

type approveActionInput struct {
	ActionID string `path:"actionID" doc:"待办动作 ID"`
	Body     ApprovalRespondRequest
}

type QuestionRespondRequest struct {
	ActionID string            `json:"action_id,omitempty"`
	Answers  map[string]string `json:"answers"`
	Feedback string            `json:"feedback,omitempty"`
}

type answerQuestionActionInput struct {
	ActionID string `path:"actionID" doc:"待办动作 ID"`
	Body     QuestionRespondRequest
}

type actionRespondOutput struct {
	Body api.ActionRespondResult
}

func (cp *Server) registerSessionHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listSessions",
		Method:      http.MethodGet,
		Path:        "/sessions",
		Summary:     "列出当前用户所有员工常驻会话",
		Tags:        []string{"Sessions"},
	}, cp.humaSessionList)

	huma.Register(authed, huma.Operation{
		OperationID: "getSession",
		Method:      http.MethodGet,
		Path:        "/sessions/{id}",
		Summary:     "获取单个常驻会话摘要",
		Tags:        []string{"Sessions"},
	}, cp.humaSessionGet)

	huma.Register(authed, huma.Operation{
		OperationID: "getSessionHistory",
		Method:      http.MethodGet,
		Path:        "/sessions/{id}/history",
		Summary:     "获取主聊天视图初始化快照",
		Tags:        []string{"Sessions"},
	}, cp.humaSessionHistory)

	huma.Register(authed, huma.Operation{
		OperationID: "getSessionNotes",
		Method:      http.MethodGet,
		Path:        "/sessions/{id}/notes",
		Summary:     "获取员工当前工作笔记",
		Tags:        []string{"Sessions"},
	}, cp.humaSessionNotes)

	huma.Register(authed, huma.Operation{
		OperationID: "getSessionStream",
		Method:      http.MethodGet,
		Path:        "/sessions/{id}/stream",
		Summary:     "按需展开查看完整消息流（含模型思考、工具调用明细与后台任务）",
		Tags:        []string{"Sessions"},
	}, cp.humaSessionStream)

	huma.Register(authed, huma.Operation{
		OperationID: "submitTurn",
		Method:      http.MethodPost,
		Path:        "/sessions/{id}/turns",
		Summary:     "投递用户消息至员工收件箱并唤醒 Loop",
		Tags:        []string{"Sessions"},
	}, cp.humaTurnSubmit)

	huma.Register(authed, huma.Operation{
		OperationID: "cancelTurn",
		Method:      http.MethodPost,
		Path:        "/sessions/{id}/turns/cancel",
		Summary:     "取消当前运行步（跨 Pod 生效）",
		Tags:        []string{"Sessions"},
	}, cp.humaTurnCancel)

	huma.Register(authed, huma.Operation{
		OperationID: "updateQueuedMessage",
		Method:      http.MethodPatch,
		Path:        "/sessions/{id}/queue/{inboxID}",
		Summary:     "修改未认领的排队消息文本",
		Tags:        []string{"Sessions"},
	}, cp.humaQueueUpdate)

	huma.Register(authed, huma.Operation{
		OperationID: "removeQueuedMessage",
		Method:      http.MethodDelete,
		Path:        "/sessions/{id}/queue/{inboxID}",
		Summary:     "取消尚未认领的排队消息或未来提醒",
		Tags:        []string{"Sessions"},
	}, cp.humaQueueRemove)

	huma.Register(authed, huma.Operation{
		OperationID: "clearSessionQueue",
		Method:      http.MethodDelete,
		Path:        "/sessions/{id}/queue",
		Summary:     "清空待消费的用户排队消息",
		Tags:        []string{"Sessions"},
	}, cp.humaQueueClear)

	huma.Register(authed, huma.Operation{
		OperationID: "listSessionTasks",
		Method:      http.MethodGet,
		Path:        "/sessions/{id}/tasks",
		Summary:     "查询会话最近 50 条后台任务",
		Tags:        []string{"Sessions"},
	}, cp.humaTasksList)

	huma.Register(authed, huma.Operation{
		OperationID: "cancelSessionTask",
		Method:      http.MethodPost,
		Path:        "/sessions/{id}/tasks/{handle}/cancel",
		Summary:     "取消指定后台任务",
		Tags:        []string{"Sessions"},
	}, cp.humaTasksCancel)

	huma.Register(authed, huma.Operation{
		OperationID: "approveAction",
		Method:      http.MethodPost,
		Path:        "/actions/{actionID}/approve",
		Summary:     "审批 `approval` 类型待办动作",
		Tags:        []string{"Sessions"},
	}, cp.humaApprovalRespond)

	huma.Register(authed, huma.Operation{
		OperationID: "answerQuestionAction",
		Method:      http.MethodPost,
		Path:        "/actions/{actionID}/answer",
		Summary:     "回答 `question` 类型结构化提问待办",
		Tags:        []string{"Sessions"},
	}, cp.humaQuestionRespond)
}

func (cp *Server) requireSessionHuma(ctx context.Context, rawID string) (auth.Principal, agent.Session, error) {
	if cp.Agent == nil {
		return auth.Principal{}, agent.Session{}, humaHTTPError(ctx, internalErr("agent runtime unavailable"))
	}
	caller := humaCaller(ctx)
	sessionID := strings.TrimSpace(rawID)
	if sessionID == "" {
		return auth.Principal{}, agent.Session{}, humaHTTPError(ctx, badRequestErr("missing session_id"))
	}
	s, err := cp.AuthorizedSession(ctx, caller, sessionID)
	if err != nil {
		return auth.Principal{}, agent.Session{}, humaDomainError(ctx, err)
	}
	return caller, s, nil
}

func (cp *Server) humaSessionList(ctx context.Context, in *listSessionsInput) (*listSessionsOutput, error) {
	if cp.Agent == nil {
		return nil, humaHTTPError(ctx, internalErr("agent runtime unavailable"))
	}
	caller := humaCaller(ctx)
	list, err := cp.Agent.Store().ListSessions(ctx, caller.UserID, in.Limit)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	out := make([]api.SessionView, 0, len(list))
	for _, s := range list {
		out = append(out, s.View())
	}
	return &listSessionsOutput{Body: SessionListBody{Sessions: out}}, nil
}

func (cp *Server) humaSessionGet(ctx context.Context, in *sessionIDInput) (*sessionViewOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	return &sessionViewOutput{Body: s.View()}, nil
}

func (cp *Server) humaSessionHistory(ctx context.Context, in *sessionIDInput) (*sessionHistoryOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	h, err := cp.sessionHistory(ctx, s)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &sessionHistoryOutput{Body: h}, nil
}

func (cp *Server) humaSessionNotes(ctx context.Context, in *sessionIDInput) (*sessionNotesOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	return &sessionNotesOutput{Body: SessionNotesBody{Notes: s.Notes, NotesVersion: s.NotesVersion}}, nil
}

func (cp *Server) humaSessionStream(ctx context.Context, in *sessionStreamInput) (*sessionStreamOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	res, err := cp.sessionStream(ctx, s, in.BeforeSeq, strings.TrimSpace(in.RunID), in.Limit)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &sessionStreamOutput{Body: res}, nil
}

func (cp *Server) humaTurnSubmit(ctx context.Context, in *submitTurnInput) (*submitTurnOutput, error) {
	caller, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Body.Prompt) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing prompt"))
	}
	if gw := cp.Channels; gw != nil {
		gw.RecordDesktopActivity(ctx, caller)
	}
	if bots := cp.Bots; bots != nil {
		_ = bots.ClearFirstSkillBySession(ctx, s.SessionID)
	}
	it, err := cp.DeliverFromUser(ctx, caller, s.SessionID, in.Body.Prompt, in.Body.Attachments, in.Body.ClientMessageID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &submitTurnOutput{
		Body: TurnSubmitResponse{InboxID: it.ID, MessageID: agent.MessageIDOf(it.ID), Queued: true},
	}, nil
}

func (cp *Server) humaTurnCancel(ctx context.Context, in *sessionIDInput) (*cancelledOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	return &cancelledOutput{Body: CancelledResponse{Cancelled: cp.Agent.Cancel(ctx, s.SessionID)}}, nil
}

func (cp *Server) humaQueueUpdate(ctx context.Context, in *updateQueuedMessageInput) (*updateQueuedMessageOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	inboxID := strings.TrimSpace(in.InboxID)
	if inboxID == "" || strings.TrimSpace(in.Body.Prompt) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing inbox_id or prompt"))
	}
	updated, err := cp.Agent.Store().UpdateInboxText(ctx, s.SessionID, inboxID, in.Body.Prompt)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if updated {
		cp.EmitEvent(ctx, s.SessionID, "", api.EventInboxUpdated, api.InboxUpdated{InboxID: inboxID, Prompt: in.Body.Prompt})
	}
	return &updateQueuedMessageOutput{Body: UpdateQueuedMessageBody{Updated: updated}}, nil
}

func (cp *Server) humaQueueRemove(ctx context.Context, in *sessionInboxIDInput) (*removeQueuedMessageOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	inboxID := strings.TrimSpace(in.InboxID)
	if inboxID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing inbox_id"))
	}
	removed, err := cp.Agent.Store().CancelInbox(ctx, s.SessionID, []string{inboxID})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if len(removed) > 0 {
		cp.EmitEvent(ctx, s.SessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
	}
	return &removeQueuedMessageOutput{Body: RemoveQueuedMessageBody{Removed: len(removed) > 0}}, nil
}

func (cp *Server) humaQueueClear(ctx context.Context, in *sessionIDInput) (*clearSessionQueueOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	removed, err := cp.Agent.Store().CancelInbox(ctx, s.SessionID, nil)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if len(removed) > 0 {
		cp.EmitEvent(ctx, s.SessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
	}
	if removed == nil {
		removed = []string{}
	}
	return &clearSessionQueueOutput{Body: ClearSessionQueueBody{RemovedIDs: removed}}, nil
}

func (cp *Server) humaTasksList(ctx context.Context, in *sessionIDInput) (*listSessionTasksOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	rows, err := cp.Agent.Store().ListTasks(ctx, s.SessionID, 50)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	tasks := make([]api.BackgroundTaskView, 0, len(rows))
	for _, t := range rows {
		tasks = append(tasks, t.View())
	}
	return &listSessionTasksOutput{Body: SessionTaskListBody{Tasks: tasks}}, nil
}

func (cp *Server) humaTasksCancel(ctx context.Context, in *cancelSessionTaskInput) (*cancelSessionTaskOutput, error) {
	_, s, err := cp.requireSessionHuma(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	handle := strings.TrimSpace(in.Handle)
	if handle == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing handle"))
	}
	st := cp.Agent.Store()
	t, err := st.GetTask(ctx, handle)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if t.SessionID != s.SessionID {
		return nil, humaDomainError(ctx, agent.ErrTaskNotFound)
	}
	cancelled := cp.Agent.CancelTask(ctx, t)
	current, err := st.GetTask(ctx, t.Handle)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &cancelSessionTaskOutput{Body: CancelSessionTaskBody{Cancelled: cancelled, Task: current.View()}}, nil
}

func (cp *Server) humaApprovalRespond(ctx context.Context, in *approveActionInput) (*actionRespondOutput, error) {
	if cp.Agent == nil {
		return nil, humaHTTPError(ctx, internalErr("agent runtime unavailable"))
	}
	caller := humaCaller(ctx)
	p := api.ApprovalRespondParams{
		ActionID:          in.Body.ActionID,
		Decision:          in.Body.Decision,
		ModifiedArguments: in.Body.ModifiedArguments,
		Feedback:          in.Body.Feedback,
		RememberScope:     in.Body.RememberScope,
	}
	if actionID := strings.TrimSpace(in.ActionID); actionID != "" {
		p.ActionID = actionID
	}
	res, herr := cp.respondApproval(ctx, caller, p)
	if herr != nil {
		return nil, humaHTTPError(ctx, herr)
	}
	return &actionRespondOutput{Body: res}, nil
}

func (cp *Server) humaQuestionRespond(ctx context.Context, in *answerQuestionActionInput) (*actionRespondOutput, error) {
	if cp.Agent == nil {
		return nil, humaHTTPError(ctx, internalErr("agent runtime unavailable"))
	}
	caller := humaCaller(ctx)
	actionID := strings.TrimSpace(in.ActionID)
	if actionID == "" {
		actionID = strings.TrimSpace(in.Body.ActionID)
	}
	if actionID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing action_id"))
	}
	a, herr := cp.ownedAction(ctx, caller, actionID, api.ActionQuestion)
	if herr != nil {
		return nil, humaHTTPError(ctx, herr)
	}
	if err := agent.CheckAnswers(agent.QuestionsOf(a), in.Body.Answers); err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	d := agent.Decision{Via: api.ViaDesktop, Allow: true, Answers: in.Body.Answers, Feedback: in.Body.Feedback}
	if herr := cp.respondAction(ctx, actionID, d); herr != nil {
		return nil, humaHTTPError(ctx, herr)
	}
	return &actionRespondOutput{Body: api.ActionRespondResult{OK: true, ActionID: actionID, Status: "answered"}}, nil
}

// historyLimit bounds the chat messages returned by session history.
const historyLimit = 300

// streamLimit bounds the entries returned by one session stream page.
const streamLimit = 200

func (cp *Server) sessionHistory(ctx context.Context, s agent.Session) (api.SessionHistoryResult, error) {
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

func (cp *Server) inflight(ctx context.Context, sessionID, turnID string, lastSeq uint64) *api.Inflight {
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

func (cp *Server) sessionStream(ctx context.Context, s agent.Session, beforeSeq int64, runID string, limit int) (api.SessionStreamResult, error) {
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

func (cp *Server) ownedAction(ctx context.Context, caller auth.Principal, actionID, kind string) (agent.Action, *httpError) {
	a, err := cp.Agent.Store().GetAction(ctx, actionID)
	if err != nil {
		return a, domainHTTPError(err)
	}
	if _, err := cp.AuthorizedSession(ctx, caller, a.SessionID); err != nil {
		return a, domainHTTPError(err)
	}
	if a.Kind != kind {
		return a, badRequestErr("action " + actionID + " is a " + a.Kind + ", not a " + kind)
	}
	return a, nil
}

func (cp *Server) respondApproval(ctx context.Context, caller auth.Principal, p api.ApprovalRespondParams) (api.ActionRespondResult, *httpError) {
	if p.ActionID == "" {
		return api.ActionRespondResult{}, badRequestErr("missing action_id")
	}
	switch p.Decision {
	case api.DecisionAllowOnce, api.DecisionAllowAlways, api.DecisionDeny:
	case api.DecisionAllowWithPatch:
		if len(p.ModifiedArguments) == 0 {
			return api.ActionRespondResult{}, badRequestErr("allow_with_patch needs modified_arguments")
		}
	default:
		return api.ActionRespondResult{}, badRequestErr("unknown decision " + p.Decision)
	}
	switch p.RememberScope {
	case "", api.RememberBotAuthorization, api.RememberDeviceRule:
	default:
		return api.ActionRespondResult{}, badRequestErr("unknown remember_scope " + p.RememberScope)
	}
	a, herr := cp.ownedAction(ctx, caller, p.ActionID, api.ActionApproval)
	if herr != nil {
		return api.ActionRespondResult{}, herr
	}
	if a.Tainted && (p.Decision == api.DecisionAllowAlways || p.RememberScope != "") {
		return api.ActionRespondResult{}, forbiddenErr("an action on untrusted content cannot be allowed permanently")
	}
	d := agent.Decision{Via: api.ViaDesktop, Allow: p.Decision != api.DecisionDeny, Decision: p.Decision, Feedback: p.Feedback}
	if pv := a.PreviewView(); d.Allow && pv != nil && pv.Kind == "device_call" && a.Status == "pending" {
		records, err := cp.DesktopRecords(ctx, caller)
		if err != nil {
			return api.ActionRespondResult{}, domainHTTPError(err)
		}
		for _, device := range records {
			if device.RunnerID == pv.DeviceRunnerID && device.Revision == pv.DeviceRevision && !device.Online {
				return api.ActionRespondResult{}, conflictErr("电脑已离线。待办仍保留，请连接设备后再批准。")
			}
		}
	}
	if p.Decision == api.DecisionAllowWithPatch {
		d.Args = p.ModifiedArguments
	}
	if p.RememberScope != "" && p.Decision != api.DecisionAllowAlways {
		return api.ActionRespondResult{}, badRequestErr("remember_scope requires allow_always")
	}
	if p.Decision == api.DecisionAllowAlways {
		d.Remember, herr = cp.rememberApproval(ctx, caller, a, p.RememberScope)
		if herr != nil {
			return api.ActionRespondResult{}, herr
		}
	}
	if herr := cp.respondAction(ctx, a.ActionID, d); herr != nil {
		return api.ActionRespondResult{}, herr
	}
	status := "approved"
	if !d.Allow {
		status = "denied"
	}
	return api.ActionRespondResult{OK: true, ActionID: a.ActionID, Status: status}, nil
}

func (cp *Server) respondAction(ctx context.Context, actionID string, d agent.Decision) *httpError {
	if _, err := cp.Agent.RespondAction(ctx, actionID, d); err != nil {
		if errors.Is(err, agent.ErrActionDecided) {
			return conflictErr("the action was already handled")
		}
		return domainHTTPError(err)
	}
	return nil
}
