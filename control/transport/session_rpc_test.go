package transport

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// sessionRPCHarness is an employee session of alice plus helpers for the C2
// session RPCs.
type sessionRPCHarness struct {
	t     *testing.T
	cp    *ControlPlane
	st    *agent.Store
	sid   string
	alice string
	bob   string
}

func newSessionRPCHarness(t *testing.T) *sessionRPCHarness {
	t.Helper()
	authn := tenant.NewAuthenticator("")
	cp := newTestCP(t, noopProvider{}, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	cp.HubDir = resolveTestHubDir(t)
	created := callRPC(t, cp.Handler(), "org_acme:user_alice", "bot.create", map[string]any{"name": "周报助理"})
	var b bot.Bot
	if created.Error != nil || json.Unmarshal(created.Result, &b) != nil || b.SessionID == "" {
		t.Fatalf("bot.create = %+v", created)
	}
	st := cp.Agent.Store()
	waitSessionIdle(t, cp, b.SessionID)
	return &sessionRPCHarness{t: t, cp: cp, st: st, sid: b.SessionID, alice: "org_acme:user_alice", bob: "org_acme:user_bob"}
}

func (h *sessionRPCHarness) call(token, method string, params any) protocol.RawFrame {
	h.t.Helper()
	return callRPC(h.t, h.cp.Handler(), token, method, params)
}

// ok calls as alice and decodes the result into out.
func (h *sessionRPCHarness) ok(method string, params, out any) {
	h.t.Helper()
	f := h.call(h.alice, method, params)
	if f.Error != nil {
		h.t.Fatalf("%s failed: %+v", method, f.Error)
	}
	if out != nil {
		if err := json.Unmarshal(f.Result, out); err != nil {
			h.t.Fatalf("decode %s result %s: %v", method, f.Result, err)
		}
	}
}

// fails calls as token and expects the given error code.
func (h *sessionRPCHarness) fails(token string, code int, method string, params any) {
	h.t.Helper()
	f := h.call(token, method, params)
	if f.Error == nil || f.Error.Code != code {
		h.t.Fatalf("%s %v: want error %d, got %+v (result %s)", method, params, code, f.Error, f.Result)
	}
}

// event returns the payload of the last persisted event of kind.
func (h *sessionRPCHarness) event(kind string) json.RawMessage {
	h.t.Helper()
	evs, err := h.st.ListEventsSince(context.Background(), h.sid, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == kind {
			return evs[i].Payload
		}
	}
	h.t.Fatalf("no %s event in %+v", kind, evs)
	return nil
}

// turn.submit queues the message in the inbox and is idempotent by
// client_message_id; the chat view is the send exchange.
func TestSessionRPC_TurnSubmitIdempotentAndChatView(t *testing.T) {
	h := newSessionRPCHarness(t)

	h.fails(h.alice, api.CodeInvalidParams, "turn.submit", map[string]any{"session_id": h.sid, "prompt": "  "})
	h.fails(h.alice, api.CodeInvalidParams, "turn.submit", map[string]any{"prompt": "no session"})

	params := map[string]any{"session_id": h.sid, "prompt": "整理一下周报", "client_message_id": "cm_1",
		"attachments": []map[string]any{{"name": "report.xlsx", "path": "/workspace/report.xlsx", "size_bytes": 2048}}}
	var first, again api.TurnSubmitResult
	h.ok("turn.submit", params, &first)
	if first.InboxID == "" || first.MessageID != "m_"+first.InboxID || !first.Queued {
		t.Fatalf("turn.submit = %+v", first)
	}
	h.ok("turn.submit", params, &again)
	if again != first {
		t.Fatalf("repeated client_message_id must return the same inbox item: %+v vs %+v", again, first)
	}
	waitSessionIdle(t, h.cp, h.sid)

	var hist api.SessionHistoryResult
	h.ok("session.history", map[string]any{"session_id": h.sid}, &hist)
	if len(hist.Messages) != 1 {
		t.Fatalf("expected one chat message, got %+v", hist.Messages)
	}
	m := hist.Messages[0]
	if m.ID != first.MessageID || m.SessionID != h.sid || m.Direction != "in" || m.Peer != "user" || m.Text != "整理一下周报" ||
		len(m.Attachments) != 1 || m.Attachments[0].Kind != "file" || m.Attachments[0].Path != "/workspace/report.xlsx" || m.Attachments[0].SizeBytes != 2048 {
		t.Fatalf("unexpected chat message: %+v", m)
	}

	// The message event carries the same message, with its inbox id.
	var ev api.Message
	if err := json.Unmarshal(h.event(api.EventMessage), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.ID != first.MessageID || ev.InboxID != first.InboxID || ev.Direction != "in" || ev.Peer != "user" || ev.Text != "整理一下周报" || len(ev.Attachments) != 1 {
		t.Fatalf("unexpected message event: %+v", ev)
	}

	// The run that consumed it ends with turn_completed{turn_id, spoke}.
	var done api.TurnCompleted
	if err := json.Unmarshal(h.event(api.EventTurnCompleted), &done); err != nil || done.TurnID == "" || done.Spoke {
		t.Fatalf("unexpected turn_completed: %+v (%v)", done, err)
	}

	// The expanded view pages the full stream, which includes the inbox entry.
	var stream api.SessionStreamResult
	h.ok("session.stream", map[string]any{"session_id": h.sid}, &stream)
	if len(stream.Entries) == 0 || stream.Tasks == nil {
		t.Fatalf("unexpected session.stream: %+v", stream)
	}
	found := false
	for _, e := range stream.Entries {
		var text strings.Builder
		for _, b := range e.Blocks {
			text.WriteString(b.Text)
		}
		if e.Kind == "inbox" && strings.Contains(text.String(), "整理一下周报") && strings.Contains(text.String(), "report.xlsx") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the user's message (with its attachment) in the stream, got %+v", stream.Entries)
	}

	var notes struct {
		Notes        string `json:"notes"`
		NotesVersion *int64 `json:"notes_version"`
	}
	h.ok("session.notes", map[string]any{"session_id": h.sid}, &notes)
	if notes.NotesVersion == nil {
		t.Fatalf("session.notes must carry notes_version")
	}
}

// queue.update / queue.remove / queue.clear address unclaimed inbox items by
// inbox_id and report inbox_updated / messages_cancelled.
func TestSessionRPC_QueueByInboxID(t *testing.T) {
	h := newSessionRPCHarness(t)
	ctx := context.Background()
	later := time.Now().Add(time.Hour).UnixMilli()
	enqueue := func(kind, text string) agent.InboxItem {
		t.Helper()
		it, _, err := h.st.Enqueue(ctx, agent.InboxItem{SessionID: h.sid, Kind: kind, Sender: agent.SenderUser, Text: text, DeliverAtMs: later})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	a, b, c := enqueue(agent.KindMessage, "first"), enqueue(agent.KindMessage, "second"), enqueue(agent.KindMessage, "third")

	h.fails(h.alice, api.CodeInvalidParams, "queue.update", map[string]any{"session_id": h.sid, "prompt": "x"})
	h.fails(h.bob, api.CodeForbidden, "queue.update", map[string]any{"session_id": h.sid, "inbox_id": a.ID, "prompt": "hijack"})

	var upd struct {
		Updated bool `json:"updated"`
	}
	h.ok("queue.update", map[string]any{"session_id": h.sid, "inbox_id": a.ID, "prompt": "first, edited"}, &upd)
	if !upd.Updated {
		t.Fatalf("queue.update did not update")
	}
	var iu api.InboxUpdated
	if err := json.Unmarshal(h.event(api.EventInboxUpdated), &iu); err != nil || iu.InboxID != a.ID || iu.Prompt != "first, edited" {
		t.Fatalf("unexpected inbox_updated: %+v (%v)", iu, err)
	}

	var rem struct {
		Removed bool `json:"removed"`
	}
	h.ok("queue.remove", map[string]any{"session_id": h.sid, "inbox_id": b.ID}, &rem)
	if !rem.Removed {
		t.Fatalf("queue.remove did not remove")
	}
	var mc api.MessagesCancelled
	if err := json.Unmarshal(h.event(api.EventMessagesCancelled), &mc); err != nil || len(mc.InboxIDs) != 1 || mc.InboxIDs[0] != b.ID {
		t.Fatalf("unexpected messages_cancelled: %+v (%v)", mc, err)
	}

	var hist api.SessionHistoryResult
	h.ok("session.history", map[string]any{"session_id": h.sid}, &hist)
	if len(hist.Queue) != 2 || hist.Queue[0].InboxID != a.ID || hist.Queue[0].Prompt != "first, edited" || hist.Queue[1].InboxID != c.ID {
		t.Fatalf("unexpected queue: %+v", hist.Queue)
	}

	var cleared struct {
		RemovedIDs []string `json:"removed_ids"`
	}
	h.ok("queue.clear", map[string]any{"session_id": h.sid}, &cleared)
	if len(cleared.RemovedIDs) != 2 {
		t.Fatalf("queue.clear = %+v", cleared)
	}
	h.ok("session.history", map[string]any{"session_id": h.sid}, &hist)
	if len(hist.Queue) != 0 {
		t.Fatalf("expected an empty queue after clear, got %+v", hist.Queue)
	}
}

// approval.respond and question.respond only answer their own kind, enforce
// the taint rule and report already-decided actions as conflicts.
func TestSessionRPC_RespondActionContract(t *testing.T) {
	h := newSessionRPCHarness(t)
	ctx := context.Background()
	create := func(a agent.Action) agent.Action {
		t.Helper()
		a.SessionID = h.sid
		out, err := h.st.CreateAction(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	approval := create(agent.Action{Kind: agent.ActionApproval, ToolCallID: "call_1", ToolName: "send_mail", Arguments: json.RawMessage(`{"to":"a@b.c"}`), Reason: "external"})
	tainted := create(agent.Action{Kind: agent.ActionApproval, ToolCallID: "call_2", ToolName: "send_mail", Arguments: json.RawMessage(`{"to":"x@y.z"}`), Reason: "external", Tainted: true})
	question := create(agent.Action{Kind: agent.ActionQuestion, ToolCallID: "call_3", ToolName: "AskUserQuestion",
		Preview: json.RawMessage(`{"kind":"questions","questions":[{"id":"day","question":"哪天？","input_type":"date"}]}`)})

	// pending.list shows all three with the C2 item shape.
	var pending struct {
		Items []api.PendingActionItem `json:"items"`
	}
	h.ok("pending.list", map[string]any{}, &pending)
	kinds := map[string]string{}
	for _, it := range pending.Items {
		kinds[it.ActionID] = it.Kind
		if it.SessionID != h.sid {
			t.Fatalf("unexpected pending item: %+v", it)
		}
		if it.ActionID == question.ActionID && (it.Preview == nil || len(it.Preview.Questions) != 1 || it.Preview.Questions[0].InputType != api.InputDate) {
			t.Fatalf("expected the question preview, got %+v", it.Preview)
		}
		if it.ActionID == tainted.ActionID && !it.Tainted {
			t.Fatalf("expected the tainted flag on %+v", it)
		}
	}
	if len(pending.Items) != 3 || kinds[approval.ActionID] != api.ActionApproval || kinds[question.ActionID] != api.ActionQuestion {
		t.Fatalf("unexpected pending.list: %+v", pending.Items)
	}

	// Parameter and kind errors.
	h.fails(h.alice, api.CodeInvalidParams, "approval.respond", map[string]any{"decision": "allow_once"})
	h.fails(h.alice, api.CodeInvalidParams, "approval.respond", map[string]any{"action_id": approval.ActionID, "decision": "approve"})
	h.fails(h.alice, api.CodeInvalidParams, "approval.respond", map[string]any{"action_id": approval.ActionID, "decision": "allow_with_patch"})
	h.fails(h.alice, api.CodeInvalidParams, "approval.respond", map[string]any{"action_id": approval.ActionID, "decision": "allow_once", "remember_scope": "forever"})
	h.fails(h.alice, api.CodeInvalidParams, "approval.respond", map[string]any{"action_id": question.ActionID, "decision": "allow_once"})
	h.fails(h.alice, api.CodeInvalidParams, "question.respond", map[string]any{"action_id": approval.ActionID, "answers": map[string]string{"day": "2026-12-12"}})
	h.fails(h.alice, api.CodeNotFound, "approval.respond", map[string]any{"action_id": "act_missing", "decision": "deny"})
	h.fails(h.alice, api.CodeNotFound, "question.respond", map[string]any{"action_id": "act_missing", "answers": map[string]string{}})

	// Another user cannot answer.
	h.fails(h.bob, api.CodeForbidden, "approval.respond", map[string]any{"action_id": approval.ActionID, "decision": "allow_once"})
	h.fails(h.bob, api.CodeForbidden, "question.respond", map[string]any{"action_id": question.ActionID, "answers": map[string]string{"day": "2026-12-12"}})

	// An action on untrusted content can never be allowed permanently.
	h.fails(h.alice, api.CodeForbidden, "approval.respond", map[string]any{"action_id": tainted.ActionID, "decision": "allow_always"})
	h.fails(h.alice, api.CodeForbidden, "approval.respond", map[string]any{"action_id": tainted.ActionID, "decision": "allow_once", "remember_scope": "device_rule"})
	if a, _ := h.st.GetAction(ctx, tainted.ActionID); a.Status != "pending" {
		t.Fatalf("a refused response must leave the action pending, got %q", a.Status)
	}

	// Deny, then the same action again is a conflict.
	var res api.ActionRespondResult
	h.ok("approval.respond", map[string]any{"action_id": tainted.ActionID, "decision": "deny", "feedback": "不要发"}, &res)
	if !res.OK || res.ActionID != tainted.ActionID || res.Status != "denied" {
		t.Fatalf("approval.respond deny = %+v", res)
	}
	var resolved api.ApprovalResolved
	if err := json.Unmarshal(h.event(api.EventApprovalResolved), &resolved); err != nil ||
		resolved.ActionID != tainted.ActionID || resolved.ToolCallID != "call_2" || resolved.Decision != api.DecisionDeny || resolved.Via != api.ViaDesktop {
		t.Fatalf("unexpected approval_resolved: %+v (%v)", resolved, err)
	}
	h.fails(h.alice, api.CodeConflict, "approval.respond", map[string]any{"action_id": tainted.ActionID, "decision": "allow_once"})

	// Answer the question.
	h.ok("question.respond", map[string]any{"action_id": question.ActionID, "answers": map[string]string{"day": "2026-12-12"}}, &res)
	if !res.OK || res.ActionID != question.ActionID || res.Status != "answered" {
		t.Fatalf("question.respond = %+v", res)
	}
	var answered api.QuestionAnswered
	if err := json.Unmarshal(h.event(api.EventQuestionAnswered), &answered); err != nil || answered.ActionID != question.ActionID ||
		answered.ToolCallID != "call_3" || answered.Answers["day"] != "2026-12-12" || answered.Decision != "answered" || answered.Via != api.ViaDesktop {
		t.Fatalf("unexpected question_answered: %+v (%v)", answered, err)
	}
	h.fails(h.alice, api.CodeConflict, "question.respond", map[string]any{"action_id": question.ActionID, "answers": map[string]string{"day": "2026-12-13"}})
	waitSessionIdle(t, h.cp, h.sid)

	var hist api.SessionHistoryResult
	h.ok("session.history", map[string]any{"session_id": h.sid}, &hist)
	if len(hist.PendingActions) != 1 || hist.PendingActions[0].ActionID != approval.ActionID || hist.PendingActions[0].Kind != api.ActionApproval {
		t.Fatalf("expected only the untouched approval to stay pending, got %+v", hist.PendingActions)
	}
}

// The RPCs dropped by C2 v2 answer method-not-found.
func TestSessionRPC_RemovedMethods(t *testing.T) {
	h := newSessionRPCHarness(t)
	for _, method := range []string{"session.create", "session.delete", "session.fork", "session.rewind", "session.set_mode",
		"session.set_model", "queue.steer", "bot.handoff_fork", "bot.wakeups.cancel"} {
		h.fails(h.alice, api.CodeMethodNotFound, method, map[string]any{"session_id": h.sid, "bot_id": "b", "model": "m"})
	}
	if _, err := h.st.GetSession(context.Background(), h.sid); err != nil {
		t.Fatalf("the session must survive the removed RPCs: %v", err)
	}
}

func TestTaskVisibilityAndStopRequest(t *testing.T) {
	h := newSessionRPCHarness(t)
	job, err := h.st.CreateTask(t.Context(), agent.Task{SessionID: h.sid, Kind: api.TaskRunnerTool, Title: "fetch"})
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"session_id": h.sid, "handle": job.Handle}
	for _, method := range []string{"tasks.list", "tasks.cancel"} {
		h.fails(h.bob, api.CodeForbidden, method, params)
	}
	var result struct {
		Cancelled bool                   `json:"cancelled"`
		Task      api.BackgroundTaskView `json:"task"`
	}
	h.ok("tasks.cancel", params, &result)
	if result.Cancelled || !result.Task.CancelRequested {
		t.Fatalf("unconfirmed stop %+v", result)
	}
	var list struct {
		Tasks []api.BackgroundTaskView `json:"tasks"`
	}
	h.ok("tasks.list", params, &list)
	if len(list.Tasks) != 1 || list.Tasks[0] != result.Task {
		t.Fatalf("mismatched tasks %+v", list)
	}
}
