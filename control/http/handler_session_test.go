package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner"
)

// sessionRPCHarness is an employee session of alice plus helpers for the C2
// session HTTP endpoints.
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
	authn := auth.NewAuthenticator("")
	cp := newTestCP(t, noopProvider{}, runner.NewClusterHub("", runner.HubOptions{Authenticator: authn}), nil, authn)
	useTestHub(t, cp, resolveTestHubDir(t))
	created := doAPI(t, cp.Handler(), userToken(t, cp, "user_alice"), http.MethodPost, "/api/v1/bots", map[string]any{"name": "周报助理"})
	var b bot.Bot
	created.Decode(t, &b)
	if b.SessionID == "" {
		t.Fatalf("POST /api/v1/bots missing session_id: %+v", b)
	}
	st := cp.Agent.Store()
	waitSessionIdle(t, cp, b.SessionID)
	return &sessionRPCHarness{t: t, cp: cp, st: st, sid: b.SessionID, alice: userToken(t, cp, "user_alice"), bob: userToken(t, cp, "user_bob")}
}

func (h *sessionRPCHarness) call(token, method, path string, body any) apiResponse {
	h.t.Helper()
	return doAPI(h.t, h.cp.Handler(), token, method, path, body)
}

// ok calls as alice and decodes the result into out.
func (h *sessionRPCHarness) ok(method, path string, body, out any) {
	h.t.Helper()
	r := h.call(h.alice, method, path, body)
	r.Decode(h.t, out)
}

// fails calls as token and expects the given HTTP status code.
func (h *sessionRPCHarness) fails(token string, status int, method, path string, body any) {
	h.t.Helper()
	r := h.call(token, method, path, body)
	if r.Status != status {
		h.t.Fatalf("%s %s: want HTTP %d, got %d (body %s)", method, path, status, r.Status, string(r.Body))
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

// POST /api/v1/sessions/:id/turns queues the message in the inbox and is idempotent by
// client_message_id; the chat view is the send exchange.
func TestSessionRPC_TurnSubmitIdempotentAndChatView(t *testing.T) {
	h := newSessionRPCHarness(t)

	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/sessions/"+h.sid+"/turns", map[string]any{"prompt": "  "})

	params := map[string]any{"prompt": "整理一下周报", "client_message_id": "cm_1",
		"attachments": []map[string]any{{"name": "report.xlsx", "path": "/workspace/report.xlsx", "size_bytes": 2048}}}
	var first, again api.TurnSubmitResult
	h.ok(http.MethodPost, "/api/v1/sessions/"+h.sid+"/turns", params, &first)
	if first.InboxID == "" || first.MessageID != "m_"+first.InboxID || !first.Queued {
		t.Fatalf("turn.submit = %+v", first)
	}
	h.ok(http.MethodPost, "/api/v1/sessions/"+h.sid+"/turns", params, &again)
	if again != first {
		t.Fatalf("repeated client_message_id must return the same inbox item: %+v vs %+v", again, first)
	}
	waitSessionIdle(t, h.cp, h.sid)

	var hist api.SessionHistoryResult
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/history", nil, &hist)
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
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/stream", nil, &stream)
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
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/notes", nil, &notes)
	if notes.NotesVersion == nil {
		t.Fatalf("session.notes must carry notes_version")
	}
}

// queue endpoints address unclaimed inbox items by inbox_id and report
// inbox_updated / messages_cancelled.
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

	h.fails(h.bob, http.StatusForbidden, http.MethodPatch, "/api/v1/sessions/"+h.sid+"/queue/"+a.ID, map[string]any{"prompt": "hijack"})

	var upd struct {
		Updated bool `json:"updated"`
	}
	h.ok(http.MethodPatch, "/api/v1/sessions/"+h.sid+"/queue/"+a.ID, map[string]any{"prompt": "first, edited"}, &upd)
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
	h.ok(http.MethodDelete, "/api/v1/sessions/"+h.sid+"/queue/"+b.ID, nil, &rem)
	if !rem.Removed {
		t.Fatalf("queue.remove did not remove")
	}
	var mc api.MessagesCancelled
	if err := json.Unmarshal(h.event(api.EventMessagesCancelled), &mc); err != nil || len(mc.InboxIDs) != 1 || mc.InboxIDs[0] != b.ID {
		t.Fatalf("unexpected messages_cancelled: %+v (%v)", mc, err)
	}

	var hist api.SessionHistoryResult
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/history", nil, &hist)
	if len(hist.Queue) != 2 || hist.Queue[0].InboxID != a.ID || hist.Queue[0].Prompt != "first, edited" || hist.Queue[1].InboxID != c.ID {
		t.Fatalf("unexpected queue: %+v", hist.Queue)
	}

	var cleared struct {
		RemovedIDs []string `json:"removed_ids"`
	}
	h.ok(http.MethodDelete, "/api/v1/sessions/"+h.sid+"/queue", nil, &cleared)
	if len(cleared.RemovedIDs) != 2 {
		t.Fatalf("queue.clear = %+v", cleared)
	}
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/history", nil, &hist)
	if len(hist.Queue) != 0 {
		t.Fatalf("expected an empty queue after clear, got %+v", hist.Queue)
	}
}

// approve and answer only handle their own kind, enforce the taint rule,
// and report already-decided actions as conflicts.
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

	// GET /api/v1/pending shows all three with the C2 item shape.
	var pending struct {
		Items []api.PendingActionItem `json:"items"`
	}
	h.ok(http.MethodGet, "/api/v1/pending", nil, &pending)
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
	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/actions/"+approval.ActionID+"/approve", map[string]any{"decision": "approve"})
	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/actions/"+approval.ActionID+"/approve", map[string]any{"decision": "allow_with_patch"})
	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/actions/"+approval.ActionID+"/approve", map[string]any{"decision": "allow_once", "remember_scope": "forever"})
	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/actions/"+question.ActionID+"/approve", map[string]any{"decision": "allow_once"})
	h.fails(h.alice, http.StatusBadRequest, http.MethodPost, "/api/v1/actions/"+approval.ActionID+"/answer", map[string]any{"answers": map[string]string{"day": "2026-12-12"}})
	h.fails(h.alice, http.StatusNotFound, http.MethodPost, "/api/v1/actions/act_missing/approve", map[string]any{"decision": "deny"})
	h.fails(h.alice, http.StatusNotFound, http.MethodPost, "/api/v1/actions/act_missing/answer", map[string]any{"answers": map[string]string{}})

	// Another user cannot answer.
	h.fails(h.bob, http.StatusForbidden, http.MethodPost, "/api/v1/actions/"+approval.ActionID+"/approve", map[string]any{"decision": "allow_once"})
	h.fails(h.bob, http.StatusForbidden, http.MethodPost, "/api/v1/actions/"+question.ActionID+"/answer", map[string]any{"answers": map[string]string{"day": "2026-12-12"}})

	// An action on untrusted content can never be allowed permanently.
	h.fails(h.alice, http.StatusForbidden, http.MethodPost, "/api/v1/actions/"+tainted.ActionID+"/approve", map[string]any{"decision": "allow_always"})
	h.fails(h.alice, http.StatusForbidden, http.MethodPost, "/api/v1/actions/"+tainted.ActionID+"/approve", map[string]any{"decision": "allow_once", "remember_scope": "device_rule"})
	if a, _ := h.st.GetAction(ctx, tainted.ActionID); a.Status != "pending" {
		t.Fatalf("a refused response must leave the action pending, got %q", a.Status)
	}

	// Deny, then the same action again is a conflict.
	var res api.ActionRespondResult
	h.ok(http.MethodPost, "/api/v1/actions/"+tainted.ActionID+"/approve", map[string]any{"decision": "deny", "feedback": "不要发"}, &res)
	if !res.OK || res.ActionID != tainted.ActionID || res.Status != "denied" {
		t.Fatalf("approve deny = %+v", res)
	}
	var resolved api.ApprovalResolved
	if err := json.Unmarshal(h.event(api.EventApprovalResolved), &resolved); err != nil ||
		resolved.ActionID != tainted.ActionID || resolved.ToolCallID != "call_2" || resolved.Decision != api.DecisionDeny || resolved.Via != api.ViaDesktop {
		t.Fatalf("unexpected approval_resolved: %+v (%v)", resolved, err)
	}
	h.fails(h.alice, http.StatusConflict, http.MethodPost, "/api/v1/actions/"+tainted.ActionID+"/approve", map[string]any{"decision": "allow_once"})

	// Answer the question.
	h.ok(http.MethodPost, "/api/v1/actions/"+question.ActionID+"/answer", map[string]any{"answers": map[string]string{"day": "2026-12-12"}}, &res)
	if !res.OK || res.ActionID != question.ActionID || res.Status != "answered" {
		t.Fatalf("answer = %+v", res)
	}
	var answered api.QuestionAnswered
	if err := json.Unmarshal(h.event(api.EventQuestionAnswered), &answered); err != nil || answered.ActionID != question.ActionID ||
		answered.ToolCallID != "call_3" || answered.Answers["day"] != "2026-12-12" || answered.Decision != "answered" || answered.Via != api.ViaDesktop {
		t.Fatalf("unexpected question_answered: %+v (%v)", answered, err)
	}
	h.fails(h.alice, http.StatusConflict, http.MethodPost, "/api/v1/actions/"+question.ActionID+"/answer", map[string]any{"answers": map[string]string{"day": "2026-12-13"}})
	waitSessionIdle(t, h.cp, h.sid)

	var hist api.SessionHistoryResult
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/history", nil, &hist)
	if len(hist.PendingActions) != 1 || hist.PendingActions[0].ActionID != approval.ActionID || hist.PendingActions[0].Kind != api.ActionApproval {
		t.Fatalf("expected only the untouched approval to stay pending, got %+v", hist.PendingActions)
	}
}

func TestTaskVisibilityAndStopRequest(t *testing.T) {
	h := newSessionRPCHarness(t)
	job, err := h.st.CreateTask(t.Context(), agent.Task{SessionID: h.sid, Kind: api.TaskRunnerTool, Title: "fetch"})
	if err != nil {
		t.Fatal(err)
	}
	h.fails(h.bob, http.StatusForbidden, http.MethodGet, "/api/v1/sessions/"+h.sid+"/tasks", nil)
	h.fails(h.bob, http.StatusForbidden, http.MethodPost, "/api/v1/sessions/"+h.sid+"/tasks/"+job.Handle+"/cancel", nil)
	var result struct {
		Cancelled bool                   `json:"cancelled"`
		Task      api.BackgroundTaskView `json:"task"`
	}
	h.ok(http.MethodPost, "/api/v1/sessions/"+h.sid+"/tasks/"+job.Handle+"/cancel", nil, &result)
	if result.Cancelled || !result.Task.CancelRequested {
		t.Fatalf("unconfirmed stop %+v", result)
	}
	var list struct {
		Tasks []api.BackgroundTaskView `json:"tasks"`
	}
	h.ok(http.MethodGet, "/api/v1/sessions/"+h.sid+"/tasks", nil, &list)
	if len(list.Tasks) != 1 || list.Tasks[0] != result.Task {
		t.Fatalf("mismatched tasks %+v", list)
	}
}
