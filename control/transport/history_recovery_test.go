package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gorilla/websocket"
)

// histReadUntilResult reads notifications until the response to id arrives and
// returns the replayed session events.
func histReadUntilResult(t *testing.T, conn *websocket.Conn, id string) []protocol.SessionEventParams {
	t.Helper()
	var events []protocol.SessionEventParams
	for {
		var f protocol.RawFrame
		if err := conn.ReadJSON(&f); err != nil {
			t.Fatal(err)
		}
		if f.Method == "session.event" {
			var ev protocol.SessionEventParams
			_ = json.Unmarshal(f.Params, &ev)
			events = append(events, ev)
			continue
		}
		if f.Error != nil {
			t.Fatalf("%s failed: %+v", id, f.Error)
		}
		if string(f.ID) == `"`+id+`"` {
			return events
		}
	}
}

func TestSessionHistoryRecoveryBoundaryAndDedupedSubscribe(t *testing.T) {
	// A tiny hot ring (capacity 3) proves the history cursor and the subscribe
	// replay come from persisted events, not only the bus.
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN:          fmt.Sprintf("file:histtest%d?mode=memory&cache=shared", testDBSeq.Add(1)),
		MaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	store, err := agent.NewStore(gdb, cluster.NewMemoryEventBus(3))
	if err != nil {
		t.Fatal(err)
	}

	authn := tenant.NewAuthenticator("recovery-boundary-secret")
	owner := tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: time.Now().Add(time.Hour).Unix()}
	token, err := authn.SignToken(owner)
	if err != nil {
		t.Fatal(err)
	}
	ctx := tenant.WithPrincipal(context.Background(), owner)

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := NewAuthenticatedControlPlane(agent.New(store, nil, hub, agent.Config{}), hub, noopProvider{}, authn)
	handler := cp.Handler()
	ln, cleanup := startInprocServer(t, handler)
	defer cleanup()

	meta, err := store.CreateSession(ctx, agent.Session{OrgID: owner.OrgID, UserID: owner.UserID, RunnerID: "runner-alice"})
	if err != nil {
		t.Fatal(err)
	}
	sid := meta.SessionID

	// Chat exchange, followed by enough events to evict the hot ring.
	for _, m := range []agent.ChatMessage{
		{SessionID: sid, Direction: "in", Peer: agent.SenderUser, Text: "search docs"},
		{SessionID: sid, Direction: "out", Peer: agent.SenderUser, Text: "我先搜一下，需要你批准外部检索"},
	} {
		if _, err := store.AppendMessage(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 6; i++ {
		if _, err := store.AppendEvent(ctx, sid, "run-1", "text_delta", map[string]any{"delta": "."}); err != nil {
			t.Fatal(err)
		}
	}

	// The employee parked a gated call as a pending action and has a queued user message.
	act, err := store.CreateAction(ctx, agent.Action{
		SessionID:  sid,
		Kind:       agent.ActionApproval,
		ToolCallID: "call_ws_1",
		ToolName:   "WebSearch",
		Arguments:  json.RawMessage(`{"query":"vcoder recovery"}`),
		Reason:     "Outbound web search requires approval",
		Preview:    json.RawMessage(`{"kind":"web_search","description":"vcoder recovery","connection_id":"private"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatus(ctx, sid, agent.SessionWaiting, ""); err != nil {
		t.Fatal(err)
	}
	queued, _, err := store.Enqueue(ctx, agent.InboxItem{SessionID: sid, Kind: agent.KindMessage, Sender: agent.SenderUser, Text: "queued next", DeliverAtMs: time.Now().Add(time.Hour).UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	remindAt := time.Now().Add(2 * time.Hour).UnixMilli()
	reminder, _, err := store.Enqueue(ctx, agent.InboxItem{SessionID: sid, Kind: agent.KindReminder, Sender: "system", Text: "follow up with user",
		Data: json.RawMessage(`{"promise_to":"user"}`), DeliverAtMs: remindAt})
	if err != nil {
		t.Fatal(err)
	}
	notesVersion, err := store.SaveNotes(ctx, sid, "## 在做\n检索文档")
	if err != nil || notesVersion < 1 {
		t.Fatalf("SaveNotes = %d, %v", notesVersion, err)
	}
	approvalEvt, err := store.AppendEvent(ctx, sid, "run-1", api.EventApprovalRequested, act.View())
	if err != nil {
		t.Fatal(err)
	}

	histFrame := callRPC(t, handler, token, "session.history", map[string]any{"session_id": sid})
	if histFrame.Error != nil {
		t.Fatalf("session.history failed: %+v", histFrame.Error)
	}
	var snap api.SessionHistoryResult
	if err := json.Unmarshal(histFrame.Result, &snap); err != nil {
		t.Fatalf("decode history snapshot: %v", err)
	}
	if snap.Session.TurnStatus != agent.SessionWaiting || snap.Session.NotesVersion != notesVersion {
		t.Fatalf("unexpected session: %+v", snap.Session)
	}
	if len(snap.Messages) != 2 || snap.Messages[0].Direction != "in" || snap.Messages[1].Direction != "out" ||
		snap.Messages[0].Peer != "user" || snap.Messages[1].Peer != "user" || snap.Messages[0].Text != "search docs" {
		t.Fatalf("unexpected messages: %+v", snap.Messages)
	}
	if snap.LastSeq != approvalEvt.Seq {
		t.Fatalf("expected last_seq=%d, got %d", approvalEvt.Seq, snap.LastSeq)
	}
	if len(snap.PendingActions) != 1 {
		t.Fatalf("unexpected pending_actions: %+v", snap.PendingActions)
	}
	pa := snap.PendingActions[0]
	if pa.ActionID != act.ActionID || pa.Kind != api.ActionApproval || pa.SessionID != sid || pa.ToolName != "WebSearch" ||
		pa.ToolCallID != "call_ws_1" || pa.Reason == "" || pa.Preview == nil || pa.Preview.Kind != "web_search" || pa.Preview.Description != "vcoder recovery" {
		t.Fatalf("unexpected pending action: %+v", pa)
	}
	if raw, _ := json.Marshal(pa.Preview); string(raw) != `{"kind":"web_search","description":"vcoder recovery"}` {
		t.Fatalf("expected service-private preview fields dropped, got %s", raw)
	}
	if len(snap.Queue) != 1 || snap.Queue[0].InboxID != queued.ID || snap.Queue[0].Prompt != "queued next" {
		t.Fatalf("expected queued user message, got %+v", snap.Queue)
	}
	if len(snap.Reminders) != 1 || snap.Reminders[0].InboxID != reminder.ID || snap.Reminders[0].Note != "follow up with user" ||
		snap.Reminders[0].DeliverAtMs != remindAt || snap.Reminders[0].PromiseTo != "user" {
		t.Fatalf("expected the future reminder, got %+v", snap.Reminders)
	}
	if snap.Notes != "## 在做\n检索文档" || snap.NotesVersion != notesVersion {
		t.Fatalf("unexpected notes %q v%d", snap.Notes, snap.NotesVersion)
	}
	if snap.Inflight != nil || snap.Tasks == nil || len(snap.Tasks) != 0 {
		t.Fatalf("expected no inflight turn and empty tasks, got %+v / %+v", snap.Inflight, snap.Tasks)
	}

	// An event published between session.history and session.subscribe is replayed exactly once.
	gapEvt, err := store.AppendEvent(ctx, sid, "run-1", api.EventApprovalResolved, api.ApprovalResolved{ActionID: act.ActionID, ToolCallID: act.ToolCallID, Decision: api.DecisionAllowOnce, Via: api.ViaDesktop})
	if err != nil {
		t.Fatal(err)
	}

	wsConn := dialInprocWS(t, ln, "/ws/client", token)
	defer wsConn.Close()
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))

	if err := wsConn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": "sub_1", "method": "session.subscribe",
		"params": map[string]any{"session_id": sid, "after_seq": snap.LastSeq}}); err != nil {
		t.Fatal(err)
	}
	if replayed := histReadUntilResult(t, wsConn, "sub_1"); len(replayed) != 1 || replayed[0].Seq != gapEvt.Seq {
		t.Fatalf("expected exactly the gap event (seq %d), got %+v", gapEvt.Seq, replayed)
	}

	// Re-subscribing on the same peer replaces the prior forwarder: live events arrive once.
	if err := wsConn.WriteJSON(map[string]any{"jsonrpc": "2.0", "id": "sub_2", "method": "session.subscribe",
		"params": map[string]any{"session_id": sid, "after_seq": gapEvt.Seq}}); err != nil {
		t.Fatal(err)
	}
	if replayed := histReadUntilResult(t, wsConn, "sub_2"); len(replayed) != 0 {
		t.Fatalf("expected nothing to replay after the gap, got %+v", replayed)
	}

	var want []uint64
	for _, d := range []string{"hello", " world", "!"} {
		ev, err := store.AppendEvent(ctx, sid, "run-1", "text_delta", map[string]any{"delta": d})
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, ev.Seq)
	}
	var got []uint64
	for len(got) < len(want) {
		var f protocol.RawFrame
		if err := wsConn.ReadJSON(&f); err != nil {
			t.Fatal(err)
		}
		if f.Method == "session.event" {
			var ev protocol.SessionEventParams
			_ = json.Unmarshal(f.Params, &ev)
			got = append(got, ev.Seq)
		}
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected deduplicated live seqs %v, got %v", want, got)
		}
	}
}
