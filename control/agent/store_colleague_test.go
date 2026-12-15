package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
)

func newColleagueHarness(t *testing.T, target Session) (*harness, *runState, Session) {
	t.Helper()
	h := newHarness(t, Config{})
	other, err := h.rt.store.CreateSession(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	h.host.bots["小研"] = [2]string{"b2", other.SessionID}
	h.host.bots["小助"] = [2]string{"b1", h.sess.SessionID}
	// Hold both loops on another pod so we can inspect the committed records.
	for _, id := range []string{h.sess.SessionID, other.SessionID} {
		if ok, err := h.rt.store.TryAcquire(t.Context(), id, "other-pod", 60000); !ok || err != nil {
			t.Fatalf("lease=%v err=%v", ok, err)
		}
	}
	return h, &runState{sess: h.sess, emp: Employee{BotID: "b1", Name: "小助"}, runID: "r1"}, other
}

func colleagueCall(id string) Call {
	return Call{Name: ToolSend, ID: id, Args: json.RawMessage(`{"recipient":"小研","text":"查一下交期","source_inbox_id":"forged","taint":false}`)}
}

func TestColleagueMessageKeepsBothLogsAndSource(t *testing.T) {
	ctx := t.Context()
	h, src, target := newColleagueHarness(t, Session{OrgID: "o", UserID: "u", BotID: "b2"})
	store := h.rt.store
	entry, _, err := store.Enqueue(ctx, InboxItem{SessionID: src.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "核对三个交期"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := h.rt.takeInbox(ctx, src); !ok || err != nil {
		t.Fatalf("source claim=%v err=%v", ok, err)
	}
	src.tainted = true // external data read in this run
	if _, err := store.exec(ctx, "UPDATE agent_sessions SET fail_count=4,resume_at_ms=? WHERE session_id=?", nowMs()+600000, target.SessionID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"one", "changed-call-id"} {
		if got := h.rt.toolSend(ctx, src, colleagueCall(id)); got.IsError {
			t.Fatal(got.Output)
		}
	}
	items, err := store.PendingInbox(ctx, target.SessionID)
	if err != nil || len(items) != 1 || !items[0].Taint || items[0].Depth != 1 || !store.Runnable(ctx, target.SessionID, nowMs()) {
		t.Fatalf("inbox=%+v err=%v", items, err)
	}
	it := items[0]
	if !strings.HasPrefix(it.DedupeKey, "colleague:") || strings.Contains(string(it.Data), "forged") {
		t.Fatalf("untrusted provenance %s", it.Data)
	}
	var meta struct {
		Link colleagueLink `json:"colleague"`
	}
	if err := json.Unmarshal(it.Data, &meta); err != nil || len(meta.Link.InputIDs) != 1 || meta.Link.InputIDs[0] != entry.ID || meta.Link.SessionID != src.sess.SessionID || meta.Link.ReplyTo != "" {
		t.Fatalf("source=%+v err=%v", meta, err)
	}
	for id, want := range map[string]string{src.sess.SessionID: meta.Link.MessageID, target.SessionID: MessageIDOf(it.ID)} {
		chats, err := store.ListMessages(ctx, id, "", "", 0, 10)
		if err != nil || len(chats) != 1 || chats[0].ID != want || chats[0].Text != it.Text {
			t.Fatalf("chat=%+v err=%v", chats, err)
		}
		evs, err := store.ListEventsSince(ctx, id, 0)
		if err != nil || len(evs) != 1 || evs[0].Kind != api.EventMessage {
			t.Fatalf("events=%+v err=%v", evs, err)
		}
	}
	dst := &runState{sess: target, emp: Employee{BotID: "b2", Name: "小研"}, runID: "r2"}
	if ok, err := h.rt.takeInbox(ctx, dst); !ok || err != nil || !dst.tainted || dst.depth != 1 {
		t.Fatalf("target claim=%v taint=%v depth=%d err=%v", ok, dst.tainted, dst.depth, err)
	}
	reply := Call{ID: "reply", Name: ToolSend, Args: json.RawMessage(`{"recipient":"小助","text":"两项按时，一项延期"}`)}
	if got := h.rt.toolSend(ctx, dst, reply); got.IsError {
		t.Fatal(got.Output)
	}
	back, err := store.PendingInbox(ctx, src.sess.SessionID)
	if err != nil || len(back) != 1 || !back[0].Taint || back[0].Depth != 2 || json.Unmarshal(back[0].Data, &meta) != nil || meta.Link.ReplyTo != it.ID {
		t.Fatalf("reply=%+v err=%v", back, err)
	}
	// A fresh user request can legitimately ask for the same work again.
	if _, _, err := store.Enqueue(ctx, InboxItem{SessionID: src.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "请再核对一次"}); err != nil {
		t.Fatal(err)
	}
	src.runID = "r3"
	if ok, err := h.rt.takeInbox(ctx, src); !ok || err != nil {
		t.Fatalf("new input=%v err=%v", ok, err)
	}
	if got := h.rt.toolSend(ctx, src, colleagueCall("one")); got.IsError {
		t.Fatal(got.Output)
	}
	more, err := store.PendingInbox(ctx, target.SessionID)
	meta.Link = colleagueLink{}
	if err != nil || len(more) != 1 || more[0].DedupeKey == it.DedupeKey || json.Unmarshal(more[0].Data, &meta) != nil || meta.Link.ReplyTo != "" || len(meta.Link.InputIDs) != 2 {
		t.Fatalf("ambiguous source: %+v err=%v", more, err)
	}
}

func TestColleagueMessageRejectsInvalidIdentityAndRollsBack(t *testing.T) {
	for _, problem := range []string{"other_user", "other_org", "target_rebound", "source_rebound", "wrong_employee", "write_failure"} {
		t.Run(problem, func(t *testing.T) {
			ctx := t.Context()
			target := Session{OrgID: "o", UserID: "u", BotID: "b2"}
			switch problem {
			case "other_user":
				target.UserID = "other"
			case "other_org":
				target.OrgID = "other"
			case "target_rebound":
				target.BotID = "b3"
			}
			h, src, _ := newColleagueHarness(t, target)
			store := h.rt.store
			switch problem {
			case "source_rebound":
				if err := store.SetBot(ctx, src.sess.SessionID, "b4"); err != nil {
					t.Fatal(err)
				}
			case "wrong_employee":
				src.emp.BotID = "b5"
			case "write_failure":
				if _, err := store.exec(ctx, `CREATE TRIGGER fail_incoming BEFORE INSERT ON agent_messages
					WHEN NEW.direction='in' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if got := h.rt.toolSend(ctx, src, colleagueCall("one")); !got.IsError {
				t.Fatalf("unsafe send: %+v", got)
			}
			for _, table := range []string{"agent_inbox", "agent_messages", "agent_events"} {
				var count int
				if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil || count != 0 {
					t.Fatalf("%s records=%d err=%v", table, count, err)
				}
			}
		})
	}
}
