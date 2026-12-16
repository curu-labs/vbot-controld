package controlhttp

import (
	"context"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
)

// A long streamed reply takes one seq per delta; the draft rebuilt for a
// reconnecting client must still start at the turn's first delta.
func TestInflightDraftSpansLongStream(t *testing.T) {
	cp := newTestCP(t, noopProvider{}, nil, nil, nil)
	st := cp.Agent.Store()
	ctx := context.Background()
	sess, err := st.CreateSession(ctx, agent.Session{OrgID: "o", UserID: "u"})
	if err != nil {
		t.Fatal(err)
	}
	emit := func(run, kind string, payload any) uint64 {
		ev, err := st.AppendEvent(ctx, sess.SessionID, run, kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		return ev.Seq
	}
	emit("run_old", api.EventMessageDelta, api.MessageDelta{MessageID: "m_old", Delta: "stale"})
	emit("run_1", api.EventTurnStarted, api.TurnStarted{TurnID: "run_1"})
	// A message already finished in this turn is not a draft any more.
	emit("run_1", api.EventMessageDelta, api.MessageDelta{MessageID: "m_done", Delta: "x"})
	emit("run_1", api.EventMessage, api.Message{ID: "m_done", Direction: "out", Peer: "user", Text: "x"})
	var want strings.Builder
	var last uint64
	for i := 0; i < 800; i++ {
		want.WriteString("字")
		last = emit("run_1", api.EventMessageDelta, api.MessageDelta{MessageID: "m_live", Delta: "字"})
	}

	in := cp.inflight(ctx, sess.SessionID, "run_1", last)
	if in.StreamingMessage == nil || in.StreamingMessage.MessageID != "m_live" || in.StreamingMessage.Text != want.String() {
		got := in.StreamingMessage
		if got != nil && len(got.Text) > 40 {
			got = &api.StreamingMessage{MessageID: got.MessageID, Text: got.Text[:40] + "…"}
		}
		t.Fatalf("draft %+v (want %d runes)", got, 800)
	}
}
