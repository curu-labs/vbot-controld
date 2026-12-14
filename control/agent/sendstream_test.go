package agent

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
)

func TestPartialStringsEveryPrefix(t *testing.T) {
	cases := []string{
		`{"to":"user","text":"你好，世界 😀 \"引号\" \\ 斜杠\n换行\u4e2d\ud83d\ude00 end"}`,
		`{ "text" : "先写正文", "to" : "user" }`,
		`{"attachments":[{"name":"a\"]}","n":1},[2,{"x":"}"}]],"to":"user","flag":true,"n":-1.5e3,"text":"after nested"}`,
	}
	for _, raw := range cases {
		var want map[string]any
		if err := json.Unmarshal([]byte(raw), &want); err != nil {
			t.Fatalf("bad case %s: %v", raw, err)
		}
		final := want["text"].(string)
		prev := ""
		for n := 0; n <= len(raw); n++ {
			got := partialStrings(raw[:n])
			text := got["text"]
			if !strings.HasPrefix(final, text.value) {
				t.Fatalf("prefix %q: text %q is not a prefix of %q", raw[:n], text.value, final)
			}
			if !strings.HasPrefix(text.value, prev) {
				t.Fatalf("prefix %q: text shrank from %q to %q", raw[:n], prev, text.value)
			}
			prev = text.value
		}
		got := partialStrings(raw)
		if got["text"] != (partialString{value: final, complete: true}) || got["to"] != (partialString{value: "user", complete: true}) {
			t.Fatalf("full %s: %+v", raw, got)
		}
	}
}

func TestSendStreamerFollowsRecipient(t *testing.T) {
	type emitted struct{ id, delta string }
	feed := func(name string, chunks ...string) (*sendStreamer, []emitted) {
		var out []emitted
		s := newSendStreamer(func(id, d string) { out = append(out, emitted{id, d}) })
		for _, c := range chunks {
			s.onDelta(llm.ToolInputDelta{Index: 3, Name: name, Delta: c})
		}
		return s, out
	}
	joined := func(es []emitted) string {
		var b strings.Builder
		for _, e := range es {
			if e.id != es[0].id {
				panic("one message id per call")
			}
			b.WriteString(e.delta)
		}
		return b.String()
	}

	s, out := feed(ToolSend, `{"recipient":"us`, `er","te`, `xt":"你`, `好`, `！"}`)
	if len(out) < 2 || joined(out) != "你好！" || s.messageID(3) != out[0].id || s.messageID(9) != "" {
		t.Fatalf("to user: %+v", out)
	}
	// Text before the recipient waits for it, then flushes.
	_, out = feed(ToolSend, `{"text":"先`, `说","recipient":"user"}`)
	if len(out) != 1 || out[0].delta != "先说" {
		t.Fatalf("text first: %+v", out)
	}
	// A message to a colleague is not shown as the user's draft.
	s, out = feed(ToolSend, `{"recipient":"小王","text":"帮个忙"}`)
	if len(out) != 0 || s.messageID(3) != "" {
		t.Fatalf("to colleague: %+v", out)
	}
	// An older call naming the recipient "to" still streams.
	if _, out = feed(ToolSend, `{"to":"user","te`, `xt":"旧"}`); joined(out) != "旧" {
		t.Fatalf("legacy to: %+v", out)
	}
	// Other tools never stream.
	if _, out = feed("notes_update", `{"to":"user","text":"x"}`); len(out) != 0 {
		t.Fatalf("other tool: %+v", out)
	}
}

func TestSendStreamsDeltasUnderFinalMessageID(t *testing.T) {
	const text = "好的，我来查一下 😀 \"库存\"。"
	h := newHarness(t, Config{}, toolStep(call(ToolSend, `{"recipient":"user","text":`+mustJSON(t, text)+`}`)))
	events, unsubscribe := h.rt.Store().SubscribeEvents(h.sess.SessionID)
	defer unsubscribe()

	var (
		mu     sync.Mutex
		deltas []api.MessageDelta
		final  *api.Message
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range events {
			switch ev.Kind {
			case api.EventMessageDelta:
				var d api.MessageDelta
				_ = json.Unmarshal(ev.Payload, &d)
				mu.Lock()
				deltas = append(deltas, d)
				mu.Unlock()
			case api.EventMessage:
				var m api.Message
				_ = json.Unmarshal(ev.Payload, &m)
				if m.Direction == "out" {
					mu.Lock()
					final = &m
					mu.Unlock()
					return
				}
			}
		}
	}()
	h.say("查库存")
	h.waitRuns(1)
	<-done

	mu.Lock()
	defer mu.Unlock()
	if final == nil || final.Text != text {
		t.Fatalf("final message %+v", final)
	}
	if len(deltas) < 2 {
		t.Fatalf("expected several deltas, got %+v", deltas)
	}
	var b strings.Builder
	for _, d := range deltas {
		if d.MessageID != final.ID {
			t.Fatalf("delta id %s, final id %s", d.MessageID, final.ID)
		}
		b.WriteString(d.Delta)
	}
	if b.String() != text {
		t.Fatalf("deltas spell %q, want %q", b.String(), text)
	}
	msgs, _ := h.rt.Store().ListMessages(t.Context(), h.sess.SessionID, recipientUser, "", 0, 10)
	if len(msgs) != 2 || msgs[1].ID != final.ID {
		t.Fatalf("stored messages %+v", msgs)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRecipientFirst(t *testing.T) {
	// An older call is renamed and reordered.
	got := string(recipientFirst(json.RawMessage(`{"text":"hi \"x\"","to":"user","attachments":[1]}`)))
	if got != `{"recipient":"user","attachments":[1],"text":"hi \"x\""}` {
		t.Fatalf("got %s", got)
	}
	if got := string(recipientFirst(json.RawMessage(`{"text":"t","recipient":"小王"}`))); got != `{"recipient":"小王","text":"t"}` {
		t.Fatalf("recipient: %s", got)
	}
	if got := string(recipientFirst(json.RawMessage(`{"text":"no recipient"}`))); got != `{"text":"no recipient"}` {
		t.Fatalf("without to: %s", got)
	}
}
