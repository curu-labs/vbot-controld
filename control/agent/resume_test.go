package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	"github.com/curu-labs/vbot-controld/control/llm"
)

func failStep(msg string) llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{}, errors.New(msg) }
}

// resumeState reads the session's persisted resume time and failure count.
func (h *harness) resumeState() (resumeAt int64, fails int) {
	h.t.Helper()
	err := h.rt.store.db.QueryRow(`SELECT resume_at_ms, fail_count FROM agent_sessions WHERE session_id = ?`, h.sess.SessionID).Scan(&resumeAt, &fails)
	if err != nil {
		h.t.Fatal(err)
	}
	return resumeAt, fails
}

// resumeNow makes a pending resume due and ticks the scheduler.
func (h *harness) resumeNow() {
	h.t.Helper()
	ctx := context.Background()
	if _, err := h.rt.store.exec(ctx, `UPDATE agent_sessions SET resume_at_ms = ? WHERE session_id = ? AND resume_at_ms > 0`, nowMs()-1, h.sess.SessionID); err != nil {
		h.t.Fatal(err)
	}
	h.rt.Tick(ctx, time.Now())
}

// inboxEntries counts the inbox entries in the stream that contain text.
func (h *harness) inboxEntries(text string) int {
	h.t.Helper()
	entries, err := h.rt.store.ListEntries(context.Background(), h.sess.SessionID, 0, 0, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Kind == "inbox" && len(e.Blocks) > 0 && strings.Contains(e.Blocks[0].Text, text) {
			n++
		}
	}
	return n
}

// deadRunHolds simulates a pod that took the lease and died: the lease has
// already expired.
func (h *harness) deadRunHolds() {
	h.t.Helper()
	ok, err := h.rt.store.TryAcquire(context.Background(), h.sess.SessionID, "dead-pod", 1)
	if err != nil || !ok {
		h.t.Fatalf("acquire: %v %v", ok, err)
	}
	time.Sleep(5 * time.Millisecond)
}

func TestFailedRunResumesFromStream(t *testing.T) {
	var seen string
	h := newHarness(t, Config{},
		failStep("model down"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			seen = lastUserText(req)
			return llm.StreamResult{ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"查好了"}`)}}, nil
		},
	)
	h.say("帮我查一下库存")
	h.waitRuns(1)

	var failed api.TurnFailed
	h.event(api.EventTurnFailed, &failed)
	if failed.RetryAfterMs != time.Minute.Milliseconds() || failed.Code != "" {
		t.Fatalf("turn_failed %+v", failed)
	}
	resumeAt, fails := h.resumeState()
	if fails != 1 || resumeAt < nowMs()+50_000 {
		t.Fatalf("after failure: resume_at %d (now %d), fails %d", resumeAt, nowMs(), fails)
	}
	if h.rt.store.Runnable(context.Background(), h.sess.SessionID, nowMs()) {
		t.Fatal("session runnable while backing off")
	}
	if n := h.inboxEntries("帮我查一下库存"); n != 1 {
		t.Fatalf("message streamed %d times before retry", n)
	}

	h.resumeNow()
	h.waitRuns(2)
	if !strings.Contains(seen, "帮我查一下库存") {
		t.Fatalf("resumed run did not see the message: %q", seen)
	}
	if n := h.inboxEntries("帮我查一下库存"); n != 1 {
		t.Fatalf("message streamed %d times after retry", n)
	}
	if resumeAt, fails := h.resumeState(); resumeAt != 0 || fails != 0 {
		t.Fatalf("after clean run: resume_at %d, fails %d", resumeAt, fails)
	}
	if len(h.host.sent) != 1 || h.host.sent[0] != "查好了" {
		t.Fatalf("sent %v", h.host.sent)
	}
}

func TestRateLimitFailureDetails(t *testing.T) {
	p := llm.NewAnthropic("https://example.com", "test")
	p.Client = &http.Client{Transport: pipelineHTTP(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": {"3"}},
			Body:       io.NopCloser(strings.NewReader("secret")),
		}, nil
	})}
	_, err := p.StreamTurn(context.Background(), llm.StreamRequest{Model: "test"}, llm.StreamCallbacks{})
	err = fmt.Errorf("gateway: %w", err)
	if code, msg := failureDetails(err); code != "RATE_LIMITED" || msg == "" || strings.Contains(msg, "secret") {
		t.Fatalf("rate-limit failure details: %q %q", code, msg)
	}
	if retry, after := llm.Retryable(err); !retry || after != 3*time.Second {
		t.Fatalf("rate limit: retry=%v after=%v", retry, after)
	}
	if code, _ := failureDetails(errors.New("HTTP 429 " + ssrf.ErrSSRFBlocked.Error())); code != "" {
		t.Fatalf("untyped text should not set code %q", code)
	}
}

func TestNetworkBlockStopsRetriesUntilNewInput(t *testing.T) {
	blocked := func(llm.StreamRequest) (llm.StreamResult, error) {
		err := &url.Error{
			Op: "Post", URL: "https://example.com/v1/messages?key=secret",
			Err: fmt.Errorf("%w: resolved to restricted IP 198.18.0.53", ssrf.ErrSSRFBlocked),
		}
		return llm.StreamResult{}, fmt.Errorf("gateway: %w", err)
	}
	h := newHarness(t, Config{MaxFailures: 2}, failStep("temporary failure"), blocked,
		toolStep(call(ToolSend, `{"recipient":"user","text":"已恢复"}`)))
	h.say("查一下库存")
	h.waitRuns(1)
	h.resumeNow()
	h.waitRuns(2)

	var failed api.TurnFailed
	h.event(api.EventTurnFailed, &failed)
	if failed.Code != "NETWORK_BLOCKED" || failed.RetryAfterMs != 0 || failed.Error != llm.NetworkBlockedMessage {
		t.Fatalf("turn_failed %+v", failed)
	}
	if n := len(h.host.provider.(*llm.ScriptedProvider).Reqs); n != 2 {
		t.Fatalf("blocked call was retried: %d requests", n)
	}
	if at, fails := h.resumeState(); at != 0 || fails != 0 {
		t.Fatalf("stale retry after block: resume_at %d, failures %d", at, fails)
	}
	if h.rt.store.Runnable(context.Background(), h.sess.SessionID, nowMs()+time.Hour.Milliseconds()) {
		t.Fatal("blocked session should not run on a timer")
	}

	h.say("已修复，请继续")
	h.waitRuns(3)
	if h.inboxEntries("查一下库存") != 1 || len(h.host.sent) != 1 || h.host.sent[0] != "已恢复" {
		t.Fatalf("new message did not resume cleanly: %v", h.host.sent)
	}
}

func TestUncommittedClaimIsDeliveredAgain(t *testing.T) {
	var seen string
	h := newHarness(t, Config{},
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			seen = lastUserText(req)
			return llm.StreamResult{ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"收到"}`)}}, nil
		},
	)
	ctx := context.Background()
	st := h.rt.store
	it, _, err := st.Enqueue(ctx, InboxItem{SessionID: h.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "崩溃前的消息"})
	if err != nil {
		t.Fatal(err)
	}
	h.deadRunHolds()
	if claimed, err := st.ClaimDue(ctx, h.sess.SessionID, "run_dead", nowMs()); err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	// A claimed item cannot be removed from the queue any more.
	if ids, _ := st.CancelInbox(ctx, h.sess.SessionID, []string{it.ID}); len(ids) != 0 {
		t.Fatalf("cancelled a claimed item: %v", ids)
	}
	due, err := st.DueSessions(ctx, nowMs(), 10)
	if err != nil || len(due) != 1 || due[0] != h.sess.SessionID {
		t.Fatalf("due sessions %v %v", due, err)
	}

	h.rt.Tick(ctx, time.Now())
	h.waitRuns(1)
	if !strings.Contains(seen, "崩溃前的消息") {
		t.Fatalf("message lost: %q", seen)
	}
	if n := h.inboxEntries("崩溃前的消息"); n != 1 {
		t.Fatalf("message streamed %d times", n)
	}
	var status, claimedBy string
	_ = st.db.QueryRow(`SELECT status, claimed_run_id FROM agent_inbox WHERE id = ?`, it.ID).Scan(&status, &claimedBy)
	if status != statusConsumed || claimedBy == "run_dead" {
		t.Fatalf("item %s claimed by %q", status, claimedBy)
	}
}

func TestCommittedInputResumesAfterCrash(t *testing.T) {
	var nudged string
	h := newHarness(t, Config{},
		textStep("先想一想"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			nudged = lastUserText(req)
			return llm.StreamResult{ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"在处理了"}`)}}, nil
		},
	)
	ctx := context.Background()
	st := h.rt.store
	if _, _, err := st.Enqueue(ctx, InboxItem{SessionID: h.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "写进流后崩溃"}); err != nil {
		t.Fatal(err)
	}
	h.deadRunHolds()
	claimed, err := st.ClaimDue(ctx, h.sess.SessionID, "run_dead", nowMs())
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	if _, err := st.CommitInbox(ctx, "run_dead", []string{claimed[0].ID}, Entry{
		SessionID: h.sess.SessionID, RunID: "run_dead", Role: llm.RoleUser, Kind: "inbox",
		Blocks: []llm.ContentBlock{{Type: "text", Text: formatInbox(claimed[0])}},
	}); err != nil {
		t.Fatal(err)
	}
	if resumeAt, _ := h.resumeState(); resumeAt == 0 {
		t.Fatal("commit did not flag the session to resume")
	}

	h.rt.Tick(ctx, time.Now())
	h.waitRuns(1)
	// The reply owed to the human survived the crash, so the loop nudged.
	if !strings.Contains(nudged, "还没有用 send 回复") {
		t.Fatalf("no nudge after resume: %q", nudged)
	}
	if n := h.inboxEntries("写进流后崩溃"); n != 1 {
		t.Fatalf("message streamed %d times", n)
	}
	if len(h.host.sent) != 1 {
		t.Fatalf("sent %v", h.host.sent)
	}
	if resumeAt, _ := h.resumeState(); resumeAt != 0 {
		t.Fatal("resume not cleared after the clean run")
	}
}

func TestGivesUpAfterMaxFailures(t *testing.T) {
	h := newHarness(t, Config{MaxFailures: 3}, failStep("a"), failStep("b"), failStep("c"))
	h.say("hi")
	h.waitRuns(1)
	h.resumeNow()
	h.waitRuns(2)
	h.resumeNow()
	h.waitRuns(3)

	var failed api.TurnFailed
	h.event(api.EventTurnFailed, &failed)
	if failed.Code != codeRetryExhausted || failed.RetryAfterMs != 0 || !strings.Contains(failed.Error, "停止自动重试") {
		t.Fatalf("last turn_failed %+v", failed)
	}
	if resumeAt, fails := h.resumeState(); resumeAt != 0 || fails != 3 {
		t.Fatalf("after giving up: resume_at %d, fails %d", resumeAt, fails)
	}
	if h.rt.store.Runnable(context.Background(), h.sess.SessionID, nowMs()) {
		t.Fatal("session still runnable after giving up")
	}
}

func TestNewMessageResetsBackoff(t *testing.T) {
	h := newHarness(t, Config{}, failStep("down"))
	h.say("第一条")
	h.waitRuns(1)
	if _, fails := h.resumeState(); fails != 1 {
		t.Fatalf("fails %d", fails)
	}
	h.say("第二条")
	h.waitRuns(2)
	if resumeAt, fails := h.resumeState(); resumeAt != 0 || fails != 0 {
		t.Fatalf("after new message: resume_at %d, fails %d", resumeAt, fails)
	}
	if h.inboxEntries("第一条") != 1 || h.inboxEntries("第二条") != 1 {
		t.Fatal("messages not streamed exactly once")
	}
}
