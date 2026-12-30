package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
)

type blockingProvider struct {
	entered chan struct{}
	release chan struct{}
	reply   string
	calls   atomic.Int32
}

func (p *blockingProvider) StreamTurn(ctx context.Context, _ llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	if p.calls.Add(1) > 1 {
		return llm.StreamResult{}, nil
	}
	select {
	case p.entered <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
		return llm.StreamResult{
			ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"`+p.reply+`"}`)},
		}, nil
	case <-ctx.Done():
		return llm.StreamResult{}, ctx.Err()
	}
}

func TestRuntimeShutdownReleasesLeasesForPeerHandoff(t *testing.T) {
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN:          "file:" + t.Name() + "?mode=memory&cache=shared",
		MaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })

	stA, err := NewStore(gdb, nil)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := NewStore(gdb, nil)
	if err != nil {
		t.Fatal(err)
	}

	blk := &blockingProvider{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		reply:   "pod-a",
	}
	hostA := &fakeHost{provider: blk}
	rtA := New(stA, hostA, nil, Config{Owner: "pod-a", LeaseMs: 60_000})

	sess, err := stA.CreateSession(context.Background(), Session{UserID: "u1", BotID: "b1"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rtA.Deliver(context.Background(), InboxItem{
		SessionID: sess.SessionID,
		Kind:      KindMessage,
		Sender:    SenderUser,
		Text:      "滚动升级期间发出的消息",
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case <-blk.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("pod-a never entered LLM turn")
	}

	// Verify pod-a currently holds the DB lease.
	var row controldb.AgentSessionRecord
	if err := gdb.Where("session_id = ?", sess.SessionID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.LoopOwner != "pod-a" || row.ResumeAtMs == 0 {
		t.Fatalf("before shutdown: owner=%q resume_at_ms=%d, want pod-a and >0", row.LoopOwner, row.ResumeAtMs)
	}

	// Graceful shutdown with a short grace window: pod-a yields without clearing
	// resume_at_ms or marking the turn failed/cancelled, and immediately releases its lease.
	shutCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := rtA.Shutdown(shutCtx); err != nil {
		t.Fatalf("rtA.Shutdown: %v", err)
	}

	if err := gdb.Where("session_id = ?", sess.SessionID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.LoopOwner != "" || row.LeaseUntilMs != 0 {
		t.Fatalf("lease still held after shutdown: owner=%q lease_until_ms=%d", row.LoopOwner, row.LeaseUntilMs)
	}
	if row.ResumeAtMs == 0 || row.FailCount != 0 {
		t.Fatalf("shutdown damaged resume state: resume_at_ms=%d fail_count=%d", row.ResumeAtMs, row.FailCount)
	}

	evs, err := stA.ListEventsSince(context.Background(), sess.SessionID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Kind == api.EventTurnCancelled || ev.Kind == api.EventTurnFailed {
			t.Fatalf("pod shutdown must not emit %s event", ev.Kind)
		}
	}

	// Peer pod-b immediately picks up the session on Tick without waiting 60s for lease expiry.
	peerProv := llm.NewScriptedProvider(
		func(llm.StreamRequest) (llm.StreamResult, error) {
			return llm.StreamResult{
				ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"新节点已接管完成"}`)},
			}, nil
		},
	)
	hostB := &fakeHost{provider: peerProv}
	rtB := New(stB, hostB, nil, Config{Owner: "pod-b", LeaseMs: 60_000})
	rtB.Tick(context.Background(), time.Now())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hostB.runCount() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hostB.runCount() < 1 {
		t.Fatal("pod-b did not pick up handed-off session")
	}
	if len(hostB.sent) != 1 || hostB.sent[0] != "新节点已接管完成" {
		t.Fatalf("pod-b sent=%v, want [新节点已接管完成]", hostB.sent)
	}
}

func TestRuntimeShutdownDrainsQuickRunAndRejectsNewWakes(t *testing.T) {
	blk := &blockingProvider{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		reply:   "正常完成",
	}
	h := newHarness(t, Config{Owner: "pod-drain"})
	h.host.provider = blk

	h.say("马上就好")
	select {
	case <-blk.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("run never started")
	}

	shutDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutDone <- h.rt.Shutdown(ctx)
	}()

	time.Sleep(25 * time.Millisecond)
	close(blk.release)

	select {
	case err := <-shutDone:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown hung")
	}

	if h.host.runCount() != 1 || len(h.host.sent) != 1 || h.host.sent[0] != "正常完成" {
		t.Fatalf("unexpected run state: runs=%d sent=%v", h.host.runCount(), h.host.sent)
	}

	// Further Wake calls on a draining runtime must not acquire leases.
	h.say("排空后的消息")
	time.Sleep(50 * time.Millisecond)
	if h.host.runCount() != 1 {
		t.Fatalf("draining runtime started a new run: runs=%d", h.host.runCount())
	}
}
