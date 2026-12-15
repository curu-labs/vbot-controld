package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

type fakeHost struct {
	mu       sync.Mutex
	provider llm.Provider
	tools    []Tool
	bots     map[string][2]string // name → bot id, session id
	sent     []string
	actions  []Action
	runs     int
	spoke    []bool
	// runnerTools and unsandboxed describe the employee's computer.
	runnerTools []llm.ToolSpec
	unsandboxed bool
	resolved    []string // action id:decision:via
}

func (h *fakeHost) Employee(ctx context.Context, s Session) (Employee, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return Employee{BotID: s.BotID, Name: "小助", Provider: h.provider, Tools: h.tools, RunnerTools: h.runnerTools, Unsandboxed: h.unsandboxed}, nil
}
func (h *fakeHost) BeforeRun(context.Context, Session, string) error { return nil }

func (h *fakeHost) PollTask(context.Context, Session, Task) (RemoteSnapshot, error) {
	return RemoteSnapshot{}, nil
}
func (h *fakeHost) ResolveBot(_ context.Context, _ Session, name string) (string, string, string, error) {
	b, ok := h.bots[name]
	if !ok {
		return "", "", "", errors.New("no such bot")
	}
	return b[0], name, b[1], nil
}
func (h *fakeHost) SentToUser(_ context.Context, _ Session, _ string, text string) {
	h.mu.Lock()
	h.sent = append(h.sent, text)
	h.mu.Unlock()
}
func (h *fakeHost) ActionCreated(_ context.Context, _ Session, _ string, a Action) {
	h.mu.Lock()
	h.actions = append(h.actions, a)
	h.mu.Unlock()
}
func (h *fakeHost) ActionResolved(_ context.Context, a Action, decision, via string) {
	h.mu.Lock()
	h.resolved = append(h.resolved, a.ActionID+":"+decision+":"+via)
	h.mu.Unlock()
}
func (h *fakeHost) RunEnded(_ context.Context, _ Session, _ uint64, spoke bool) {
	h.mu.Lock()
	h.runs++
	h.spoke = append(h.spoke, spoke)
	h.mu.Unlock()
}

func (h *fakeHost) runCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.runs
}

type harness struct {
	t    *testing.T
	rt   *Runtime
	host *fakeHost
	sess Session
}

func newHarness(t *testing.T, cfg Config, steps ...llm.ScriptedStep) *harness {
	t.Helper()
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{
		DSN:          "file:" + t.Name() + "?mode=memory&cache=shared",
		MaxOpenConns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	st, err := NewStore(gdb, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{provider: llm.NewScriptedProvider(steps...), bots: map[string][2]string{}}
	rt := New(st, host, nil, cfg)
	sess, err := st.CreateSession(context.Background(), Session{OrgID: "o", UserID: "u", BotID: "b1"})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, rt: rt, host: host, sess: sess}
}

func (h *harness) say(text string) {
	h.t.Helper()
	if _, err := h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: SenderUser, Text: text}); err != nil {
		h.t.Fatal(err)
	}
}

// waitRuns waits until n runs ended and the loop is asleep.
func (h *harness) waitRuns(n int) {
	h.t.Helper()
	h.waitFor(func() bool { return h.host.runCount() >= n })
}

// waitFor waits until cond holds and the loop is asleep.
func (h *harness) waitFor(cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() && !h.rt.Running(h.sess.SessionID) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatalf("timed out (runs %d)", h.host.runCount())
}

// event decodes the payload of the last persisted client event of kind.
func (h *harness) event(kind string, out any) {
	h.t.Helper()
	evs, err := h.rt.Store().ListEventsSince(context.Background(), h.sess.SessionID, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == kind {
			if err := json.Unmarshal(evs[i].Payload, out); err != nil {
				h.t.Fatalf("decode %s %s: %v", kind, evs[i].Payload, err)
			}
			return
		}
	}
	h.t.Fatalf("no %s event in %+v", kind, evs)
}

func call(name, args string) llm.ToolCall {
	return llm.ToolCall{ID: "c_" + name, Name: name, Arguments: json.RawMessage(args)}
}

func toolStep(calls ...llm.ToolCall) llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{ToolCalls: calls}, nil }
}

func textStep(text string) llm.ScriptedStep {
	return func(llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: text}, nil }
}

func lastUserText(req llm.StreamRequest) string {
	for i := len(req.Messages) - 1; i >= 0; i-- {
		m := req.Messages[i]
		if m.Role != llm.RoleUser {
			continue
		}
		var b strings.Builder
		for _, bl := range m.Blocks {
			b.WriteString(bl.Text + bl.Content)
		}
		return b.String()
	}
	return ""
}

func TestSendRepliesAndSleeps(t *testing.T) {
	h := newHarness(t, Config{},
		toolStep(call(ToolSend, `{"recipient":"user","text":"收到，马上处理"}`)),
		textStep("done thinking"),
	)
	h.say("帮我看下日程")
	h.waitRuns(1)

	if len(h.host.sent) != 1 || h.host.sent[0] != "收到，马上处理" || !h.host.spoke[0] {
		t.Fatalf("sent=%v spoke=%v", h.host.sent, h.host.spoke)
	}
	msgs, _ := h.rt.Store().ListMessages(context.Background(), h.sess.SessionID, "", "", 0, 10)
	if len(msgs) != 2 || msgs[0].Direction != "in" || msgs[1].Direction != "out" {
		t.Fatalf("chat log: %+v", msgs)
	}
	s, _ := h.rt.Store().GetSession(context.Background(), h.sess.SessionID)
	if s.Status != SessionIdle {
		t.Fatalf("status %q", s.Status)
	}
	var out api.Message
	h.event(api.EventMessage, &out)
	if out.ID != msgs[1].ID || out.Direction != "out" || out.Peer != "user" || out.Text != "收到，马上处理" || out.InboxID != "" || out.CreatedAtMs == 0 {
		t.Fatalf("message event %+v", out)
	}
	var done api.TurnCompleted
	h.event(api.EventTurnCompleted, &done)
	if done.TurnID == "" || !done.Spoke || done.Usage == nil {
		t.Fatalf("turn_completed %+v", done)
	}
}

func TestNudgesWhenHumanUnanswered(t *testing.T) {
	var nudge string
	h := newHarness(t, Config{},
		textStep("I'll just think"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			nudge = lastUserText(req)
			return llm.StreamResult{ToolCalls: []llm.ToolCall{call(ToolSend, `{"recipient":"user","text":"好的"}`)}}, nil
		},
		textStep("ok"),
	)
	h.say("在吗")
	h.waitRuns(1)
	if !strings.Contains(nudge, "send") || len(h.host.sent) != 1 {
		t.Fatalf("nudge=%q sent=%v", nudge, h.host.sent)
	}
}

func TestApprovalRunsFrozenArgsAndReportsToInbox(t *testing.T) {
	var ran json.RawMessage
	var report string
	h := newHarness(t, Config{},
		toolStep(call("post_tweet", `{"text":"hello"}`)),
		textStep("wait for approval"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			report = lastUserText(req)
			return llm.StreamResult{Text: "noted"}, nil
		},
	)
	h.host.tools = []Tool{{
		Spec: llm.ToolSpec{Name: "post_tweet"},
		Prepare: func(context.Context, Call) (Preflight, error) {
			return Preflight{Effect: protocol.EffectExternal, Reason: "posts publicly"}, nil
		},
		Run: func(_ context.Context, c Call) (Result, error) {
			ran = c.Args
			return Result{Output: "posted"}, nil
		},
	}}
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "发条推"})
	h.waitRuns(1)
	if len(h.host.actions) != 1 || ran != nil {
		t.Fatalf("actions=%v ran=%s", h.host.actions, ran)
	}
	s, _ := h.rt.Store().GetSession(context.Background(), h.sess.SessionID)
	if s.Status != SessionWaiting {
		t.Fatalf("status %q", s.Status)
	}
	var req api.PendingActionView
	h.event(api.EventApprovalRequested, &req)
	if req.ActionID != h.host.actions[0].ActionID || req.Kind != api.ActionApproval || req.SessionID != h.sess.SessionID || req.TurnID == "" ||
		req.ToolCallID != "c_post_tweet" || req.ToolName != "post_tweet" || string(req.Arguments) != `{"text":"hello"}` || req.Reason != "posts publicly" {
		t.Fatalf("approval_requested %+v", req)
	}
	if _, err := h.rt.RespondAction(context.Background(), h.host.actions[0].ActionID, Decision{Allow: true, Via: api.ViaDesktop}); err != nil {
		t.Fatal(err)
	}
	var res api.ApprovalResolved
	h.event(api.EventApprovalResolved, &res)
	if res.ActionID != req.ActionID || res.ToolCallID != "c_post_tweet" || res.Decision != api.DecisionAllowOnce || res.Via != api.ViaDesktop {
		t.Fatalf("approval_resolved %+v", res)
	}
	h.waitRuns(2)
	if string(ran) != `{"text":"hello"}` || !strings.Contains(report, "posted") || !strings.Contains(report, "批准") {
		t.Fatalf("ran=%s report=%q", ran, report)
	}
	if _, err := h.rt.RespondAction(context.Background(), h.host.actions[0].ActionID, Decision{Allow: true}); !errors.Is(err, ErrActionDecided) {
		t.Fatalf("second decision: %v", err)
	}
}

func TestLongToolMovesToBackground(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var bgNote, doneNote string
	h := newHarness(t, Config{ForegroundWait: 30 * time.Millisecond},
		toolStep(call("crawl", `{}`)),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			mu.Lock()
			bgNote = lastUserText(req)
			mu.Unlock()
			close(release)
			return llm.StreamResult{Text: "sleep"}, nil
		},
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			mu.Lock()
			doneNote = lastUserText(req)
			mu.Unlock()
			return llm.StreamResult{Text: "fine"}, nil
		},
	)
	h.host.tools = []Tool{{
		Spec: llm.ToolSpec{Name: "crawl"}, Background: true,
		Prepare: func(context.Context, Call) (Preflight, error) { return Preflight{Effect: protocol.EffectNone}, nil },
		Run: func(ctx context.Context, _ Call) (Result, error) {
			<-release
			return Result{Output: "42 pages"}, nil
		},
	}}
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "go"})
	// The result may arrive within the same run or wake a new one.
	h.waitFor(func() bool { mu.Lock(); defer mu.Unlock(); return doneNote != "" })
	if !strings.Contains(bgNote, "后台") || !strings.Contains(doneNote, "42 pages") {
		t.Fatalf("bg=%q done=%q", bgNote, doneNote)
	}
	ts, _ := h.rt.Store().ListTasks(context.Background(), h.sess.SessionID, 5)
	if len(ts) != 1 || ts[0].Status != taskDone || ts[0].Kind != api.TaskRunnerTool {
		t.Fatalf("tasks %+v", ts)
	}
	var started api.TaskStarted
	h.event(api.EventTaskStarted, &started)
	if started.Handle != ts[0].Handle || started.Kind != api.TaskRunnerTool || started.ToolCallID != "c_crawl" || started.Title == "" {
		t.Fatalf("task_started %+v", started)
	}
	var finished api.TaskFinished
	h.waitFor(func() bool {
		evs, _ := h.rt.Store().ListEventsSince(context.Background(), h.sess.SessionID, 0)
		for _, e := range evs {
			if e.Kind == api.EventTaskFinished {
				return true
			}
		}
		return false
	})
	h.event(api.EventTaskFinished, &finished)
	if finished.Handle != ts[0].Handle || finished.Kind != api.TaskRunnerTool || finished.Status != taskDone || finished.Title != started.Title {
		t.Fatalf("task_finished %+v", finished)
	}
}

func TestRemindMeDeliversLater(t *testing.T) {
	var reminded string
	h := newHarness(t, Config{},
		toolStep(call(ToolRemindMe, `{"after_minutes":5,"note":"跟进报价","promise_to":"user"}`)),
		textStep("sleep"),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			reminded = lastUserText(req)
			return llm.StreamResult{Text: "ok"}, nil
		},
	)
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "start"})
	h.waitRuns(1)
	ctx := context.Background()
	if h.rt.store.Runnable(ctx, h.sess.SessionID, nowMs()) {
		t.Fatal("reminder due too early")
	}
	var set api.ReminderView
	h.event(api.EventReminderSet, &set)
	if set.InboxID == "" || set.Note != "跟进报价" || set.PromiseTo != "user" || set.DeliverAtMs <= nowMs() || set.CreatedAtMs == 0 {
		t.Fatalf("reminder_set %+v", set)
	}
	items, _ := h.rt.store.PendingInbox(ctx, h.sess.SessionID)
	if len(items) != 1 || items[0].ReminderView() != set {
		t.Fatalf("pending reminder %+v vs event %+v", items, set)
	}
	h.rt.Tick(ctx, time.Now().Add(6*time.Minute))
	if h.host.runCount() != 1 {
		t.Fatal("tick woke a session before its reminder in real time")
	}
	// DueSessions uses the tick time; claiming uses the wall clock, so move the item.
	if err := h.rt.store.gdb.WithContext(ctx).
		Model(&controldb.AgentInboxRecord{}).
		Where("kind = ?", KindReminder).
		Update("deliver_at_ms", nowMs()-1).Error; err != nil {
		t.Fatal(err)
	}
	h.rt.Tick(ctx, time.Now())
	h.waitRuns(2)
	if !strings.Contains(reminded, "跟进报价") {
		t.Fatalf("reminder text %q", reminded)
	}
}

func TestSendToColleagueAndHopLimit(t *testing.T) {
	h := newHarness(t, Config{MaxBotHops: 2},
		toolStep(call(ToolSend, `{"recipient":"小研","text":"帮我查下竞品"}`)),
		textStep("wait"),
	)
	ctx := context.Background()
	other, _ := h.rt.store.CreateSession(ctx, Session{OrgID: "o", UserID: "u", BotID: "b2"})
	h.host.bots["小研"] = [2]string{"b2", other.SessionID}
	// Mark the colleague as busy elsewhere so its loop does not run in this test.
	if ok, _ := h.rt.store.TryAcquire(ctx, other.SessionID, "other-pod", 60_000); !ok {
		t.Fatal("lease")
	}
	h.rt.Deliver(ctx, InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "start"})
	h.waitRuns(1)
	items, _ := h.rt.store.PendingInbox(ctx, other.SessionID)
	if len(items) != 1 || items[0].Sender != BotRef("b1") || items[0].Depth != 1 {
		t.Fatalf("colleague inbox %+v", items)
	}

	st := &runState{sess: h.sess, emp: Employee{BotID: "b1", Name: "小助"}, depth: 2}
	res := h.rt.toolSend(ctx, st, Call{Args: json.RawMessage(`{"to":"小研","text":"again"}`)})
	if !res.IsError || !strings.Contains(res.Output, "暂停") {
		t.Fatalf("hop limit not enforced: %+v", res)
	}
}

func TestWindowSlideFoldsIntoNotes(t *testing.T) {
	var foldPrompt string
	big := strings.Repeat("x", 3000)
	h := newHarness(t, Config{DefaultContextWindow: 2000, WindowFraction: 0.5},
		textStep("thinking "+big),
		func(req llm.StreamRequest) (llm.StreamResult, error) {
			if req.Purpose != llm.PurposeCompact {
				t.Errorf("wrong fold purpose: %s", req.Purpose)
			}
			foldPrompt = lastUserText(req)
			return llm.StreamResult{Text: "## 在做\n- 整理资料"}, nil
		},
		textStep("ok"),
	)
	ctx := context.Background()
	h.rt.Deliver(ctx, InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "one"})
	h.waitRuns(1)
	h.rt.Deliver(ctx, InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "two"})
	h.waitRuns(2)
	s, _ := h.rt.store.GetSession(ctx, h.sess.SessionID)
	if !strings.Contains(foldPrompt, "即将滑出") || !strings.Contains(s.Notes, "整理资料") || s.WindowStartSeq <= 1 {
		t.Fatalf("fold=%q notes=%q start=%d", foldPrompt, s.Notes, s.WindowStartSeq)
	}
	var nu api.NotesUpdated
	h.event(api.EventNotesUpdated, &nu)
	if nu.Reason != "window" || nu.NotesVersion < 1 || nu.NotesVersion != s.NotesVersion {
		t.Fatalf("notes_updated %+v, session notes_version %d", nu, s.NotesVersion)
	}
	// SaveNotes reports the version it wrote.
	v, err := h.rt.store.SaveNotes(ctx, h.sess.SessionID, "## 在做\n- 下一件事")
	if err != nil || v != s.NotesVersion+1 {
		t.Fatalf("SaveNotes = %d, %v (was %d)", v, err, s.NotesVersion)
	}
}
