package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

func (h *fakeHost) PrepareComputer(context.Context, Session, string, bool) error { return nil }

type offlineHost struct {
	*fakeHost
	wakes, checks int
}

func (h *offlineHost) PrepareComputer(_ context.Context, _ Session, _ string, wake bool) error {
	h.checks++
	if wake {
		h.wakes++
	}
	return errors.New("private driver error")
}

// Any lease lookup, background launch or regular runner call would panic.
type unreachableComputer struct {
	RunnerClient
	backgroundRunner
}

func TestOfflineComputerOnlyBlocksDependentCalls(t *testing.T) {
	h := newHarness(t, Config{SpillChars: 120})
	host := &offlineHost{fakeHost: h.host}
	h.rt.SetHost(host)
	h.rt.runners = unreachableComputer{}
	h.sess.RunnerID = "vm-test"
	st := &runState{sess: h.sess, runID: "run", owed: true}
	st.emp.RunnerTools = []llm.ToolSpec{{Name: "Read"}, {Name: "Write"}, {Name: "Bash"}}
	st.emp.Tools = []Tool{{
		Spec:    llm.ToolSpec{Name: "summary"},
		Prepare: func(context.Context, Call) (Preflight, error) { return Preflight{Effect: protocol.EffectNone}, nil },
		Run:     func(context.Context, Call) (Result, error) { return Result{Output: strings.Repeat("notes", 50)}, nil },
	}}
	dispatch := func(c llm.ToolCall) Result {
		return h.rt.dispatch(t.Context(), st, Call{Session: st.sess, RunID: st.runID, ID: c.ID, Name: c.Name, Args: c.Arguments})
	}
	res := dispatch(call("summary", "{}"))
	if res.IsError || !strings.Contains(res.Output, "已截断") || host.wakes != 0 || host.checks != 1 {
		t.Fatalf("large service result=%+v, wakes=%d checks=%d", res, host.wakes, host.checks)
	}
	res = dispatch(call("Bash", `{"command":"git push origin main"}`))
	if res.Failure != FailureDenied || host.wakes != 0 {
		t.Fatalf("denied operation woke computer: %+v", res)
	}
	for _, c := range []llm.ToolCall{
		call("Read", `{"file_path":"plan.txt"}`),
		writeReport,
		call("Bash", `{"command":"pwd"}`),
	} {
		res := dispatch(c)
		if !res.IsError || res.Failure != FailureUnavailable || strings.Contains(res.Output, "private") {
			t.Fatalf("%s result=%+v", c.Name, res)
		}
	}
	if host.wakes != 3 || !st.recovery.pending || len(h.host.actions) != 0 {
		t.Fatalf("wakes=%d, recovery=%+v actions=%v", host.wakes, st.recovery, h.host.actions)
	}
	edit := Call{Name: writeReport.Name, Args: writeReport.Arguments}
	other := Call{Name: "external", Args: []byte("{}")}
	st.recovery.attempts[attemptKey(other)] = FailureUnconfirmed
	if st.recovery.blocked(edit) == nil {
		t.Fatal("repeated write allowed before cloud registration")
	}
	st.recovery.computerReady()
	if st.recovery.blocked(edit) != nil || st.recovery.blocked(other) == nil {
		t.Fatal("reconnection should only release writes blocked before dispatch")
	}
	if res := h.rt.askUser(t.Context(), st, Call{Name: "request_takeover"}, ActionTakeover, "login", nil); res.Failure != FailureUnavailable || len(h.host.actions) != 0 {
		t.Fatalf("offered a desktop while offline: %+v", res)
	}
}

func TestUnavailableComputerCannotCreateOrExecuteBlindEditApproval(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(writeReport), textStep("wait"), textStep("done"))
	a := h.askedWrite()
	h.rt.SetHost(&offlineHost{fakeHost: h.host})
	if _, err := h.rt.RespondAction(t.Context(), a.ActionID, Decision{Allow: true}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	if result, _ := h.lastActionResult(); !strings.Contains(result, "没有执行") || len(pc.wrote()) != 0 {
		t.Fatalf("approved edit while offline: %s, writes %v", result, pc.wrote())
	}
	sess, err := h.rt.store.GetSession(t.Context(), h.sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	st := &runState{sess: sess, runID: "next", emp: Employee{RunnerTools: h.host.runnerTools, Unsandboxed: true}}
	call := Call{Session: sess, RunID: st.runID, ID: "next-edit", Name: writeReport.Name, Args: writeReport.Arguments}
	res, status := h.rt.dispatchCall(t.Context(), st, call)
	if res.Failure != FailureUnavailable || status != string(protocol.ToolStatusError) || len(h.host.actions) != 1 {
		t.Fatalf("new edit while offline: result=%+v status=%s actions=%v", res, status, h.host.actions)
	}
	h.rt.SetHost(h.host)
	a.PreconditionHash = "" // Earlier versions could request approval after a failed read.
	if result := h.rt.executeApproved(t.Context(), st, a); result.ran || !strings.Contains(result.text, "快照") || len(pc.wrote()) != 0 {
		t.Fatalf("legacy approval ran without a snapshot: %+v", result)
	}
}

func TestComputerWaitIsScopedDeduplicatedAndSuperseded(t *testing.T) {
	for _, scenario := range []string{"resume", "cancel", "new_message"} {
		t.Run(scenario, func(t *testing.T) {
			h := newHarness(t, Config{})
			h.rt.SetHost(&offlineHost{fakeHost: h.host})
			ctx := t.Context()
			h.sess.RunnerID = "vm-owner"
			if err := h.rt.store.SetRunner(ctx, h.sess.SessionID, h.sess.RunnerID); err != nil {
				t.Fatal(err)
			}
			st := &runState{sess: h.sess, runID: "offline", owed: true, tainted: true}
			if !h.rt.awaitComputer(ctx, st) || !h.rt.awaitComputer(ctx, st) || h.rt.store.Runnable(ctx, h.sess.SessionID, nowMs()) {
				t.Fatal("a parked review must not start a retry loop")
			}
			assertWake := func(org, user, runner string, count int) {
				t.Helper()
				ids, err := h.rt.store.releaseComputerWait(ctx, org, user, runner)
				if err != nil || len(ids) != count || (count == 1 && ids[0] != h.sess.SessionID) {
					t.Fatalf("resumed %q, expected %d: %v", ids, count, err)
				}
			}
			assertWake("o", "other", "vm-owner", 0)
			assertWake("o", "u", "desktop", 0)
			assertWake("other", "u", "vm-owner", 0)
			switch scenario {
			case "cancel":
				h.rt.endRun(st, api.EventTurnCancelled, api.TurnCancelled{TurnID: st.runID})
			case "new_message":
				if _, _, err := h.rt.store.Enqueue(ctx, InboxItem{SessionID: h.sess.SessionID, Kind: KindMessage, Sender: SenderUser, Text: "不用写了"}); err != nil {
					t.Fatal(err)
				}
				if ok, err := h.rt.takeInbox(ctx, st); err != nil || !ok {
					t.Fatalf("take user message: %v", err)
				}
			case "resume":
				assertWake("o", "u", "vm-owner", 1)
				items, err := h.rt.store.PendingInbox(ctx, h.sess.SessionID)
				if err != nil || len(items) != 1 || items[0].Kind != KindSystem || !items[0].Taint || items[0].Text != cloudNotice {
					t.Fatalf("expected one review, got %v %v", items, err)
				}
			}
			assertWake("o", "u", "vm-owner", 0)
		})
	}
}

func TestReadBeforeWriteAllowsOneCorrectionOnlyAfterReadingSameFile(t *testing.T) {
	st := &runState{}
	g := gated{}
	g.in.Op = "fs.edit"
	edit := Call{Name: "Edit", Args: writeReport.Arguments}
	blocked := Result{IsError: true, Failure: failureNeedsRead}
	read := func(path string) {
		t.Helper()
		g := gated{}
		g.in.Op = "fs.read"
		st.recordAttempt(Call{Name: "Read", Args: []byte(`{"file_path":"` + path + `"}`)}, g, &Result{})
	}
	st.recordAttempt(edit, g, &blocked)
	read("other.md")
	if b := st.recovery.blocked(edit); b == nil || b.Failure != failureNeedsRead {
		t.Fatal("a different file unlocked the edit")
	}
	read("report.md")
	if b := st.recovery.blocked(edit); b != nil {
		t.Fatal("a verified precondition failure did not unlock after reading the file")
	}
	st.recordAttempt(edit, g, &blocked)
	read("report.md")
	if b := st.recovery.blocked(edit); b == nil {
		t.Fatal("unbounded retry of the same edit")
	}

	st = &runState{}
	st.recordAttempt(edit, g, &Result{IsError: true, Output: "File has not been read yet. Read it first before writing to it."})
	read("report.md")
	if b := st.recovery.blocked(edit); b == nil || b.Failure != FailureUnconfirmed {
		t.Fatal("an unverified error string unlocked a write")
	}
}
