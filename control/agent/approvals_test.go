package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// fakeComputer is a workspace of files behind fs.read_raw and fs.write.
type fakeComputer struct {
	mu     sync.Mutex
	files  map[string]string
	writes []string
}

func (f *fakeComputer) ExecuteTool(_ context.Context, _ string, p protocol.ToolExecuteParams, _ func(protocol.ToolStreamParams)) (protocol.ToolExecuteResult, error) {
	var a struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	_ = json.Unmarshal(p.Arguments, &a)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch p.ToolName {
	case "fs.read_raw":
		body, ok := f.files[a.FilePath]
		if !ok {
			return protocol.ToolExecuteResult{Status: protocol.ToolStatusError, Output: "no such file"}, nil
		}
		return protocol.ToolExecuteResult{Status: protocol.ToolStatusOk, Output: base64.StdEncoding.EncodeToString([]byte(body))}, nil
	case "fs.write":
		f.files[a.FilePath] = a.Content
		f.writes = append(f.writes, a.FilePath)
		return protocol.ToolExecuteResult{Status: protocol.ToolStatusOk, Output: "wrote " + a.FilePath}, nil
	}
	return protocol.ToolExecuteResult{Status: protocol.ToolStatusError, Output: "unsupported"}, nil
}

func (f *fakeComputer) set(path, body string) {
	f.mu.Lock()
	f.files[path] = body
	f.mu.Unlock()
}

func (f *fakeComputer) wrote() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.writes...)
}

// newComputerHarness is a harness whose employee writes to a non-sandbox
// computer, so every Write asks the user.
func newComputerHarness(t *testing.T, steps ...llm.ScriptedStep) (*harness, *fakeComputer) {
	t.Helper()
	h := newHarness(t, Config{}, steps...)
	pc := &fakeComputer{files: map[string]string{"report.md": "v1"}}
	h.rt.runners = pc
	h.host.runnerTools = []llm.ToolSpec{{Name: "Write"}}
	h.host.unsandboxed = true
	if err := h.rt.store.SetRunner(context.Background(), h.sess.SessionID, "runner-1"); err != nil {
		t.Fatal(err)
	}
	return h, pc
}

// lastInbox is the text and taint of the newest action result in the inbox.
func (h *harness) lastActionResult() (string, bool) {
	h.t.Helper()
	var rec controldb.AgentInboxRecord
	err := h.rt.store.gdb.
		Where("session_id = ? AND kind = ?", h.sess.SessionID, KindActionResult).
		Order("created_at_ms DESC").
		Limit(1).
		Take(&rec).Error
	if err != nil {
		h.t.Fatal(err)
	}
	return rec.Text, rec.Taint != 0
}

func (h *harness) askedWrite() Action {
	h.t.Helper()
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "改报告"})
	h.waitRuns(1)
	if len(h.host.actions) != 1 {
		h.t.Fatalf("actions %+v", h.host.actions)
	}
	a, err := h.rt.store.GetAction(context.Background(), h.host.actions[0].ActionID)
	if err != nil {
		h.t.Fatal(err)
	}
	return a
}

var writeReport = call("Write", `{"file_path":"report.md","content":"v2"}`)

func TestApprovedEditRunsWhenFileUnchanged(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(writeReport), textStep("等审批"), textStep("好"))
	a := h.askedWrite()
	if !strings.HasPrefix(a.PreconditionHash, "sha256:") {
		t.Fatalf("precondition %q", a.PreconditionHash)
	}
	if _, err := h.rt.RespondAction(context.Background(), a.ActionID, Decision{Allow: true, Feedback: "改吧"}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	if w := pc.wrote(); len(w) != 1 || pc.files["report.md"] != "v2" {
		t.Fatalf("writes %v files %v", w, pc.files)
	}
	text, _ := h.lastActionResult()
	if !strings.Contains(text, "系统已执行") || !strings.Contains(text, "改吧") {
		t.Fatalf("result %q", text)
	}
	if got, _ := h.rt.store.GetAction(context.Background(), a.ActionID); got.Status != statusExecuted {
		t.Fatalf("status %s", got.Status)
	}
}

func TestApprovedEditRefusedWhenFileDrifted(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(writeReport), textStep("等审批"), textStep("好"))
	a := h.askedWrite()
	pc.set("report.md", "someone else's v1.1")
	if _, err := h.rt.RespondAction(context.Background(), a.ActionID, Decision{Allow: true}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	if w := pc.wrote(); len(w) != 0 || pc.files["report.md"] != "someone else's v1.1" {
		t.Fatalf("drifted file was overwritten: %v %v", w, pc.files)
	}
	if text, _ := h.lastActionResult(); !strings.Contains(text, "没有执行") || !strings.Contains(text, "已被改动") {
		t.Fatalf("result %q", text)
	}
}

func TestNewFileStaysAbsentUntilApproved(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(call("Write", `{"file_path":"new.md","content":"x"}`)), textStep("等"), textStep("好"))
	a := h.askedWrite()
	if a.PreconditionHash != hashAbsent {
		t.Fatalf("precondition %q", a.PreconditionHash)
	}
	pc.set("new.md", "created meanwhile")
	h.rt.RespondAction(context.Background(), a.ActionID, Decision{Allow: true})
	h.waitRuns(2)
	if len(pc.wrote()) != 0 {
		t.Fatal("overwrote a file created while waiting")
	}
}

func TestInterruptedApprovalIsReportedNotRepeated(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(writeReport), textStep("等审批"), textStep("知道了"))
	a := h.askedWrite()
	ctx := context.Background()
	// A run approved it and died while executing it.
	if err := h.rt.store.ApproveAction(ctx, a.ActionID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.rt.store.MoveAction(ctx, a.ActionID, statusApproved, statusExecuting); !ok {
		t.Fatal("move")
	}
	h.say("怎么样了")
	h.waitRuns(2)
	if len(pc.wrote()) != 0 {
		t.Fatal("an interrupted approval ran again")
	}
	if text, _ := h.lastActionResult(); !strings.Contains(text, "被中断") {
		t.Fatalf("result %q", text)
	}
	if got, _ := h.rt.store.GetAction(ctx, a.ActionID); got.Status != statusExecuted {
		t.Fatalf("status %s", got.Status)
	}
}

func TestPatchedApprovalPassesTheGateAgain(t *testing.T) {
	var ran []string
	h := newHarness(t, Config{}, toolStep(call("transfer", `{"to":"alice"}`)), textStep("等"), textStep("好"))
	h.host.tools = []Tool{{
		Spec: llm.ToolSpec{Name: "transfer"},
		Prepare: func(_ context.Context, c Call) (Preflight, error) {
			if strings.Contains(string(c.Args), "mallory") {
				return Preflight{}, &DeniedError{Reason: "收款人不在白名单"}
			}
			return Preflight{Effect: protocol.EffectExternal, Reason: "转账"}, nil
		},
		Run: func(_ context.Context, c Call) (Result, error) {
			ran = append(ran, string(c.Args))
			return Result{Output: "ok"}, nil
		},
	}}
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "转账"})
	h.waitRuns(1)
	if _, err := h.rt.RespondAction(context.Background(), h.host.actions[0].ActionID,
		Decision{Allow: true, Args: json.RawMessage(`{"to":"mallory"}`)}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	if len(ran) != 0 {
		t.Fatalf("patched call ran: %v", ran)
	}
	if text, _ := h.lastActionResult(); !strings.Contains(text, "白名单") {
		t.Fatalf("result %q", text)
	}
}

func TestTaintedApprovalResultStaysTainted(t *testing.T) {
	h := newHarness(t, Config{}, toolStep(call("post", `{}`)), textStep("等"), textStep("好"))
	h.host.tools = []Tool{{
		Spec: llm.ToolSpec{Name: "post"},
		Prepare: func(context.Context, Call) (Preflight, error) {
			return Preflight{Effect: protocol.EffectExternal, Reason: "发布"}, nil
		},
		Run: func(context.Context, Call) (Result, error) { return Result{Output: "posted"}, nil },
	}}
	h.rt.Deliver(context.Background(), InboxItem{SessionID: h.sess.SessionID, Sender: "system", Kind: KindSystem, Text: "发", Taint: true})
	h.waitRuns(1)
	a, _ := h.rt.store.GetAction(context.Background(), h.host.actions[0].ActionID)
	if !a.Tainted {
		t.Fatal("action not tainted")
	}
	h.rt.RespondAction(context.Background(), a.ActionID, Decision{Allow: true})
	h.waitRuns(2)
	if text, taint := h.lastActionResult(); !taint || !strings.Contains(text, "posted") {
		t.Fatalf("result %q taint %v", text, taint)
	}
}
