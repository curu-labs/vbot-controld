package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

func TestClassifyFailureFromTypedErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want FailureKind
	}{
		{fmt.Errorf("query: %w", context.DeadlineExceeded), FailureTransient},
		{context.Canceled, FailureCancelled},
		{fs.ErrPermission, FailureAuth},
		{fs.ErrNotExist, FailureNotFound},
		{&DeniedError{"refused"}, FailureDenied},
		{&protocol.RpcError{Code: protocol.CodeInvalidParams}, FailureInvalid},
		{&protocol.RpcError{Code: protocol.CodeMethodNotFound}, FailureMissing},
		{errors.New("HTTP 403: access required; retry"), FailureUnknown},
	} {
		if got := classifyFailure(tc.err); got != tc.want {
			t.Errorf("%v: got %s, want %s", tc.err, got, tc.want)
		}
	}
}

func recoveryTool(name string, effect protocol.ToolEffect, run func() (Result, error)) Tool {
	return Tool{
		Spec:    llm.ToolSpec{Name: name},
		Prepare: func(context.Context, Call) (Preflight, error) { return Preflight{Effect: effect}, nil },
		Run:     func(context.Context, Call) (Result, error) { return run() },
	}
}

func timedOutQuery() Tool {
	return recoveryTool("query", protocol.EffectNone, func() (Result, error) {
		return Result{}, fmt.Errorf("private detail: %w", context.DeadlineExceeded)
	})
}

func TestReadReviewHoldsErrorBeforeStreamingOrSending(t *testing.T) {
	const answer = "纪要显示联调比计划晚了两天，实时状态还没有核实。"
	h := newHarness(t, Config{},
		toolStep(call("query", "{}")),
		toolStep(call(ToolSend, `{"recipient":"user","text":"Plane 查询超时，请稍后再试。"}`)),
		toolStep(call(ToolSend, `{"recipient":"user","text":"`+answer+`"}`)),
		textStep("done"),
	)
	h.host.tools = []Tool{timedOutQuery()}
	h.say("先查最新状态，查不到就用我贴的计划和纪要。")
	h.waitRuns(1)
	reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
	if len(reqs) != 4 || !strings.Contains(reqs[1].SystemPrompt, "超时") || strings.Contains(reqs[1].SystemPrompt, "private detail") ||
		!strings.Contains(lastUserText(reqs[2]), readReview) {
		t.Fatalf("unexpected review sequence (%d requests)", len(reqs))
	}
	msgs, err := h.rt.Store().ListMessages(t.Context(), h.sess.SessionID, SenderUser, "", 0, 10)
	if err != nil || len(msgs) != 2 || msgs[1].Text != answer || len(h.host.sent) != 1 || h.host.sent[0] != answer {
		t.Fatalf("published: %+v, pushed: %q, err: %v", msgs, h.host.sent, err)
	}
	events, err := h.rt.Store().ListEventsSince(t.Context(), h.sess.SessionID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Kind == api.EventMessageDelta {
			t.Fatalf("reviewed drafts leaked: %s", e.Payload)
		}
	}
}

func TestReadReviewHasOneBudgetAndAFactualFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		candidate llm.ScriptedStep
	}{
		{"silent", textStep("done")},
		{"error_only", toolStep(call(ToolSend, `{"recipient":"user","text":"查询失败。"}`))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, Config{}, toolStep(call("query", "{}")), tc.candidate, textStep("done"))
			h.host.tools = []Tool{timedOutQuery()}
			h.say("仅核查今天的线上记录。")
			h.waitRuns(1)
			reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
			if len(reqs) != 3 || !strings.Contains(lastUserText(reqs[2]), readReview) || len(h.host.sent) != 1 || h.host.sent[0] != readFallback {
				t.Fatalf("requests=%d sent=%v", len(reqs), h.host.sent)
			}
		})
	}
}

func TestNoReviewForNormalOrUsefulReply(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pre    []llm.ScriptedStep
		answer string
	}{
		{"conversation", nil, "按这个交期估算，回归时间偏紧。"},
		{"source_limit", []llm.ScriptedStep{toolStep(call("query", "{}"))}, "没有拿到指定来源的最新记录，无法确认是否仍在延期。"},
		{"partial", []llm.ScriptedStep{toolStep(call("query", "{}"))}, "查询失败。按原始纪要，第一阶段晚了两天。"},
		{"other_source", []llm.ScriptedStep{toolStep(call("query", "{}")), toolStep(call("notes", "{}"))}, "按纪要，第一阶段晚了两天。"},
		{"denial", []llm.ScriptedStep{toolStep(call("denied", "{}"))}, "无法查询。"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := append(tc.pre, toolStep(call(ToolSend, `{"recipient":"user","text":"`+tc.answer+`"}`)), textStep("done"))
			h := newHarness(t, Config{}, steps...)
			h.host.tools = []Tool{timedOutQuery(),
				recoveryTool("notes", protocol.EffectNone, func() (Result, error) { return Result{Output: "晚了两天"}, nil }),
				{Spec: llm.ToolSpec{Name: "denied"}, Prepare: func(context.Context, Call) (Preflight, error) { return Preflight{}, &DeniedError{"refused"} }},
			}
			h.say("最近交期是不是太紧了？")
			h.waitRuns(1)
			reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
			if len(reqs) != len(steps) || len(h.host.sent) != 1 || h.host.sent[0] != tc.answer {
				t.Fatalf("requests=%d sent=%v", len(reqs), h.host.sent)
			}
		})
	}
}

func TestFailedCallAttemptBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		effect protocol.ToolEffect
		want   int
	}{
		{"transient read", protocol.EffectNone, 2},
		{"uncertain write", protocol.EffectSandbox, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			h := newHarness(t, Config{},
				toolStep(call("work", `{"a":"draft","b":9007199254740993}`)),
				toolStep(call("work", `{ "b":9007199254740993, "a":"draft" }`)),
				toolStep(call("work", `{"a":"draft","b":9007199254740993}`)),
				toolStep(call(ToolSend, `{"recipient":"user","text":"暂时无法确认结果，需核对原始回执。"}`)),
				textStep("done"),
			)
			h.host.tools = []Tool{recoveryTool("work", tc.effect, func() (Result, error) { calls++; return Result{}, context.DeadlineExceeded })}
			h.say("处理这条记录。")
			h.waitRuns(1)
			reqs := h.host.provider.(*llm.ScriptedProvider).Reqs
			if calls != tc.want || len(reqs) != 5 || len(h.host.sent) != 1 {
				t.Fatalf("attempts=%d requests=%d sent=%v", calls, len(reqs), h.host.sent)
			}
			if tc.want == 1 && !strings.Contains(reqs[1].SystemPrompt, "不得重发") {
				t.Fatal("uncertain write must require read-only verification")
			}
		})
	}
}

func TestUnchangedApprovalRechecksAvailability(t *testing.T) {
	t.Run("removed_runner_tool", func(t *testing.T) {
		h, pc := newComputerHarness(t, toolStep(writeReport), textStep("等"), textStep("好"))
		a := h.askedWrite()
		h.host.mu.Lock()
		h.host.runnerTools = nil
		h.host.mu.Unlock()
		if _, err := h.rt.RespondAction(t.Context(), a.ActionID, Decision{Allow: true}); err != nil {
			t.Fatal(err)
		}
		h.waitRuns(2)
		if text, _ := h.lastActionResult(); len(pc.wrote()) != 0 || !strings.Contains(text, "没有执行") {
			t.Fatalf("writes=%v result=%q", pc.wrote(), text)
		}
	})
	t.Run("revoked_service", func(t *testing.T) {
		checks, runs := 0, 0
		h := newHarness(t, Config{}, toolStep(call("post", "{}")), textStep("等"), textStep("好"))
		h.host.tools = []Tool{{
			Spec: llm.ToolSpec{Name: "post"},
			Prepare: func(_ context.Context, c Call) (Preflight, error) {
				checks++
				if c.Approved != nil {
					return Preflight{}, &DeniedError{"授权已撤销"}
				}
				return Preflight{Effect: protocol.EffectExternal}, nil
			},
			Run: func(context.Context, Call) (Result, error) { runs++; return Result{}, nil },
		}}
		a := h.askedWrite()
		if _, err := h.rt.RespondAction(t.Context(), a.ActionID, Decision{Allow: true}); err != nil {
			t.Fatal(err)
		}
		h.waitRuns(2)
		if text, _ := h.lastActionResult(); runs != 0 || checks != 2 || !strings.Contains(text, "授权已撤销") {
			t.Fatalf("runs=%d checks=%d result=%q", runs, checks, text)
		}
	})
}

func TestApprovedWriteTimeoutDoesNotAskToRepeat(t *testing.T) {
	runs := 0
	write := toolStep(call("create_item", `{"title":"draft"}`))
	h := newHarness(t, Config{}, write, textStep("等"), write, textStep("好"))
	h.host.tools = []Tool{recoveryTool("create_item", protocol.EffectExternal, func() (Result, error) {
		runs++
		return Result{}, context.DeadlineExceeded
	})}
	a := h.askedWrite()
	if _, err := h.rt.RespondAction(t.Context(), a.ActionID, Decision{Allow: true}); err != nil {
		t.Fatal(err)
	}
	h.waitRuns(2)
	if text, _ := h.lastActionResult(); runs != 1 || len(h.host.actions) != 1 || !strings.Contains(text, "未确认") {
		t.Fatalf("runs=%d approvals=%d result=%q", runs, len(h.host.actions), text)
	}
}

func TestInterruptedApprovalCannotBeResubmittedDuringRecovery(t *testing.T) {
	h, pc := newComputerHarness(t, toolStep(writeReport), textStep("等审批"), toolStep(writeReport), textStep("停止"))
	a := h.askedWrite()
	ctx := t.Context()
	if err := h.rt.store.ApproveAction(ctx, a.ActionID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if moved, err := h.rt.store.MoveAction(ctx, a.ActionID, statusApproved, statusExecuting); !moved || err != nil {
		t.Fatalf("move=%v err=%v", moved, err)
	}
	h.say("结果如何？")
	h.waitRuns(2)
	if len(pc.wrote()) != 0 || len(h.host.actions) != 1 {
		t.Fatalf("interrupted action resubmitted: writes=%v actions=%v", pc.wrote(), h.host.actions)
	}
}

func TestInvalidQuestionGetsCorrectionHintBeforeUserSeesCard(t *testing.T) {
	h := newHarness(t, Config{},
		toolStep(call(ToolAskUserQuestion, `{"questions":[{},{},{},{},{}]}`)),
		toolStep(call(ToolAskUserQuestion, `{"questions":[{"id":"p","question":"是哪个项目？"}]}`)),
		textStep("等"),
	)
	h.say("建一条工作项。")
	h.waitRuns(1)
	requests := h.host.provider.(*llm.ScriptedProvider).Reqs
	if len(requests) != 3 || !strings.Contains(requests[1].SystemPrompt, "自行纠正") || len(h.host.actions) != 1 || len(h.host.sent) != 0 {
		t.Fatalf("requests=%d actions=%+v sent=%v", len(requests), h.host.actions, h.host.sent)
	}
}
