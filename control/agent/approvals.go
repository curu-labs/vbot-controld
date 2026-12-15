package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// Approved actions run in the employee's loop (design R3): the loop holds the
// session lease, and prepares the computer only for operations that use it.
// An approved action moves approved → executing →
// executed; its result reaches the inbox under the dedupe key action:<id>, so
// it is delivered once even if a crash repeats the last step.

// hashAbsent fingerprints a file that does not exist.
const hashAbsent = "absent"

// runApproved runs the session's approved actions and puts their results in
// the inbox, before the step claims it.
func (r *Runtime) runApproved(ctx context.Context, st *runState) error {
	acts, err := r.store.ActionsIn(ctx, st.sess.SessionID, statusApproved)
	if err != nil || len(acts) == 0 {
		return err
	}
	if st.emp, err = r.host.Employee(ctx, st.sess); err != nil {
		return err
	}
	if st.sess, err = r.store.GetSession(ctx, st.sess.SessionID); err != nil {
		return err
	}
	r.attachComponents(ctx, st)
	for _, a := range acts {
		if ctx.Err() != nil {
			return nil
		}
		ok, err := r.store.MoveAction(ctx, a.ActionID, statusApproved, statusExecuting)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		res := r.executeApproved(ctx, st, a)
		if ctx.Err() != nil && !res.ran {
			// Cancelled before it ran: it stays approved for the next run.
			_, _ = r.store.MoveAction(context.Background(), a.ActionID, statusExecuting, statusApproved)
			return nil
		}
		if err := r.reportApproved(context.Background(), a, res.text, res.taint); err != nil {
			return err
		}
	}
	return nil
}

// recoverExecuting reports actions a dead run was executing: whether they
// ran is unknown, so the employee is told instead of running them again.
func (r *Runtime) recoverExecuting(ctx context.Context, st *runState) error {
	acts, err := r.store.ActionsIn(ctx, st.sess.SessionID, statusExecuting)
	if err != nil {
		return err
	}
	for _, a := range acts {
		if a.Kind == ActionApproval {
			// The old execution may have taken effect. Block an identical
			// resubmission during this wake, even under a new tool call ID.
			st.recovery.remember(Call{Name: a.ToolName, Args: a.Arguments}, FailureUnconfirmed)
		}
		text := fmt.Sprintf("用户批准的 %s（%s）在执行过程中被中断（系统重启或故障），不确定是否已经生效。请先只读核对回执，未确认前不得重复提交。", a.ToolName, a.ActionID)
		if err := r.reportApproved(ctx, a, text, a.Tainted); err != nil {
			return err
		}
	}
	return nil
}

// reportApproved delivers the outcome of an approved action and closes it.
func (r *Runtime) reportApproved(ctx context.Context, a Action, text string, taint bool) error {
	if strings.TrimSpace(a.Feedback) != "" {
		text += "\n用户附言：" + a.Feedback
	}
	if _, err := r.Deliver(ctx, InboxItem{SessionID: a.SessionID, Kind: KindActionResult, Sender: SenderUser, SenderName: defaultUserDisplay,
		Text: text, Data: resultData(a), Taint: taint, DedupeKey: "action:" + a.ActionID}); err != nil {
		return err
	}
	_, err := r.store.MoveAction(ctx, a.ActionID, statusExecuting, statusExecuted)
	return err
}

type approvedOutcome struct {
	text  string
	taint bool
	ran   bool // the call itself ran (or moved to the background)
}

func (r *Runtime) executeApproved(ctx context.Context, st *runState, a Action) approvedOutcome {
	c := Call{Session: st.sess, RunID: st.runID, ID: a.ToolCallID, Name: a.ToolName, Args: a.Arguments, Approved: &a}
	refuse := func(why string) approvedOutcome {
		return approvedOutcome{text: fmt.Sprintf("用户批准了 %s（%s），但系统没有执行：%s", a.ToolName, a.ActionID, why), taint: a.Tainted}
	}
	// Approval fulfils an Ask, but never grants a tool that has since been
	// removed or overrides a current hard denial, even with frozen arguments.
	g, refused, _ := r.gateCall(ctx, st, c)
	if refused != nil {
		return refuse(refused.Output)
	}
	if g.kind != a.Kind {
		return refuse("操作需要的确认方式已经改变，请重新发起。")
	}
	if pv := a.PreviewView(); pv != nil && pv.Kind == "device_call" {
		current, ok := g.preview.(api.ActionPreview)
		if !ok || g.in.Device == nil || current.DeviceRunnerID != pv.DeviceRunnerID || current.DeviceRevision != pv.DeviceRevision {
			return refuse("设备或授权已经更改，请重新发起。")
		}
	}
	g.in.Tainted = g.in.Tainted || a.Tainted
	if ev := policy.Decide(g.in, st.emp.Rules); ev.Verdict == policy.VerdictDeny {
		return refuse(ev.Reason)
	}
	if a.PreconditionHash == "" && requiresFileSnapshot(st.emp, c.Name) {
		return refuse("审批缺少目标文件快照，请重新发起。")
	}
	if a.PreconditionHash != "" {
		now, ok := r.targetHash(ctx, st, c)
		switch {
		case !ok:
			return refuse("无法核对目标文件在审批期间是否被改动（电脑暂时不可用），为安全起见未执行。请稍后重新发起。")
		case now != a.PreconditionHash:
			return refuse("目标文件在等待审批期间已被改动，按原参数执行可能覆盖新内容。请重新读取文件后再发起。")
		}
	}

	if blocked := st.recovery.blocked(c); blocked != nil && blocked.Failure == FailureUnconfirmed {
		return refuse(blocked.Output)
	}
	execID := newID("exec_")
	r.emit(st.sess.SessionID, st.runID, api.EventToolStarted, api.ToolStarted{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Arguments: c.Args})
	r.activity(st.sess.SessionID, st.runID, r.stepLine(c), api.PhaseWorking)
	res := r.runMaybeBackground(ctx, st, c)
	status := protocol.ToolStatusOk
	if res.IsError {
		status = protocol.ToolStatusError
		// Local activation and discovery are independently verifiable. An
		// unsuccessful probe must not be described as an uncertain write.
		if a.Kind == ActionApproval && !g.readOnly() && a.ToolName != componentCreate && a.ToolName != componentDelete && a.ToolName != mcpSearch && a.ToolName != mcpDeploy && a.ToolName != mcpDisable {
			st.recordAttempt(c, g, &res)
			st.recovery.observe(res, string(status))
		}
	}
	r.emit(st.sess.SessionID, st.runID, api.EventToolFinished, api.ToolFinished{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Status: string(status), Output: res.Output, FilePath: filePath(c.Args)})

	if res.Failure == FailureUnavailable || res.Failure == FailureDenied {
		return refuse(res.Output)
	}
	outcome := "成功"
	if res.IsError {
		outcome = "失败"
		if res.Failure == FailureUnconfirmed {
			outcome = "未确认，请只读核对，不得重复提交"
		}
	}
	return approvedOutcome{
		text:  fmt.Sprintf("用户批准了 %s（%s），系统已执行，结果%s：\n%s", a.ToolName, a.ActionID, outcome, res.Output),
		taint: a.Tainted || res.Taint,
		ran:   true,
	}
}

func requiresFileSnapshot(emp Employee, name string) bool {
	if tool, service := findTool(emp.Tools, name); service {
		return tool.Fingerprint != nil
	}
	op, ok := protocol.Ops().Lookup(name)
	return ok && op.Category == protocol.CategoryEdit
}

// targetHash fingerprints the file a computer edit (Write, Edit…) targets:
// sha256:<hex> of its bytes, or "absent". ok is false when the call targets no
// file or the computer cannot be read; hash is then "".
func (r *Runtime) targetHash(ctx context.Context, st *runState, c Call) (hash string, ok bool) {
	if t, found := findTool(st.emp.Tools, c.Name); found && t.Fingerprint != nil {
		h, err := t.Fingerprint(ctx, c)
		return h, err == nil && h != ""
	}
	op, isOp := r.runnerOp(st, c.Name)
	if !isOp {
		return "", false
	}
	contract, found := protocol.Ops().Lookup(op)
	path := filePath(c.Args)
	if !found || contract.Category != protocol.CategoryEdit || path == "" || r.runners == nil {
		return "", false
	}
	args := fmt.Appendf(nil, `{"file_path":%q}`, path)
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// A fresh call id each time: the runner caches results by idempotency key.
	out, err := r.runOnComputer(rctx, st.sess, st.runID, newID(c.ID+"_pre_"), "fs.read_raw", args, 30*time.Second, true)
	if err != nil {
		log.Printf("agent: precondition of %s: %v", c.ID, err)
		return "", false
	}
	if out.Status != protocol.ToolStatusOk {
		// An unavailable workspace or rejected read cannot prove absence.
		if out.Status == protocol.ToolStatusError && (out.Output == "no such file" || strings.HasSuffix(out.Output, "(os error 2)")) {
			return hashAbsent, true
		}
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.Output))
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), true
}
