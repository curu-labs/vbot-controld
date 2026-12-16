package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// Approved actions run in the employee's loop (design R3): the loop holds the
// session lease, so nothing else touches the workspace meanwhile, and the run
// has woken the computer. An approved action moves approved → executing →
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
func (r *Runtime) recoverExecuting(ctx context.Context, sessionID string) error {
	acts, err := r.store.ActionsIn(ctx, sessionID, statusExecuting)
	if err != nil {
		return err
	}
	for _, a := range acts {
		slog.WarnContext(ctx, "recovering interrupted approved action", "action_id", a.ActionID, "tool_name", a.ToolName)
		text := fmt.Sprintf("用户批准的 %s（%s）在执行过程中被中断（系统重启或故障），不确定是否已经生效。请先检查结果，需要时再重新发起。", a.ToolName, a.ActionID)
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
		Text: text, Taint: taint, DedupeKey: "action:" + a.ActionID}); err != nil {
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
	c := Call{Session: st.sess, RunID: st.runID, ID: a.ToolCallID, Name: a.ToolName, Args: a.Arguments}
	refuse := func(why string) approvedOutcome {
		slog.WarnContext(ctx, "approved action refused", "action_id", a.ActionID, "tool_name", a.ToolName, "reason", why)
		return approvedOutcome{text: fmt.Sprintf("用户批准了 %s（%s），但系统没有执行：%s", a.ToolName, a.ActionID, why), taint: a.Tainted}
	}
	// Arguments the user edited pass the gate again: hard rules still apply.
	// Unedited ones are what the user saw, and a service tool's check may
	// now say "already done" precisely because of the approval.
	pv := a.PreviewView()
	desktop := pv != nil && pv.Kind == "device_call"
	if a.Patched || desktop {
		g, refused, _ := r.gateCall(ctx, st, c)
		if refused != nil {
			return refuse(refused.Output)
		}
		if desktop {
			current, ok := g.preview.(api.ActionPreview)
			if !ok || g.in.Device == nil || current.DeviceRunnerID != pv.DeviceRunnerID || current.DeviceRevision != pv.DeviceRevision {
				return refuse("设备或授权已经更改，请重新发起。")
			}
		}
		g.in.Tainted = a.Tainted
		if ev := policy.Decide(g.in, st.emp.Rules); ev.Verdict == policy.VerdictDeny {
			return refuse(ev.Reason)
		}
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

	execID := newID("exec_")
	r.emit(st.sess.SessionID, st.runID, api.EventToolStarted, api.ToolStarted{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Arguments: c.Args})
	r.activity(st.sess.SessionID, st.runID, r.stepLine(c), api.PhaseWorking)
	res := r.runMaybeBackground(ctx, st, c)
	status := protocol.ToolStatusOk
	if res.IsError {
		status = protocol.ToolStatusError
	}
	r.emit(st.sess.SessionID, st.runID, api.EventToolFinished, api.ToolFinished{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Status: string(status), Output: res.Output, FilePath: filePath(c.Args)})
	slog.InfoContext(ctx, "approved action executed", "action_id", a.ActionID, "tool_name", a.ToolName, "status", status)

	outcome := "成功"
	if res.IsError {
		outcome = "失败"
	}
	return approvedOutcome{
		text:  fmt.Sprintf("用户批准了 %s（%s），系统已执行，结果%s：\n%s", a.ToolName, a.ActionID, outcome, res.Output),
		taint: a.Tainted || res.Taint,
		ran:   true,
	}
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
	out, err := r.runOnComputer(rctx, st.sess, st.runID, newID(c.ID+"_pre_"), "fs.read_raw", args, 30*time.Second)
	if err != nil {
		slog.WarnContext(rctx, "agent precondition failed", "tool_call_id", c.ID, "error", err)
		return "", false
	}
	if out.Status != protocol.ToolStatusOk {
		return hashAbsent, true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.Output))
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), true
}
