package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

type backgroundRunner interface {
	BackgroundLease(context.Context, string, string) (string, error)
	ExecutePinned(context.Context, string, string, string, protocol.ToolExecuteParams) (protocol.ToolExecuteResult, error)
}

var launchReply = regexp.MustCompile(`^Command started in background with task_id=(bg_[0-9]+)\.`)
var errUnverifiedTask = errors.New("无法确认原执行实例，未操作同编号任务")

func (t Task) runnerCall(ctx context.Context, b backgroundRunner, op, key string, args any) (protocol.ToolExecuteResult, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return protocol.ToolExecuteResult{}, err
	}
	return b.ExecutePinned(ctx, t.runnerID, t.desktopKey, t.runnerLease, protocol.ToolExecuteParams{
		ExecutionID: newID("exec_"), IdempotencyKey: key, SessionID: t.SessionID, ToolName: op, Arguments: raw, TimeoutMs: uint64(t.TimeoutMs)})
}

// The v0.3.2 engine caches a completed launch by key across socket reconnects.
// Probe with a read of an impossible task ID. A fresh engine can only cache
// "not found", never a launch reply, even if this probe itself is retried.
// Never send bash.exec again, or trust a reused bg_N on its own.
func (t *Task) verifyRunner(ctx context.Context, b backgroundRunner) error {
	lease, err := b.BackgroundLease(ctx, t.runnerID, t.desktopKey)
	if err != nil {
		return err
	}
	if lease == "" || t.launchKey == "" {
		return errUnverifiedTask
	}
	if lease == t.runnerLease && t.RemoteID != "" {
		return nil
	}
	probe := *t
	probe.runnerLease = lease
	out, err := probe.runnerCall(ctx, b, "bash.task_output", t.launchKey, map[string]string{"task_id": "__launch_probe__"})
	if err != nil {
		return err
	}
	match := launchReply.FindStringSubmatch(out.Output)
	if !out.Cached || out.Status != protocol.ToolStatusOk || match == nil || (t.RemoteID != "" && t.RemoteID != match[1]) {
		return errUnverifiedTask
	}
	t.runnerLease, t.RemoteID = lease, match[1]
	return nil
}

func (t *Task) snapshot(ctx context.Context, b backgroundRunner, stop bool) (string, string, error) {
	if stop {
		if _, err := t.runnerCall(ctx, b, "bash.task_stop", "", map[string]string{"task_id": t.RemoteID}); err != nil {
			return "", "", err
		}
	}
	out, err := t.runnerCall(ctx, b, "bash.task_output", "", map[string]any{"task_id": t.RemoteID, "offset": t.outputOffset, "block": stop, "timeout": 1000})
	if err != nil {
		return "", "", err
	}
	var s struct {
		ID     string `json:"task_id"`
		Status string `json:"status"`
		Output string `json:"output"`
		Next   int64  `json:"next_offset"`
		Exit   *int   `json:"exit_code"`
	}
	if out.Status != protocol.ToolStatusOk || json.Unmarshal([]byte(out.Output), &s) != nil || s.ID != t.RemoteID || s.Next != t.outputOffset+int64(len(s.Output)) {
		return "", "", errUnverifiedTask
	}
	status, ok := map[string]string{"running": taskRunning, "completed": taskDone, "failed": taskFailed, "stopped": taskCancelled}[s.Status]
	if !ok {
		return "", "", errUnverifiedTask
	}
	t.outputOffset = s.Next
	// PostgreSQL text columns cannot contain NUL. Keep the original byte cursor.
	chunk := strings.ReplaceAll(s.Output, "\x00", "�")
	t.Result += chunk
	if status == taskFailed && s.Exit != nil {
		t.Result += fmt.Sprintf("\n退出码 %d", *s.Exit)
	}
	return status, chunk, nil
}

func (r *Runtime) runShell(ctx context.Context, st *runState, c Call, b backgroundRunner, target DesktopTarget) Result {
	sess := st.sess
	ctx = tenant.WithPrincipal(ctx, sess.Principal())
	lease, err := b.BackgroundLease(ctx, target.ID, target.Workspace)
	if err != nil {
		return errResult("电脑不可用：%v", err)
	}
	var args map[string]json.RawMessage
	if json.Unmarshal(target.Args, &args) != nil || args == nil {
		return errResult("命令参数无效")
	}
	explicit := string(args["run_in_background"]) == "true"
	if lease == "" {
		if explicit {
			return errResult("当前电脑不支持后台任务。")
		}
		return r.execute(ctx, sess, st.emp, st.runID, c, r.cfg.ToolTimeout)
	}
	args["run_in_background"] = json.RawMessage("true")
	deadline := time.Now().Add(r.cfg.ForegroundWait)
	t, err := r.store.CreateTask(ctx, Task{SessionID: sess.SessionID, Kind: api.TaskRunnerTool, Title: protocol.ShortLine(r.stepLine(c), 80),
		runnerID: target.ID, desktopKey: target.Workspace, deviceRevision: target.Revision, runnerLease: lease, launchKey: newID("launch_"), foreground: true, pollUntil: deadline.Add(15 * time.Second).UnixMilli(),
		TimeoutMs: min(r.cfg.ToolTimeout, 10*time.Minute).Milliseconds()})
	if err != nil {
		return errResult("无法登记任务：%v", err)
	}
	if ctx.Err() != nil {
		_ = r.store.discardForeground(context.WithoutCancel(ctx), t)
		return errResult("已取消。")
	}
	// Even when the turn is cancelled during the launch, collect the handle so
	// the command can be stopped. A crashed owner leaves a recoverable row.
	start, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	out, err := t.runnerCall(start, b, "bash.exec", t.launchKey, args)
	cancel()
	if err == nil && out.Status != protocol.ToolStatusOk {
		_ = r.store.discardForeground(context.WithoutCancel(ctx), t)
		return errResult("%s", out.Output)
	}
	match := launchReply.FindStringSubmatch(out.Output)
	if err == nil && match != nil {
		t.RemoteID = match[1]
		if e := r.store.saveProgress(context.WithoutCancel(ctx), t, t.pollUntil); e != nil {
			slog.ErrorContext(ctx, "agent save launch failed", "handle", t.Handle, "error", e)
		}
		seq := uint64(0)
		for !explicit && ctx.Err() == nil && time.Now().Before(deadline) {
			poll, end := context.WithDeadline(ctx, deadline)
			allowed, e := r.taskAuthorized(poll, sess, t)
			if e != nil || !allowed {
				end()
				break
			}
			status, chunk, e := t.snapshot(poll, b, false)
			end()
			if e != nil {
				break
			}
			if chunk != "" {
				seq++
				r.emit(sess.SessionID, st.runID, api.EventToolStream, api.ToolStream{ExecutionID: t.Handle, ToolCallID: c.ID, Stream: "stdout", Seq: seq, Chunk: chunk})
			}
			if status != taskRunning {
				if err := r.store.discardForeground(context.WithoutCancel(ctx), t); err != nil {
					return errResult("无法确认任务归属：%v", err)
				}
				result := Result{Output: t.Result, IsError: status != taskDone, Taint: t.desktopKey != ""}
				if result.Taint {
					return result
				} // Never spill desktop data to the VM.
				return r.spill(ctx, sess, st.runID, c, result)
			}
			select {
			case <-ctx.Done():
			case <-time.After(min(120*time.Millisecond, time.Until(deadline))):
			}
		}
	}
	cleanup, end := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer end()
	if ctx.Err() != nil {
		r.store.requestStop(cleanup, t)
		if t.RemoteID != "" {
			if status, _, err := t.snapshot(cleanup, b, true); err == nil && status != taskRunning {
				_ = r.store.discardForeground(cleanup, t)
				return errResult("已取消。")
			}
		}
	}
	t.foreground = false
	if err := r.store.saveProgress(cleanup, t, 0); err != nil {
		return errResult("任务 %s 正等待接管，请勿重复执行：%v", t.Handle, err)
	}
	r.emit(sess.SessionID, st.runID, api.EventTaskStarted, api.TaskStarted{Handle: t.Handle, Kind: t.Kind, Title: t.Title, ToolCallID: c.ID})
	return Result{Output: fmt.Sprintf("已转入后台（句柄 %s）。结果会作为消息发给你，用 tasks 查看或取消。", t.Handle)}
}

type desktopAuthorizer interface {
	DesktopTaskAuthorized(context.Context, tenant.Principal, string, string, string) (bool, error)
}

func (r *Runtime) taskAuthorized(ctx context.Context, sess Session, t Task) (bool, error) {
	if t.desktopKey == "" {
		return true, nil
	}
	auth, ok := r.host.(desktopAuthorizer)
	if !ok {
		return false, nil
	}
	return auth.DesktopTaskAuthorized(ctx, sess.Principal(), t.runnerID, t.desktopKey, t.deviceRevision)
}

func (r *Runtime) pollShell(ctx context.Context, sess Session, t Task, now time.Time) {
	b, ok := r.runners.(backgroundRunner)
	if !ok {
		return
	}
	ctx = tenant.WithPrincipal(ctx, sess.Principal())
	allowed, err := r.taskAuthorized(ctx, sess, t)
	if err == nil {
		err = t.verifyRunner(ctx, b)
	}
	var status string
	if err == nil {
		status, _, err = t.snapshot(ctx, b, t.CancelRequested || !allowed)
		if !allowed {
			t.Result = "设备授权已更改，已停止读取输出。"
		}
	}
	switch {
	case errors.Is(err, errUnverifiedTask):
		r.finishTask(ctx, t, taskUnknown, err.Error())
	case err != nil && now.UnixMilli() > t.StartedAtMs+t.TimeoutMs+300000:
		r.finishTask(ctx, t, taskUnknown, "电脑长时间不可用，请核对实际执行结果。")
	case err == nil && status != taskRunning:
		r.finishTaskTainted(ctx, t, status, t.Result, t.desktopKey != "")
	default:
		if e := r.store.saveProgress(ctx, t, nowMs()); e != nil {
			slog.ErrorContext(ctx, "agent poll task failed", "handle", t.Handle, "error", e)
		}
	}
}
