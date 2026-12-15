package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Built-in tool names.
const (
	ToolSend        = "send"
	ToolRemindMe    = "remind_me"
	ToolHistory     = "history"
	ToolNotesUpdate = "notes_update"
	ToolTasks       = "tasks"
)

func schema(s string) json.RawMessage { return json.RawMessage(s) }

func builtinSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{Name: ToolSend, Description: "对某人说话：发消息给用户（recipient=\"user\"）或同事（recipient=同事名字）。直接给出有用结果和必要的依据。遇阻时说明实际缺口和可行下一步。",
			InputSchema: schema(`{"type":"object","properties":{"recipient":{"type":"string","description":"\"user\" 或同事的名字"},"text":{"type":"string"}},"required":["recipient","text"],"additionalProperties":false}`)},
		{Name: ToolRemindMe, Description: "给自己定一个内部一次性提醒：到时间后提醒内容会作为一条消息进入你的收件箱。用于跟进承诺、超时检查和临时跟进；如果用户明确要求创建可管理的定时任务或例行工作，请优先使用 schedule_create。at 与 after_minutes 二选一。",
			InputSchema: schema(`{"type":"object","properties":{"at":{"type":"string","description":"本地时间 YYYY-MM-DD HH:MM 或 RFC3339"},"after_minutes":{"type":"integer","minimum":1},"note":{"type":"string","description":"到时要提醒自己的事"},"promise_to":{"type":"string","description":"这是对谁的承诺（如 \"user\"），用于守信跟进"}},"required":["note"],"additionalProperties":false}`)},
		{Name: ToolHistory, Description: "查看与某人（\"user\" 或同事名字）的往来消息，或按关键词搜索更早的消息。",
			InputSchema: schema(`{"type":"object","properties":{"with":{"type":"string"},"query":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":100}},"additionalProperties":false}`)},
		{Name: ToolNotesUpdate, Description: "用新内容整体替换你的笔记。笔记四节：在做 / 答应了谁什么 / 在等什么 / 下一步。",
			InputSchema: schema(`{"type":"object","properties":{"notes":{"type":"string"}},"required":["notes"],"additionalProperties":false}`)},
		askUserQuestionSpec(),
		{Name: ToolTasks, Description: "查看后台任务（action=list），或取消一个后台任务（action=cancel, handle）。",
			InputSchema: schema(`{"type":"object","properties":{"action":{"type":"string","enum":["list","cancel"]},"handle":{"type":"string"}},"required":["action"],"additionalProperties":false}`)},
	}
}

func errResult(format string, args ...any) Result {
	return Result{Output: fmt.Sprintf(format, args...), IsError: true}
}

// dispatch runs one tool call of a step: built-in, service or computer tool.
func (r *Runtime) dispatch(ctx context.Context, st *runState, c Call) Result {
	id := st.sess.SessionID
	execID := newID("exec_")
	r.emit(id, st.runID, api.EventToolStarted, api.ToolStarted{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Arguments: c.Args})
	r.activity(id, st.runID, r.stepLine(c), api.PhaseWorking)

	res, status := r.dispatchCall(ctx, st, c)
	if status == string(protocol.ToolStatusDenied) {
		res.Failure = FailureDenied
	}
	if res.IsError && res.Failure == "" {
		res.Failure = FailureUnknown
	}
	st.recovery.observe(res, status)
	r.emit(id, st.runID, api.EventToolFinished, api.ToolFinished{ExecutionID: execID, ToolCallID: c.ID, ToolName: c.Name, Status: status, Output: res.Output, FilePath: filePath(c.Args)})
	return res
}

func (r *Runtime) stepLine(c Call) string {
	switch c.Name {
	case "app_discover":
		return "核对可用应用与授权"
	case mcpSearch:
		return "检索并核对 MCP 与公开接口"
	case mcpBuild:
		return "在独立进程构建和测试 MCP"
	case mcpStatus:
		return "核对已验证的 MCP 版本"
	case mcpDeploy:
		return "复验并部署 MCP 组件"
	case mcpDisable:
		return "停用 MCP 组件"
	case componentCreate:
		return "验证统计规则"
	case componentDelete:
		return "核对要删除的组件"
	case "component_inspect":
		return "核对统计口径与版本"
	}
	if strings.HasPrefix(c.Name, managedPrefix) {
		return "调用已验证的 MCP 组件"
	}
	if strings.HasPrefix(c.Name, componentPrefix) {
		return "按已验证的规则统计数据"
	}
	if t, ok := protocol.Ops().Lookup(c.Name); ok {
		return t.ActivityStep(c.Args)
	}
	return c.Name
}

func filePath(args json.RawMessage) string {
	var p struct {
		FilePath string `json:"file_path"`
	}
	_ = json.Unmarshal(args, &p)
	return p.FilePath
}

func (r *Runtime) dispatchCall(ctx context.Context, st *runState, c Call) (Result, string) {
	switch c.Name {
	case ToolSend:
		return statusOf(r.toolSend(ctx, st, c))
	case ToolRemindMe:
		return statusOf(r.toolRemindMe(ctx, st, c))
	case ToolHistory:
		return statusOf(r.toolHistory(ctx, st, c))
	case ToolNotesUpdate:
		return statusOf(r.toolNotes(ctx, st, c))
	case ToolTasks:
		return statusOf(r.toolTasks(ctx, st, c))
	case ToolAskUserQuestion:
		res := r.toolAskUserQuestion(ctx, st, c)
		if res.IsError {
			return res, string(protocol.ToolStatusError)
		}
		return res, "pending_question"
	}

	g, refused, status := r.gateCall(ctx, st, c)
	if refused != nil {
		return *refused, status
	}
	ev := policy.Decide(g.in, st.emp.Rules)
	if ev.Verdict != policy.VerdictDeny {
		if blocked := st.recovery.blocked(c); blocked != nil {
			return statusOf(*blocked)
		}
	}
	switch ev.Verdict {
	case policy.VerdictDeny:
		return errResult("已拒绝：%s", ev.Reason), string(protocol.ToolStatusDenied)
	case policy.VerdictAsk:
		if pv, ok := g.preview.(api.ActionPreview); ok && g.in.Device != nil {
			check := g.in
			check.Device = &policy.Device{RunnerID: g.in.Device.RunnerID, Grant: policy.GrantAll}
			allowed := policy.Decide(check, st.emp.Rules).Verdict == policy.VerdictAllow
			pv.CanRemember = &allowed
			g.preview = pv
		}
		// Even after untrusted input, the user needs the exact scope of an approval.
		if g.in.AlwaysConfirm && g.in.Reason != "" && ev.Reason != g.in.Reason {
			ev.Reason = g.in.Reason + "。" + ev.Reason
		}
		res := r.askUser(ctx, st, c, g.kind, ev.Reason, g.preview)
		if res.IsError {
			if res.Failure == FailureUnavailable {
				st.recordAttempt(c, g, &res)
			}
			return statusOf(res)
		}
		return res, "pending_approval"
	}
	res := r.runMaybeBackground(ctx, st, c)
	if res.Failure == FailureUnavailable && g.in.Op != "" && g.in.Device == nil && r.awaitComputer(ctx, st) {
		if st.recovery.cloudWait == nil {
			st.recovery.cloudWait = make(map[[32]byte]bool)
		}
		st.recovery.cloudWait[attemptKey(c)] = true
		res.Output += "已登记云电脑上线提醒，恢复连接时再核对未完成的部分。"
	}
	st.recordAttempt(c, g, &res)
	return statusOf(res)
}

// gated is what the gate knows of a call before the policy decides.
type gated struct {
	in      policy.Call
	kind    string // the action kind if the user must decide
	preview any
}

// gateCall prepares a service or computer tool call for the policy. A call
// refused outright (unknown tool, a service tool's own denial) returns the
// refusal and its status instead.
func (r *Runtime) gateCall(ctx context.Context, st *runState, c Call) (gated, *Result, string) {
	in := policy.Call{Name: c.Name, Args: c.Args, Tainted: st.tainted}
	kind := ActionApproval
	var preview any
	if t, ok := findTool(st.emp.Tools, c.Name); ok {
		if t.Prepare != nil {
			pf, err := t.Prepare(ctx, c)
			var denied *DeniedError
			if errors.As(err, &denied) {
				res := errResult("已拒绝：%s", denied.Reason)
				return gated{}, &res, string(protocol.ToolStatusDenied)
			}
			if err != nil {
				res := errResult("%v", err)
				res.Failure = classifyFailure(err)
				return gated{}, &res, string(protocol.ToolStatusError)
			}
			in.Device, in.Op = pf.Device, pf.Operation
			in.Effect, in.Reason, in.AlwaysConfirm, preview = pf.Effect, pf.Reason, pf.AlwaysConfirm, pf.Preview
			if pf.Kind != "" {
				kind = pf.Kind
			}
		}
	} else if op, ok := r.runnerOp(st, c.Name); ok {
		in.Op = op
		in.Unsandboxed = st.emp.Unsandboxed
		if d := st.emp.Device; d.Usable() && d.RunnerID == st.sess.RunnerID {
			in.Device = d
		}
	} else {
		res := errResult("没有名为 %q 的工具。", c.Name)
		res.Failure = FailureMissing
		return gated{}, &res, string(protocol.ToolStatusError)
	}
	return gated{in: in, kind: kind, preview: preview}, nil, ""
}

func statusOf(res Result) (Result, string) {
	if res.IsError {
		return res, string(protocol.ToolStatusError)
	}
	return res, string(protocol.ToolStatusOk)
}

func findTool(tools []Tool, name string) (Tool, bool) {
	for _, t := range tools {
		if t.Spec.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// runnerOp maps an offered computer tool to its catalogue operation.
func (r *Runtime) runnerOp(st *runState, name string) (string, bool) {
	if st.sess.RunnerID == "" {
		return "", false
	}
	offered := false
	for _, s := range st.emp.RunnerTools {
		if s.Name == name {
			offered = true
			break
		}
	}
	c, ok := protocol.Ops().Lookup(name)
	if !offered || !ok {
		return "", false
	}
	return c.Name, true
}

// askUser records a pending action with frozen arguments (design R3).
func (r *Runtime) askUser(ctx context.Context, st *runState, c Call, kind, reason string, preview any) Result {
	a := Action{SessionID: st.sess.SessionID, RunID: st.runID, Kind: kind, ToolCallID: c.ID, ToolName: c.Name, Arguments: c.Args, Reason: reason, Tainted: st.tainted}
	if kind == ActionTakeover {
		// The user needs a working screen when the card opens. By the time
		// the action runs, they are already handing the screen back.
		if err := r.host.PrepareComputer(ctx, st.sess, st.runID, true); err != nil {
			return computerUnavailable()
		}
	}
	if kind == ActionApproval && requiresFileSnapshot(st.emp, c.Name) {
		a.PreconditionHash, _ = r.targetHash(ctx, st, c)
		if a.PreconditionHash == "" {
			return Result{Output: "无法核对目标文件，未创建审批。请检查设备连接和文件权限后重试。", IsError: true, Failure: FailureUnavailable}
		}
	}
	if preview != nil {
		a.Preview, _ = json.Marshal(preview)
	}
	a, err := r.store.CreateAction(ctx, a)
	if err != nil {
		return errResult("无法提交审批：%v", err)
	}
	r.emitRequested(st.sess, a)
	r.host.ActionCreated(ctx, st.sess, st.emp.Name, a)
	return Result{Output: fmt.Sprintf("已提交用户审批（%s），原因：%s。批准后系统会按这次的参数执行，并把结果作为消息发给你；拒绝也会通知你。不要等待，继续做别的事或休眠。", a.ActionID, reason)}
}

// emitRequested tells clients an action waits for the user, with the event of
// its kind.
func (r *Runtime) emitRequested(sess Session, a Action) {
	switch a.Kind {
	case ActionQuestion:
		var qs []api.QuestionSpec
		if p := a.PreviewView(); p != nil {
			qs = p.Questions
		}
		r.emit(sess.SessionID, a.RunID, api.EventQuestionRequested, api.QuestionRequested{
			ActionID: a.ActionID, Kind: a.Kind, ToolCallID: a.ToolCallID, Questions: qs, CreatedAtMs: a.CreatedAtMs})
	case ActionTakeover:
		url := ""
		if p := a.PreviewView(); p != nil {
			url = p.TargetURL
		}
		r.emit(sess.SessionID, a.RunID, api.EventTakeoverRequested, api.TakeoverRequested{
			ActionID: a.ActionID, Kind: a.Kind, ToolCallID: a.ToolCallID, BotID: sess.BotID, Reason: a.Reason, URL: url, CreatedAtMs: a.CreatedAtMs})
	default:
		r.emit(sess.SessionID, a.RunID, api.EventApprovalRequested, a.View())
	}
}

// runMaybeBackground runs an approved call; past ForegroundWait it moves to the
// background and its result reaches the inbox (design R2).
func (r *Runtime) runMaybeBackground(ctx context.Context, st *runState, c Call) Result {
	sess, emp := st.sess, st.emp
	tool, service := findTool(emp.Tools, c.Name)
	target := DesktopTarget{ID: sess.RunnerID, Args: c.Args}
	if service && tool.Desktop != nil {
		var err error
		target, err = tool.Desktop(ctx, c)
		if err != nil || target.Workspace == "" {
			return errResult("本机授权已更改或设备离线。")
		}
	} else if !service {
		var allowed bool
		target.Operation, allowed = r.runnerOp(st, c.Name)
		if !allowed {
			return Result{Output: "工具或授权已变更，未执行该操作。", IsError: true, Failure: FailureDenied}
		}
	}
	switch target.Operation {
	case "fs.write", "fs.edit", "bash.exec":
		if r.store.workspaceBusy(ctx, sess.SessionID, target.ID) {
			return errResult("同一工作区有命令正在运行。请等待结束或用 tasks 取消后再操作。")
		}
		if target.Operation == "bash.exec" {
			if b, ok := r.runners.(backgroundRunner); ok {
				// Background shells obtain a runner lease directly. A desktop
				// target already used its own authorization and never needs a VM.
				if !service && r.host.PrepareComputer(ctx, sess, st.runID, true) != nil {
					return computerUnavailable()
				}
				return r.runShell(ctx, st, c, b, target)
			}
		}
	}
	if !tool.Background {
		return r.execute(ctx, sess, emp, st.runID, c, r.cfg.ToolTimeout)
	}
	tctx, tcancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	go func() { done <- r.execute(tctx, sess, emp, st.runID, c, r.cfg.ToolTimeout) }()

	timer := time.NewTimer(r.cfg.ForegroundWait)
	defer timer.Stop()
	select {
	case res := <-done:
		tcancel()
		return res
	case <-ctx.Done():
		tcancel()
		return errResult("已取消。")
	case <-timer.C:
	}

	title := protocol.ShortLine(r.stepLine(c), 80)
	t, err := r.store.CreateTask(context.Background(), Task{SessionID: sess.SessionID, Kind: api.TaskRunnerTool, Title: title, TimeoutMs: r.cfg.ToolTimeout.Milliseconds()})
	if err != nil {
		tcancel()
		return errResult("无法转入后台：%v", err)
	}
	r.emit(sess.SessionID, st.runID, api.EventTaskStarted, api.TaskStarted{Handle: t.Handle, Kind: t.Kind, Title: title, ToolCallID: c.ID})
	go func() {
		defer tcancel()
		// Only opt-in service calls have no Runner handle. The owner observes
		// cancellation requests even when the user reconnects to another pod.
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var res Result
		for {
			select {
			case res = <-done:
			case <-ticker.C:
				current, e := r.store.GetTask(tctx, t.Handle)
				if e == nil && (current.CancelRequested || current.Status != taskRunning) {
					tcancel()
					ticker.Stop()
				}
				continue
			}
			break
		}
		status := taskDone
		if tctx.Err() == context.Canceled && res.IsError {
			status = taskCancelled
		} else if res.IsError {
			status = taskFailed
		}
		r.finishTaskTainted(context.Background(), t, status, res.Output, res.Taint)
	}()
	return Result{Output: fmt.Sprintf("这个操作超过 %d 秒仍未完成，已转入后台（句柄 %s）。完成后结果会作为消息发给你；期间可以做别的事或休眠，用 tasks 可以查看或取消。", int(r.cfg.ForegroundWait.Seconds()), t.Handle)}
}

// execute runs a service or computer tool without gating (the gate already
// passed, or the user approved it).
func (r *Runtime) execute(ctx context.Context, sess Session, emp Employee, runID string, c Call, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(tenant.WithPrincipal(ctx, sess.Principal()), timeout)
	defer cancel()
	c.Session = sess
	if t, ok := findTool(emp.Tools, c.Name); ok {
		if t.Run == nil {
			return errResult("工具 %s 不可执行。", c.Name)
		}
		res, err := t.Run(ctx, c)
		if err != nil {
			res.IsError, res.Output = true, "执行失败："+err.Error()
			if res.Failure == "" {
				res.Failure = classifyFailure(err)
			}
			return res
		}
		return r.spill(ctx, sess, runID, c, res)
	}
	contract, ok := protocol.Ops().Lookup(c.Name)
	if !ok {
		return errResult("工具 %s 现在无法执行。", c.Name)
	}
	out, err := r.runOnComputer(ctx, sess, runID, c.ID, contract.Name, c.Args, timeout, true)
	if errors.Is(err, errComputerUnavailable) {
		return computerUnavailable()
	}
	if err != nil {
		return Result{Output: "电脑执行出错：" + err.Error(), IsError: true, Failure: classifyFailure(err)}
	}
	res := Result{Output: out.Output, IsError: out.Status != protocol.ToolStatusOk}
	switch out.Status {
	case protocol.ToolStatusError:
		// C1 1.1 represents these two pre-write rejections as exact messages
		// from the filesystem executor. Never parse shell or service output.
		if contract.Name == "fs.write" || contract.Name == "fs.edit" {
			switch out.Output {
			case "File has not been read yet. Read it first before writing to it.",
				"File has been modified since read, either by the user or by a linter. Read it again before attempting to write it.":
				res.Failure = failureNeedsRead
			}
		}
	case protocol.ToolStatusDenied:
		res.Failure = FailureDenied
	case protocol.ToolStatusCancelled:
		res.Failure = FailureCancelled
	}
	return r.spill(ctx, sess, runID, c, res)
}

var errComputerUnavailable = errors.New("云电脑暂不可用，未执行该操作。")

func computerUnavailable() Result {
	return Result{Output: errComputerUnavailable.Error(), IsError: true, Failure: FailureUnavailable}
}

func (r *Runtime) runOnComputer(ctx context.Context, sess Session, runID, callID, op string, args json.RawMessage, timeout time.Duration, wake bool) (protocol.ToolExecuteResult, error) {
	if sess.RunnerID == "" || r.runners == nil || r.host.PrepareComputer(ctx, sess, runID, wake) != nil {
		return protocol.ToolExecuteResult{}, errComputerUnavailable
	}
	execID := newID("exec_")
	return r.runners.ExecuteTool(tenant.WithPrincipal(ctx, sess.Principal()), sess.RunnerID, protocol.ToolExecuteParams{
		ExecutionID:    execID,
		IdempotencyKey: sess.SessionID + ":" + callID + ":" + op,
		SessionID:      sess.SessionID,
		TurnID:         runID,
		ToolName:       op,
		Arguments:      args,
		TimeoutMs:      uint64(timeout.Milliseconds()),
	}, func(chunk protocol.ToolStreamParams) {
		r.emit(sess.SessionID, runID, api.EventToolStream, api.ToolStream{ExecutionID: execID, ToolCallID: callID, Stream: chunk.Stream, Seq: chunk.Seq, Chunk: chunk.Chunk})
	})
}

// spill keeps large outputs on the computer and only a head, tail and path in
// the context (design §3).
func (r *Runtime) spill(ctx context.Context, sess Session, runID string, c Call, res Result) Result {
	if len(res.Output) <= r.cfg.SpillChars {
		return res
	}
	head, tail := res.Output[:r.cfg.SpillChars/3], res.Output[len(res.Output)-r.cfg.SpillChars/3:]
	note := fmt.Sprintf("\n\n…（输出共 %d 字节，已截断）…\n\n", len(res.Output))
	if sess.RunnerID != "" && r.runners != nil {
		path := ".vbot/outputs/" + c.ID + ".txt"
		args, _ := json.Marshal(map[string]string{"file_path": path, "content": res.Output})
		if out, err := r.runOnComputer(ctx, sess, runID, c.ID+"_spill", "fs.write", args, time.Minute, false); err == nil && out.Status == protocol.ToolStatusOk {
			note = fmt.Sprintf("\n\n…（输出共 %d 字节，完整内容已保存到电脑上的 %s）…\n\n", len(res.Output), path)
		}
	}
	res.Output = strings.ToValidUTF8(head, "") + note + strings.ToValidUTF8(tail, "")
	return res
}

func (r *Runtime) finishTaskTainted(ctx context.Context, t Task, status, result string, taint bool) {
	ok, err := r.store.finishAndNotify(ctx, t, status, result, taint)
	if err != nil || !ok {
		return
	}
	r.emit(t.SessionID, "", api.EventTaskFinished, api.TaskFinished{Handle: t.Handle, Kind: t.Kind, Title: t.Title, Status: status})
	r.Wake(t.SessionID)
}

func taskLabel(status string) string {
	return map[string]string{taskDone: "完成", taskFailed: "失败", taskUnknown: "状态未知", taskCancelled: "已取消"}[status]
}

// ── Built-in tools ──────────────────────────────────────────────────────────

func (r *Runtime) toolSend(ctx context.Context, st *runState, c Call) Result {
	var p struct {
		Recipient string `json:"recipient"`
		To        string `json:"to"` // the name before recipient; older calls use it
		Text      string `json:"text"`
	}
	if err := json.Unmarshal(c.Args, &p); err != nil {
		return errResult("参数无效：%v", err)
	}
	to, text := strings.TrimSpace(p.Recipient), strings.TrimSpace(p.Text)
	if to == "" {
		to = strings.TrimSpace(p.To)
	}
	if text == "" {
		return errResult("text 不能为空。")
	}
	id := st.sess.SessionID
	if toUser(to) {
		if st.recovery.pending && st.recovery.onlyError(text) {
			if !st.nudged {
				st.nudged = true
				return errResult("候选消息尚未发送。%s", readReview)
			}
			text = readFallback
		}
		msg, err := r.store.AppendMessage(ctx, ChatMessage{ID: c.MessageID, SessionID: id, Direction: "out", Peer: recipientUser, Text: text})
		if err != nil {
			return errResult("发送失败：%v", err)
		}
		r.emit(id, st.runID, api.EventMessage, msg.Event(""))
		st.spoke, st.owed = true, false
		st.recovery.clearReview()
		r.host.SentToUser(ctx, st.sess, st.emp.Name, text)
		return Result{Output: "已发送给用户。"}
	}
	if st.depth+1 > r.cfg.MaxBotHops {
		return errResult("和同事之间已连续往来 %d 轮而没有用户参与，已暂停。请把情况 send 给用户，由用户决定是否继续。", st.depth)
	}
	botID, botName, target, err := r.host.ResolveBot(ctx, st.sess, to)
	if err != nil {
		return errResult("找不到同事 %q：%v", to, err)
	}
	if target == id || botID == st.sess.BotID {
		return errResult("不能给自己发消息；要提醒自己请用 remind_me。")
	}
	d, err := r.store.sendColleague(ctx, st.sess, st.runID, botID, botName, InboxItem{
		SessionID: target, Sender: BotRef(st.emp.BotID), SenderName: st.emp.Name,
		Text: text, Depth: st.depth + 1, Taint: st.tainted,
	})
	if err != nil {
		return errResult("未能确认同事消息送达，请核实收发方和消息记录。")
	}
	if d.replayed {
		return Result{Output: fmt.Sprintf("已向 %s 转交过这条消息，本次没有重复发送。", botName)}
	}
	// Publish and wake only after the inbox and both chat logs commit.
	r.emit(target, "", api.EventMessage, d.in.Event(d.inboxID))
	r.emit(id, st.runID, api.EventMessage, d.out.Event(""))
	r.Wake(target)
	return Result{Output: fmt.Sprintf("已发送给 %s。对方回复会作为消息进入你的收件箱。", botName)}
}

func (r *Runtime) toolRemindMe(ctx context.Context, st *runState, c Call) Result {
	var p struct {
		At           string `json:"at"`
		AfterMinutes int    `json:"after_minutes"`
		Note         string `json:"note"`
		PromiseTo    string `json:"promise_to"`
	}
	if err := json.Unmarshal(c.Args, &p); err != nil {
		return errResult("参数无效：%v", err)
	}
	if strings.TrimSpace(p.Note) == "" {
		return errResult("note 不能为空。")
	}
	now := time.Now()
	var at time.Time
	switch {
	case p.AfterMinutes > 0:
		at = now.Add(time.Duration(p.AfterMinutes) * time.Minute)
	case p.At != "":
		var err error
		if at, err = time.Parse(time.RFC3339, p.At); err != nil {
			if at, err = time.ParseInLocation("2006-01-02 15:04", p.At, time.Local); err != nil {
				return errResult("无法解析时间 %q，请用 YYYY-MM-DD HH:MM。", p.At)
			}
		}
	default:
		return errResult("需要 at 或 after_minutes。")
	}
	if !at.After(now) {
		return errResult("提醒时间 %s 已经过去。", at.Format("2006-01-02 15:04"))
	}
	if r.store.CountFuture(ctx, st.sess.SessionID, now.UnixMilli()) >= r.cfg.MaxReminders {
		return errResult("待触发的提醒已达 %d 条上限。", r.cfg.MaxReminders)
	}
	var data json.RawMessage
	if p.PromiseTo = strings.TrimSpace(p.PromiseTo); p.PromiseTo != "" {
		data, _ = json.Marshal(reminderData{PromiseTo: p.PromiseTo})
	}
	it, _, err := r.store.Enqueue(ctx, InboxItem{SessionID: st.sess.SessionID, Kind: KindReminder, Sender: senderSystem, Text: p.Note, Data: data, DeliverAtMs: at.UnixMilli()})
	if err != nil {
		return errResult("设置失败：%v", err)
	}
	r.emit(st.sess.SessionID, st.runID, api.EventReminderSet, it.ReminderView())
	return Result{Output: fmt.Sprintf("已设置提醒（%s），将在 %s 提醒你。", it.ID, at.Format("2006-01-02 15:04"))}
}

func (r *Runtime) toolHistory(ctx context.Context, st *runState, c Call) Result {
	var p struct {
		With  string `json:"with"`
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(c.Args, &p); err != nil {
		return errResult("参数无效：%v", err)
	}
	peer := ""
	switch w := strings.TrimSpace(p.With); w {
	case "":
	case recipientUser, defaultUserDisplay:
		peer = recipientUser
	default:
		botID, _, _, err := r.host.ResolveBot(ctx, st.sess, w)
		if err != nil {
			return errResult("找不到 %q：%v", w, err)
		}
		peer = BotRef(botID)
	}
	if p.Limit <= 0 {
		p.Limit = 30
	}
	msgs, err := r.store.ListMessages(ctx, st.sess.SessionID, peer, strings.TrimSpace(p.Query), 0, p.Limit)
	if err != nil {
		return errResult("查询失败：%v", err)
	}
	if len(msgs) == 0 {
		return Result{Output: "没有找到消息。"}
	}
	var b strings.Builder
	for _, m := range msgs {
		who := m.PeerName
		if who == "" {
			who = m.Peer
		}
		arrow := "← " + who
		if m.Direction == "out" {
			arrow = "→ " + who
		}
		fmt.Fprintf(&b, "[%s] %s：%s\n", time.UnixMilli(m.CreatedAtMs).Format("2006-01-02 15:04"), arrow, truncateRunes(m.Text, 1000))
	}
	return Result{Output: b.String()}
}

func (r *Runtime) toolNotes(ctx context.Context, st *runState, c Call) Result {
	var p struct {
		Notes string `json:"notes"`
	}
	if err := json.Unmarshal(c.Args, &p); err != nil {
		return errResult("参数无效：%v", err)
	}
	if n := len([]rune(p.Notes)); n > r.cfg.NotesMaxChars {
		return errResult("笔记 %d 字，超过上限 %d 字，请精简后重试。", n, r.cfg.NotesMaxChars)
	}
	version, err := r.store.SaveNotes(ctx, st.sess.SessionID, p.Notes)
	if err != nil {
		return errResult("保存失败：%v", err)
	}
	st.sess.Notes, st.sess.NotesVersion = p.Notes, version
	r.emit(st.sess.SessionID, st.runID, api.EventNotesUpdated, api.NotesUpdated{NotesVersion: version, Reason: "tool"})
	return Result{Output: "笔记已更新。"}
}

func (r *Runtime) toolTasks(ctx context.Context, st *runState, c Call) Result {
	var p struct {
		Action string `json:"action"`
		Handle string `json:"handle"`
	}
	if err := json.Unmarshal(c.Args, &p); err != nil {
		return errResult("参数无效：%v", err)
	}
	if p.Action == "cancel" {
		t, err := r.store.GetTask(ctx, p.Handle)
		if err != nil || t.SessionID != st.sess.SessionID {
			return errResult("没有后台任务 %q。", p.Handle)
		}
		if !r.CancelTask(ctx, t) {
			if current, err := r.store.GetTask(ctx, t.Handle); err == nil && current.CancelRequested {
				return Result{Output: "已请求停止 " + t.Handle + "，等待执行端确认。"}
			}
			return errResult("未能确认任务 %s 已停止，请用 tasks 查看最新状态。", t.Handle)
		}
		return Result{Output: "已取消 " + t.Handle + "。"}
	}
	ts, err := r.store.ListTasks(ctx, st.sess.SessionID, 20)
	if err != nil {
		return errResult("查询失败：%v", err)
	}
	if len(ts) == 0 {
		return Result{Output: "没有后台任务。"}
	}
	var b strings.Builder
	taint := false
	for _, t := range ts {
		taint = taint || t.desktopKey != "" || t.runnerID == ""
		fmt.Fprintf(&b, "%s  %s  %s  开始于 %s", t.Handle, t.Status, t.Title, time.UnixMilli(t.StartedAtMs).Format("01-02 15:04"))
		if t.CancelRequested {
			b.WriteString("  等待停止")
		}
		if t.Result != "" {
			b.WriteString("  结果：" + truncateRunes(t.Result, 200))
		}
		b.WriteString("\n")
	}
	return Result{Output: b.String(), Taint: taint}
}

// CancelTask only reports success after the executor confirms the stop.
func (r *Runtime) CancelTask(ctx context.Context, t Task) bool {
	if t.Status != taskRunning || t.foreground {
		return false
	}
	if t.runnerID != "" || t.Kind == api.TaskVCoder {
		if !r.store.requestStop(ctx, t) {
			return false
		}
		now := time.Now()
		if owned, ok := r.store.claimTask(ctx, t, now.UnixMilli(), immediatePoll); ok {
			r.pollOne(ctx, owned, now)
		}
		latest, err := r.store.GetTask(ctx, t.Handle)
		return err == nil && latest.Status == taskCancelled
	}
	if t.Kind == api.TaskRunnerTool {
		r.store.requestStop(ctx, t)
	}
	return false
}
