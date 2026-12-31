package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func roleOf(s string) llm.Role {
	switch llm.Role(s) {
	case llm.RoleAssistant:
		return llm.RoleAssistant
	case llm.RoleSystem:
		return llm.RoleSystem
	default:
		return llm.RoleUser
	}
}

// runState is what one run (wake → sleep) of the loop remembers.
type runState struct {
	sess  Session
	emp   Employee
	runID string
	// tainted: untrusted content entered the context during this run.
	tainted bool
	// spoke: the user got a message during this run.
	spoke bool
	// depth of the bot-to-bot chain that woke the employee.
	depth int
	// owed: a human message has not been answered with send yet.
	owed   bool
	nudged bool
	// usage sums the model calls of this run.
	usage api.Usage
	// stepLinks holds W3C Span Links extracted from inbox items claimed for the upcoming step.
	stepLinks []trace.Link
}

// run is one wake of the employee's loop: it drains the inbox step by step and
// returns when the model stops calling tools and nothing new is due.
func (r *Runtime) run(ctx context.Context, cancel context.CancelFunc, sessionID string) {
	sess, err := r.store.GetSession(ctx, sessionID)
	if err != nil {
		return
	}
	st := &runState{sess: sess, runID: newID("run_")}

	ctx = telemetry.WithAttrs(ctx,
		telemetry.UserID(sess.UserID),
		telemetry.SessionID(sessionID),
		telemetry.BotID(sess.BotID),
		telemetry.RunID(st.runID),
		telemetry.RunnerID(sess.RunnerID),
	)
	ctx, span := telemetry.Tracer("control/agent").Start(ctx, "agent.run",
		trace.WithNewRoot(),
		trace.WithAttributes(
			attribute.String("user_id", sess.UserID),
			attribute.String("session_id", sessionID),
			attribute.String("bot_id", sess.BotID),
			attribute.String("run_id", st.runID),
			attribute.String("runner_id", sess.RunnerID),
		),
	)
	defer span.End()

	go r.keepLease(ctx, cancel, sessionID)

	// Items a dead run claimed but never committed get delivered again; input
	// it did commit is already in the stream and the first step resumes it.
	if err := r.store.ReleaseClaims(ctx, sessionID); err != nil {
		r.failRun(ctx, st, err)
		return
	}
	if err := r.recoverExecuting(ctx, sessionID); err != nil {
		r.failRun(ctx, st, err)
		return
	}
	st.owed = r.store.ReplyOwed(ctx, sessionID)
	if err := r.host.BeforeRun(ctx, sess, st.runID); err != nil {
		r.failRun(ctx, st, err)
		return
	}
	// BeforeRun may have repaired an old workspace binding.
	if st.sess, err = r.store.GetSession(ctx, sessionID); err != nil {
		r.failRun(ctx, st, err)
		return
	}
	_ = r.store.SetStatus(ctx, sessionID, SessionRunning, st.runID)
	r.emit(sessionID, st.runID, api.EventTurnStarted, api.TurnStarted{TurnID: st.runID})
	r.activity(sessionID, st.runID, "", api.PhaseWorking)
	startTime := time.Now()
	slog.InfoContext(ctx, "agent run started")

	calledTools := true
	steps := 0
	for step := 0; ; step++ {
		if ctx.Err() != nil {
			if r.shuttingDown.Load() {
				slog.InfoContext(ctx, "agent run yielding for pod shutdown", "steps", steps, "duration_ms", time.Since(startTime).Milliseconds())
				return
			}
			slog.InfoContext(ctx, "agent run cancelled", "steps", steps, "duration_ms", time.Since(startTime).Milliseconds())
			r.endRun(ctx, st, api.EventTurnCancelled, api.TurnCancelled{TurnID: st.runID, Reason: "cancelled"})
			return
		}
		if err := r.runApproved(ctx, st); err != nil {
			r.failRun(ctx, st, err)
			return
		}
		fresh, err := r.takeInbox(ctx, st)
		if err != nil {
			r.failRun(ctx, st, err)
			return
		}
		if !fresh && !calledTools {
			if !st.owed || st.nudged {
				break
			}
			st.nudged = true
			if _, err := r.appendText(ctx, st, "system", "（系统提醒）有人类发来的消息你还没有用 send 回复。请用 send 回应，哪怕只是告诉对方你收到了、在做什么、大约什么时候给结果。"); err != nil {
				r.failRun(ctx, st, err)
				return
			}
		}
		if step >= r.cfg.MaxStepsPerRun {
			slog.WarnContext(ctx, "agent run reached max steps", "max_steps", r.cfg.MaxStepsPerRun)
			_, _ = r.appendText(ctx, st, "system", fmt.Sprintf("（系统）本次连续执行已达 %d 步上限，已暂停。如果事情没做完，请在笔记里记下进度并用 remind_me 安排继续。", r.cfg.MaxStepsPerRun))
			break
		}
		if st.emp, err = r.host.Employee(ctx, st.sess); err != nil {
			r.failRun(ctx, st, err)
			return
		}
		if st.sess, err = r.store.GetSession(ctx, sessionID); err != nil {
			r.failRun(ctx, st, err)
			return
		}
		steps++
		calledTools, err = r.step(ctx, st, step)
		if err != nil {
			if ctx.Err() != nil {
				if r.shuttingDown.Load() {
					slog.InfoContext(ctx, "agent run yielding for pod shutdown", "steps", steps, "duration_ms", time.Since(startTime).Milliseconds())
					return
				}
				slog.InfoContext(ctx, "agent run cancelled", "steps", steps, "duration_ms", time.Since(startTime).Milliseconds())
				r.endRun(ctx, st, api.EventTurnCancelled, api.TurnCancelled{TurnID: st.runID, Reason: "cancelled"})
				return
			}
			r.failRun(ctx, st, err)
			return
		}
	}
	usage := st.usage
	span.SetAttributes(
		attribute.Int("input_tokens", usage.InputTokens),
		attribute.Int("output_tokens", usage.OutputTokens),
		attribute.Int("cache_read_tokens", usage.CacheReadTokens),
		attribute.Bool("spoke", st.spoke),
	)
	slog.InfoContext(ctx, "agent run completed",
		"steps", steps,
		"spoke", st.spoke,
		"input_tokens", usage.InputTokens,
		"output_tokens", usage.OutputTokens,
		"cache_read_tokens", usage.CacheReadTokens,
		"duration_ms", time.Since(startTime).Milliseconds(),
	)
	r.endRun(ctx, st, api.EventTurnCompleted, api.TurnCompleted{TurnID: st.runID, Spoke: st.spoke, Usage: &usage})
}

func (r *Runtime) keepLease(ctx context.Context, cancel context.CancelFunc, sessionID string) {
	t := time.NewTicker(time.Duration(r.cfg.LeaseMs/3) * time.Millisecond)
	defer t.Stop()
	renewCtx := context.WithoutCancel(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			held, stop, err := r.store.Renew(renewCtx, sessionID, r.cfg.Owner, r.cfg.LeaseMs)
			if err != nil {
				slog.WarnContext(renewCtx, "agent run lease renew failed", "error", err)
				continue
			}
			if !held || stop {
				slog.WarnContext(renewCtx, "agent run lease lost or stopped", "held", held, "stop", stop)
				cancel()
				return
			}
		}
	}
}

// failRun ends a failed run. The input stays in the stream and the session
// resumes after a backoff, until MaxFailures in a row make it give up.
func (r *Runtime) failRun(ctx context.Context, st *runState, err error) {
	if r.shuttingDown.Load() && (ctx.Err() != nil || errors.Is(err, context.Canceled)) {
		slog.InfoContext(ctx, "agent run yielding for pod shutdown", "error", err)
		return
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	slog.ErrorContext(ctx, "agent run failed", "error", err)
	cleanCtx := context.WithoutCancel(ctx)
	count, backoff, gaveUp, nerr := r.store.NoteFailure(cleanCtx, st.sess.SessionID, r.cfg.Owner, r.cfg.MaxFailures)
	if nerr != nil {
		slog.ErrorContext(cleanCtx, "agent record failure failed", "error", nerr)
	}
	failed := api.TurnFailed{TurnID: st.runID, Error: err.Error(), RetryAfterMs: backoff.Milliseconds()}
	if gaveUp {
		failed.Code = codeRetryExhausted
		failed.Error = fmt.Sprintf("%s（已连续失败 %d 次，停止自动重试；发一条新消息即可重新开始）", err.Error(), count)
	}
	r.endRun(cleanCtx, st, api.EventTurnFailed, failed)
}

// codeRetryExhausted marks the turn_failed that ends automatic retries.
const codeRetryExhausted = "retry_exhausted"

func (r *Runtime) endRun(parentCtx context.Context, st *runState, kind string, payload any) {
	ctx := context.WithoutCancel(parentCtx)
	id := st.sess.SessionID
	if kind == api.EventTurnCompleted || kind == api.EventTurnCancelled {
		// Clean end, or the user stopped it: nothing left to resume.
		if err := r.store.ClearResume(ctx, id, r.cfg.Owner); err != nil {
			slog.ErrorContext(ctx, "agent clear resume failed", "error", err)
		}
	}
	status, phase := SessionIdle, api.PhaseIdle
	if acts, _ := r.store.PendingActions(ctx, id); len(acts) > 0 {
		status, phase = SessionWaiting, waitingPhase(acts[0].Kind)
	}
	_ = r.store.SetStatus(ctx, id, status, "")
	r.emit(id, st.runID, kind, payload)
	r.activity(id, st.runID, "", phase)
	seq, _ := r.store.LatestEventSeq(ctx, id)
	r.host.RunEnded(ctx, st.sess, seq, st.spoke)
}

// takeInbox moves due inbox items into the stream as one user entry.
func (r *Runtime) takeInbox(ctx context.Context, st *runState) (bool, error) {
	items, err := r.store.ClaimDue(ctx, st.sess.SessionID, st.runID, nowMs())
	if err != nil || len(items) == 0 {
		return false, err
	}
	span := trace.SpanFromContext(ctx)
	var b strings.Builder
	ids := make([]string, 0, len(items))
	for i, it := range items {
		ids = append(ids, it.ID)
		if link, ok := telemetry.LinkFromTraceparent(it.Traceparent); ok {
			if span.IsRecording() {
				span.AddLink(link)
			}
			st.stepLinks = append(st.stepLinks, link)
		}
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(formatInbox(it))
		if it.Taint {
			st.tainted = true
		}
		switch {
		case it.Kind == KindMessage && it.Sender == SenderUser:
			st.owed, st.nudged, st.depth = true, false, 0
		case strings.HasPrefix(it.Sender, senderBotPrefix) && it.Depth > st.depth:
			st.depth = it.Depth
		}
	}
	_, err = r.store.CommitInbox(ctx, st.runID, ids, Entry{
		SessionID: st.sess.SessionID, RunID: st.runID, Role: llm.RoleUser, Kind: "inbox",
		Blocks: []llm.ContentBlock{{Type: "text", Text: b.String()}},
	})
	return true, err
}

func formatInbox(it InboxItem) string {
	at := time.UnixMilli(it.DeliverAtMs).Format("2006-01-02 15:04")
	from := it.SenderName
	if from == "" {
		from = it.Sender
	}
	switch it.Kind {
	case KindMessage:
		if strings.HasPrefix(it.Sender, senderBotPrefix) {
			return fmt.Sprintf("[%s] 同事 %s 发来消息（回复请 send 给 %q）：\n%s", at, from, from, it.Text)
		}
		if it.Sender == SenderUser {
			return fmt.Sprintf("[%s] 用户发来消息：\n%s%s", at, it.Text, attachmentLines(it))
		}
		return fmt.Sprintf("[%s] %s 发来消息：\n%s", at, from, it.Text)
	case KindReminder:
		return fmt.Sprintf("[%s] 提醒（你之前给自己定的）：%s", at, it.Text)
	case KindTaskDone:
		return fmt.Sprintf("[%s] 后台任务通知：%s", at, it.Text)
	case KindActionResult:
		return fmt.Sprintf("[%s] 审批结果：%s", at, it.Text)
	default:
		return fmt.Sprintf("[%s] 系统：%s", at, it.Text)
	}
}

// attachmentLines lists the files sent with a message for the model.
func attachmentLines(it InboxItem) string {
	atts := attachmentsOf(it.messageData().Attachments)
	if len(atts) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n附件：")
	for _, a := range atts {
		ref := a.Path
		if ref == "" {
			ref = a.URL
		}
		if ref == "" {
			ref = a.DeliverableID
		}
		fmt.Fprintf(&b, "\n- %s（%s）", a.Name, ref)
	}
	return b.String()
}

func (r *Runtime) appendText(ctx context.Context, st *runState, kind, text string) (Entry, error) {
	return r.store.AppendEntry(ctx, Entry{
		SessionID: st.sess.SessionID, RunID: st.runID, Role: llm.RoleUser, Kind: kind,
		Blocks: []llm.ContentBlock{{Type: "text", Text: text}},
	})
}

// step is one model call plus the tools it asked for.
func (r *Runtime) step(ctx context.Context, st *runState, stepIndex int) (bool, error) {
	stepOpts := []trace.SpanStartOption{
		trace.WithAttributes(attribute.Int("step_index", stepIndex)),
	}
	if len(st.stepLinks) > 0 {
		stepOpts = append(stepOpts, trace.WithLinks(st.stepLinks...))
		st.stepLinks = nil
	}
	ctx, span := telemetry.Tracer("control/agent").Start(ctx, "agent.step", stepOpts...)
	defer span.End()

	if err := r.slideWindow(ctx, st); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return false, err
	}
	entries, err := r.store.ListEntries(ctx, st.sess.SessionID, st.sess.WindowStartSeq, 0, 0)
	if err != nil {
		return false, err
	}
	msgs := make([]llm.Message, 0, len(entries))
	for _, e := range entries {
		for i, b := range e.Blocks {
			if b.Type == "tool_use" && b.ToolName == ToolSend {
				e.Blocks[i].Input = recipientFirst(b.Input)
			}
		}
		msgs = append(msgs, llm.Message{Role: e.Role, Blocks: e.Blocks})
	}
	tools := r.toolSpecs(st)
	id, runID := st.sess.SessionID, st.runID
	sends := newSendStreamer(func(messageID, delta string) {
		r.emit(id, runID, api.EventMessageDelta, api.MessageDelta{MessageID: messageID, Delta: delta})
	})
	res, err := r.stream(ctx, st, llm.StreamRequest{
		Purpose:      llm.PurposeMain,
		SystemPrompt: r.systemPrompt(st),
		Messages:     pairToolCalls(msgs),
		Tools:        tools,
	}, llm.StreamCallbacks{
		OnTextDelta: func(d string) {
			r.emit(id, runID, api.EventThinkingDelta, api.ThinkingDelta{Delta: d})
		},
		OnThinkingDelta: func(d string) {
			r.emit(id, runID, api.EventThinkingDelta, api.ThinkingDelta{Delta: d})
		},
		OnToolInputDelta: sends.onDelta,
	})
	if err != nil {
		return false, err
	}

	var blocks []llm.ContentBlock
	if strings.TrimSpace(res.Text) != "" {
		blocks = append(blocks, llm.ContentBlock{Type: "text", Text: res.Text})
	}
	streamed := map[string]string{} // tool call id → message id of a streamed send
	for _, tc := range res.ToolCalls {
		if tc.ID == "" {
			tc.ID = newID("call_")
		}
		if mid := sends.messageID(tc.Index); mid != "" && tc.Name == ToolSend {
			streamed[tc.ID] = mid
		}
		blocks = append(blocks, llm.ContentBlock{Type: "tool_use", ToolCallID: tc.ID, ToolName: tc.Name, Input: tc.Arguments})
	}
	if len(blocks) == 0 {
		return false, nil
	}
	if _, err := r.store.AppendEntry(ctx, Entry{SessionID: id, RunID: runID, Role: llm.RoleAssistant, Kind: "assistant", Blocks: blocks, Thinking: res.Thinking}); err != nil {
		return false, err
	}
	if strings.TrimSpace(res.Text) != "" {
		r.emit(id, runID, api.EventThought, api.Thought{Text: res.Text})
	}
	var calls []Call
	for _, b := range blocks {
		if b.Type == "tool_use" {
			calls = append(calls, Call{Session: st.sess, RunID: runID, ID: b.ToolCallID, Name: b.ToolName, Args: b.Input, MessageID: streamed[b.ToolCallID]})
		}
	}
	if len(calls) == 0 {
		return false, nil
	}
	results := make([]llm.ContentBlock, 0, len(calls))
	for _, c := range calls {
		var out Result
		if ctx.Err() != nil {
			if r.shuttingDown.Load() {
				return true, ctx.Err()
			}
			out = Result{Output: "已取消。", IsError: true}
		} else {
			spanName := "tool.execute"
			if strings.HasPrefix(c.Name, "mcp__") || c.Name == "mcp_call_tool" {
				spanName = "mcp.call"
			}
			tctx, tspan := telemetry.Tracer("control/agent").Start(ctx, spanName,
				trace.WithAttributes(
					attribute.String("tool_name", c.Name),
					attribute.String("tool_call_id", c.ID),
				),
			)
			tStart := time.Now()
			out = r.dispatch(tctx, st, c)
			if out.IsError {
				tspan.SetStatus(codes.Error, "tool returned error")
				slog.WarnContext(tctx, "agent tool execution failed",
					"tool_name", c.Name,
					"tool_call_id", c.ID,
					"duration_ms", time.Since(tStart).Milliseconds(),
				)
			}
			tspan.End()
		}
		if out.Taint {
			st.tainted = true
		}
		results = append(results, llm.ContentBlock{Type: "tool_result", ToolCallID: c.ID, Content: out.Output, IsError: out.IsError})
	}
	if _, err := r.store.AppendEntry(context.WithoutCancel(ctx), Entry{SessionID: id, RunID: runID, Role: llm.RoleUser, Kind: "tool_result", Blocks: results}); err != nil {
		return true, err
	}
	return true, ctx.Err()
}

// stream calls the model, retrying transient failures a few times.
func (r *Runtime) stream(ctx context.Context, st *runState, req llm.StreamRequest, cb llm.StreamCallbacks) (llm.StreamResult, error) {
	ctx, span := telemetry.Tracer("control/agent").Start(ctx, "llm.generate",
		trace.WithAttributes(
			attribute.String("llm.purpose", string(req.Purpose)),
			attribute.String("llm.model", req.Model),
		),
	)
	defer span.End()

	if st.emp.Provider == nil {
		err := errors.New("no model provider configured")
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return llm.StreamResult{}, err
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		res, err := st.emp.Provider.StreamTurn(ctx, req, cb)
		st.usage.InputTokens += res.Usage.InputTokens
		st.usage.OutputTokens += res.Usage.OutputTokens
		st.usage.CacheReadTokens += res.Usage.CacheReadTokens
		if err == nil {
			span.SetAttributes(
				attribute.Int("llm.input_tokens", res.Usage.InputTokens),
				attribute.Int("llm.output_tokens", res.Usage.OutputTokens),
				attribute.Int("llm.cache_read_tokens", res.Usage.CacheReadTokens),
				attribute.String("llm.stop_reason", res.StopReason),
			)
			return res, nil
		}
		lastErr = err
		retry, after := llm.Retryable(err)
		if !retry || ctx.Err() != nil {
			break
		}
		if after <= 0 {
			after = time.Duration(1<<attempt) * time.Second
		}
		slog.WarnContext(ctx, "llm stream retrying",
			"purpose", req.Purpose,
			"model", req.Model,
			"attempt", attempt+1,
			"retry_after_ms", after.Milliseconds(),
			"error", err,
		)
		r.emit(st.sess.SessionID, st.runID, api.EventModelRetry, api.ModelRetry{Attempt: attempt + 1, Error: err.Error()})
		select {
		case <-ctx.Done():
			span.RecordError(ctx.Err())
			span.SetStatus(codes.Error, ctx.Err().Error())
			return llm.StreamResult{}, ctx.Err()
		case <-time.After(after):
		}
	}
	if lastErr != nil {
		span.RecordError(lastErr)
		span.SetStatus(codes.Error, lastErr.Error())
	}
	return llm.StreamResult{}, lastErr
}

func (r *Runtime) toolSpecs(st *runState) []llm.ToolSpec {
	specs := builtinSpecs()
	for _, t := range st.emp.Tools {
		specs = append(specs, t.Spec)
	}
	if st.sess.RunnerID != "" {
		specs = append(specs, st.emp.RunnerTools...)
	}
	return specs
}

const baseNorms = `你是一名数字员工。你有一台自己的电脑、一个收件箱和一页笔记。

工作方式：
- 你输出的文字只是你自己的思考，没有人能看到。要对任何人说话（用户或同事），必须调用 send。
- 收到人类的消息必须用 send 回应，哪怕只是"收到，在做 X，大约 Y 后给你"。
- 每一步都要短。耗时的操作会自动转入后台，完成后结果会作为消息发到你的收件箱；不要空等。
- 需要用户批准的操作会立即返回"已提交审批"；批准后系统会执行并把结果发给你，你接着做别的事或休眠即可。
- 答应了别人的事，必须同时写进笔记并用 remind_me 给自己定提醒。
- 委派就是用 send 给同事发消息；对方做完会回消息给你。
- 笔记是你唯一可靠的长期工作记忆，较早的消息会从上下文滑出。用 notes_update 保持四节：在做、答应了谁什么、在等什么、下一步。
- 目标含糊先澄清；有风险要提出；超出岗位或授权时说明并建议找谁。不编造进度，不知道就说不知道。
- 没有需要做的事时，不调用任何工具就会休眠，新消息到达会唤醒你。`

func (r *Runtime) systemPrompt(st *runState) string {
	var b strings.Builder
	b.WriteString(baseNorms)
	b.WriteString("\n\n# 身份\n")
	fmt.Fprintf(&b, "你的名字：%s\n", st.emp.Name)
	if st.emp.Role != "" {
		fmt.Fprintf(&b, "岗位：%s\n", st.emp.Role)
	}
	if s := strings.TrimSpace(st.emp.Instructions); s != "" {
		b.WriteString("\n")
		b.WriteString(s)
		b.WriteString("\n")
	}
	if st.emp.Device.Usable() && st.emp.Device.RunnerID == st.sess.RunnerID {
		name := st.emp.Device.Name
		if name == "" {
			name = "用户的电脑"
		}
		fmt.Fprintf(&b, "\n你的电脑是用户本人的电脑（%s），操作时要谨慎。\n", name)
	} else if st.sess.RunnerID == "" {
		b.WriteString("\n你目前没有可用的电脑。\n")
	}
	b.WriteString("\n# 笔记\n")
	if n := strings.TrimSpace(st.sess.Notes); n != "" {
		b.WriteString(n)
	} else {
		b.WriteString("（空）")
	}
	fmt.Fprintf(&b, "\n\n# 现在\n%s\n", time.Now().Format("2006-01-02 15:04 Mon MST"))
	return b.String()
}

// ── Window ──────────────────────────────────────────────────────────────────

func estimateTokens(e Entry) int {
	n := len(e.Thinking)
	for _, b := range e.Blocks {
		n += len(b.Text) + len(b.Content) + len(b.Input) + len(b.ToolName)
	}
	return n/3 + 4
}

// slideWindow keeps the stream inside its budget. Before the oldest part slides
// out, the model folds it into the notes (design §3, "slide out after noting").
func (r *Runtime) slideWindow(ctx context.Context, st *runState) error {
	entries, err := r.store.ListEntries(ctx, st.sess.SessionID, st.sess.WindowStartSeq, 0, 0)
	if err != nil || len(entries) < 2 {
		return err
	}
	window := st.emp.ContextWindow
	if window <= 0 {
		window = r.cfg.DefaultContextWindow
	}
	budget := int(float64(window) * r.cfg.WindowFraction)
	total := 0
	for _, e := range entries {
		total += estimateTokens(e)
	}
	if total <= budget {
		return nil
	}
	// Drop down to three quarters of the budget, keeping at least the last entry,
	// and never start the window on a tool result whose call slid out.
	cut := 0
	for total > budget*3/4 && cut < len(entries)-1 {
		total -= estimateTokens(entries[cut])
		cut++
	}
	for cut < len(entries)-1 && entries[cut].Kind == "tool_result" {
		cut++
	}
	if cut == 0 {
		return nil
	}
	r.activity(st.sess.SessionID, st.runID, "整理笔记", api.PhaseWorking)
	notes, err := r.foldIntoNotes(ctx, st, entries[:cut])
	if err != nil {
		return err
	}
	version, err := r.store.SaveNotes(ctx, st.sess.SessionID, notes)
	if err != nil {
		return err
	}
	start := entries[cut].Seq
	if err := r.store.SetWindowStart(ctx, st.sess.SessionID, start); err != nil {
		return err
	}
	st.sess.Notes, st.sess.NotesVersion, st.sess.WindowStartSeq = notes, version, start
	r.emit(st.sess.SessionID, st.runID, api.EventNotesUpdated, api.NotesUpdated{NotesVersion: version, Reason: "window"})
	return nil
}

func (r *Runtime) foldIntoNotes(ctx context.Context, st *runState, old []Entry) (string, error) {
	var b strings.Builder
	b.WriteString("下面这段较早的消息流即将从你的上下文中滑出，之后你将看不到它。\n")
	b.WriteString("请把其中仍然重要的事（在做的事、答应了谁什么、在等什么、下一步、关键事实和结论）合并进你的笔记。\n")
	fmt.Fprintf(&b, "只输出更新后的完整笔记正文（Markdown，四节：在做 / 答应了谁什么 / 在等什么 / 下一步），不超过 %d 字，不要输出其他内容。\n\n", r.cfg.NotesMaxChars/2)
	b.WriteString("## 当前笔记\n")
	if n := strings.TrimSpace(st.sess.Notes); n != "" {
		b.WriteString(n)
	} else {
		b.WriteString("（空）")
	}
	b.WriteString("\n\n## 即将滑出的消息流\n")
	for _, e := range old {
		b.WriteString(renderEntry(e))
		b.WriteString("\n")
	}
	res, err := r.stream(ctx, st, llm.StreamRequest{
		Purpose:      llm.PurposeCompact,
		SystemPrompt: "你是" + st.emp.Name + "，正在整理自己的工作笔记。",
		Messages:     []llm.Message{{Role: llm.RoleUser, Blocks: []llm.ContentBlock{{Type: "text", Text: b.String()}}}},
	}, llm.StreamCallbacks{})
	if err != nil {
		return "", err
	}
	notes := strings.TrimSpace(res.Text)
	if notes == "" {
		return st.sess.Notes, nil
	}
	return truncateRunes(notes, r.cfg.NotesMaxChars), nil
}

func renderEntry(e Entry) string {
	var b strings.Builder
	label := map[string]string{"inbox": "收到", "assistant": "我", "tool_result": "工具结果", "system": "系统"}[e.Kind]
	if label == "" {
		label = e.Kind
	}
	b.WriteString("[" + label + "] ")
	for _, bl := range e.Blocks {
		switch bl.Type {
		case "text":
			b.WriteString(truncateRunes(bl.Text, 2000))
		case "tool_use":
			fmt.Fprintf(&b, " 调用 %s %s", bl.ToolName, truncateRunes(string(bl.Input), 400))
		case "tool_result":
			fmt.Fprintf(&b, " → %s", truncateRunes(bl.Content, 600))
		}
		b.WriteString(" ")
	}
	return strings.TrimSpace(b.String())
}

func truncateRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max]) + "…"
}

// pairToolCalls answers tool calls left without a result (a crash between the
// model call and its tools), which every model API rejects.
func pairToolCalls(msgs []llm.Message) []llm.Message {
	out := make([]llm.Message, 0, len(msgs)+1)
	for i := 0; i < len(msgs); i++ {
		m := msgs[i]
		out = append(out, m)
		if m.Role != llm.RoleAssistant {
			continue
		}
		answered := map[string]bool{}
		next := i+1 < len(msgs) && msgs[i+1].Role != llm.RoleAssistant
		if next {
			for _, b := range msgs[i+1].Blocks {
				if b.Type == "tool_result" {
					answered[b.ToolCallID] = true
				}
			}
		}
		var missing []llm.ContentBlock
		for _, b := range m.Blocks {
			if b.Type == "tool_use" && !answered[b.ToolCallID] {
				missing = append(missing, llm.ContentBlock{Type: "tool_result", ToolCallID: b.ToolCallID, Content: "[工具执行被中断，未完成]", IsError: true})
			}
		}
		if len(missing) == 0 {
			continue
		}
		if next {
			following := msgs[i+1]
			following.Blocks = append(missing, following.Blocks...)
			out = append(out, following)
			i++
		} else {
			out = append(out, llm.Message{Role: llm.RoleUser, Blocks: missing})
		}
	}
	return out
}
