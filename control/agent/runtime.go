package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
)

// Config tunes the runtime; zero values take the defaults.
type Config struct {
	// DisableComponents stops new declarations and mounting existing versions.
	DisableComponents bool
	// Independently stop managed MCP discovery, authoring, deployment or use.
	DisableMCPSearch, DisableMCPBuild, DisableMCPDeploy, DisableMCPRun bool
	// LeaseMs is how long a loop lease lives without renewal.
	LeaseMs int64
	// ForegroundWait is how long a tool call may block the loop before it moves
	// to the background (design R2).
	ForegroundWait time.Duration
	// ToolTimeout bounds one runner tool call, foreground or background.
	ToolTimeout time.Duration
	// MaxStepsPerRun stops a run that keeps calling tools without sleeping.
	MaxStepsPerRun int
	// WindowFraction of the model's context window the stream may use.
	WindowFraction float64
	// DefaultContextWindow when the catalogue does not know the model (tokens).
	DefaultContextWindow int
	// NotesMaxChars bounds the notes page.
	NotesMaxChars int
	// SpillChars: tool output above this goes to a file on the computer.
	SpillChars int
	// MaxBotHops: consecutive bot-to-bot messages without a human.
	MaxBotHops int
	// MaxReminders pending per employee.
	MaxReminders int
	// ActionTTL expires unanswered approvals and questions.
	ActionTTL time.Duration
	// MaxFailures in a row stop automatic retries of a session.
	MaxFailures int

	// MaxTurnsPerUser counts all active employee leases across replicas.
	MaxTurnsPerUser int

	// Owner identifies this process in loop leases.
	Owner string
}

func (c Config) withDefaults() Config {
	if c.LeaseMs <= 0 {
		c.LeaseMs = 60_000
	}
	if c.ForegroundWait <= 0 {
		c.ForegroundWait = 30 * time.Second
	}
	if c.ToolTimeout <= 0 {
		c.ToolTimeout = 30 * time.Minute
	}
	if c.MaxStepsPerRun <= 0 {
		c.MaxStepsPerRun = 60
	}
	if c.WindowFraction <= 0 {
		c.WindowFraction = 0.4
	}
	if c.DefaultContextWindow <= 0 {
		c.DefaultContextWindow = 200_000
	}
	if c.NotesMaxChars <= 0 {
		c.NotesMaxChars = 6000
	}
	if c.SpillChars <= 0 {
		c.SpillChars = 30_000
	}
	if c.MaxBotHops <= 0 {
		c.MaxBotHops = 6
	}
	if c.MaxReminders <= 0 {
		c.MaxReminders = 20
	}
	if c.ActionTTL <= 0 {
		c.ActionTTL = 7 * 24 * time.Hour
	}
	if c.MaxFailures <= 0 {
		c.MaxFailures = 8
	}
	if c.MaxTurnsPerUser <= 0 {
		c.MaxTurnsPerUser = 5
	}
	if c.Owner == "" {
		c.Owner = newID("pod_")
	}
	return c
}

// Runtime runs every employee's loop.
type Runtime struct {
	store   *Store
	host    Host
	runners RunnerClient
	cfg     Config

	mu      sync.Mutex
	running map[string]context.CancelFunc // session → cancel of the local loop
}

func New(store *Store, host Host, runners RunnerClient, cfg Config) *Runtime {
	return &Runtime{
		store:   store,
		host:    host,
		runners: runners,
		cfg:     cfg.withDefaults(),
		running: map[string]context.CancelFunc{},
	}
}

func (r *Runtime) Store() *Store { return r.store }

// SetHost wires the host after construction (the host usually owns the runtime).
func (r *Runtime) SetHost(h Host) { r.host = h }

// Deliver puts an item in a session's inbox and wakes its loop. Messages are
// also recorded in the chat log and shown to clients at once.
func (r *Runtime) Deliver(ctx context.Context, it InboxItem) (InboxItem, error) {
	if it.Kind == "" {
		it.Kind = KindMessage
	}
	it, ok, err := r.store.Enqueue(ctx, it)
	if err != nil || !ok {
		return it, err
	}
	if it.Kind == KindMessage {
		msg, _ := r.store.AppendMessage(ctx, ChatMessage{
			ID: MessageIDOf(it.ID), SessionID: it.SessionID, Direction: "in", Peer: it.Sender, PeerName: it.SenderName,
			Text: it.Text, Attachments: it.messageData().Attachments, CreatedAtMs: it.CreatedAtMs,
		})
		_, _ = r.store.AppendEvent(ctx, it.SessionID, "", api.EventMessage, msg.Event(it.ID))
	}
	if it.DeliverAtMs <= nowMs() {
		if it.Kind == KindMessage {
			// New input gets a fresh attempt even after a failed run.
			_ = r.store.ResetBackoff(ctx, it.SessionID)
		}
		r.Wake(it.SessionID)
	}
	return it, nil
}

// CloudOnline releases both unclaimed work and a deferred review of the
// interrupted part of an otherwise successful run.
func (r *Runtime) CloudOnline(orgID, userID, runnerID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.resumeComputer(ctx, orgID, userID, runnerID)
	ids, err := r.store.ResumeWaiting(ctx, orgID, userID, runnerID)
	if err != nil {
		log.Printf("agent: resume waiting sessions: %v", err)
		return
	}
	for _, id := range ids {
		r.Wake(id)
	}
}

// Wake starts the session's loop on this process unless one runs somewhere.
func (r *Runtime) Wake(sessionID string) {
	go r.tryRun(sessionID)
}

func (r *Runtime) tryRun(sessionID string) {
	for {
		r.mu.Lock()
		if _, busy := r.running[sessionID]; busy {
			r.mu.Unlock()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		r.running[sessionID] = cancel
		maxTurns := r.cfg.MaxTurnsPerUser
		r.mu.Unlock()

		ok, err := r.store.TryAcquireLimited(ctx, sessionID, r.cfg.Owner, r.cfg.LeaseMs, maxTurns)
		if err != nil && ctx.Err() == nil {
			log.Printf("agent: acquire %s: %v", sessionID, err)
		}
		if err == nil && ok {
			r.run(ctx, cancel, sessionID)
			_ = r.store.Release(context.Background(), sessionID, r.cfg.Owner)
		}
		cancel()
		r.mu.Lock()
		delete(r.running, sessionID)
		r.mu.Unlock()
		// A message may have arrived after the last step and before release.
		if !ok || !r.store.Runnable(context.Background(), sessionID, nowMs()) {
			return
		}
	}
}

// Running reports whether the session's loop runs on this process.
func (r *Runtime) Running(sessionID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.running[sessionID]
	return ok
}

// MaxTurnsPerUser returns the current concurrent turn limit per user.
func (r *Runtime) MaxTurnsPerUser() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.MaxTurnsPerUser
}

// SetMaxTurnsPerUser updates the concurrent turn limit per user at runtime.
func (r *Runtime) SetMaxTurnsPerUser(n int) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	r.cfg.MaxTurnsPerUser = n
	r.mu.Unlock()
}

// Cancel stops the session's current run (the inbox is kept).
func (r *Runtime) Cancel(ctx context.Context, sessionID string) bool {
	r.mu.Lock()
	cancel, local := r.running[sessionID]
	r.mu.Unlock()
	if local {
		cancel()
		return true
	}
	ok, _ := r.store.RequestCancel(ctx, sessionID)
	return ok
}

// Tick wakes sessions with due items, polls remote tasks, reaps lost background
// calls and expires stale actions. Call it periodically on every process.
func (r *Runtime) Tick(ctx context.Context, now time.Time) {
	if ids, err := r.store.DueSessions(ctx, now.UnixMilli(), 200); err == nil {
		for _, id := range ids {
			r.Wake(id)
		}
	}
	r.pollTasks(ctx, now)
	r.expireActions(ctx, now)
	_, _ = r.store.exec(ctx, `DELETE FROM agent_mcp_versions WHERE expires_at_ms>0 AND expires_at_ms<=?`, now.UnixMilli())
}

func (r *Runtime) pollTasks(ctx context.Context, now time.Time) {
	tasks, err := r.store.dueTasks(ctx, now.UnixMilli())
	if err != nil {
		return
	}
	for _, candidate := range tasks {
		if ctx.Err() != nil {
			return
		}
		if t, ok := r.store.claimTask(ctx, candidate, max(now.UnixMilli(), nowMs()), scheduledPoll); ok {
			r.pollOne(ctx, t, now)
		}
	}
}

func (r *Runtime) pollOne(ctx context.Context, t Task, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if t.Kind == api.TaskRunnerTool && t.runnerID == "" {
		if now.UnixMilli()-t.StartedAtMs > t.TimeoutMs+300000 {
			r.finishTask(ctx, t, taskUnknown, "后台任务的执行进程已丢失，结果未知；如有需要请检查电脑上的状态后重试。")
		}
		return
	}
	sess, err := r.store.GetSession(ctx, t.SessionID)
	if err != nil {
		return
	}
	if t.Kind == api.TaskRunnerTool {
		r.pollShell(ctx, sess, t, now)
		return
	}
	snap, err := r.host.PollTask(ctx, sess, t)
	if err != nil {
		if t.TimeoutMs > 0 && now.UnixMilli()-t.StartedAtMs > t.TimeoutMs {
			r.finishTaskTainted(ctx, t, taskUnknown, "查询失败，任务状态未知。请在编程任务列表中核实。", true)
		} else {
			// A completed read failure need not reserve the entire crash recovery lease.
			_ = r.store.saveProgress(ctx, t, nowMs())
		}
		return
	}
	switch snap.Status {
	case "completed":
		r.finishTaskTainted(ctx, t, taskDone, snap.Summary, true)
	case "failed":
		r.finishTaskTainted(ctx, t, taskFailed, snap.Summary, true)
	case "cancelled":
		r.finishTaskTainted(ctx, t, taskCancelled, snap.Summary, true)
	default:
		t.Result = snap.Summary
		if snap.GateID == "" {
			_ = r.store.saveProgress(ctx, t, nowMs())
		} else if added, err := r.store.reportGate(ctx, t, snap.GateID); err == nil && added {
			r.Wake(t.SessionID)
		}
	}
}

// finishTask records a final state and tells the employee.
func (r *Runtime) finishTask(ctx context.Context, t Task, status, result string) {
	r.finishTaskTainted(ctx, t, status, result, false)
}

// TrackRemoteTask records a job running elsewhere (e.g. a VCoder task); Tick
// polls it through Host.PollTask and reports completion to the inbox.
func (r *Runtime) TrackRemoteTask(ctx context.Context, sessionID, kind, remoteID, title string, timeout time.Duration) (Task, error) {
	t, err := r.store.CreateTask(ctx, Task{SessionID: sessionID, Kind: kind, RemoteID: remoteID, Title: title, TimeoutMs: timeout.Milliseconds()})
	if err == nil {
		r.emit(sessionID, "", api.EventTaskStarted, api.TaskStarted{Handle: t.Handle, Kind: t.Kind, Title: t.Title, RemoteID: t.RemoteID})
	}
	return t, err
}

// RefreshRemoteTask treats a signed callback only as a prompt to poll. A
// concurrent claim or a callback before tracking starts is covered by Tick.
func (r *Runtime) RefreshRemoteTask(ctx context.Context, kind, remoteID, orgID, userID string) error {
	tasks, err := r.store.queryTasks(ctx, `SELECT `+taskCols+` FROM agent_tasks WHERE status=? AND kind=? AND remote_id=? AND session_id IN (SELECT session_id FROM agent_sessions WHERE org_id=? AND user_id=?)`, taskRunning, kind, remoteID, orgID, userID)
	if err != nil {
		return err
	}
	for _, candidate := range tasks {
		now := time.Now()
		if t, ok := r.store.claimTask(ctx, candidate, now.UnixMilli(), immediatePoll); ok {
			r.pollOne(ctx, t, now)
		}
	}
	return nil
}

func (r *Runtime) expireActions(ctx context.Context, now time.Time) {
	stale, err := r.store.StaleActions(ctx, now.Add(-r.cfg.ActionTTL).UnixMilli())
	if err != nil {
		return
	}
	for _, a := range stale {
		if r.store.DecideAction(ctx, a.ActionID, statusExpired) != nil {
			continue
		}
		r.emitResolved(ctx, a, statusExpired, nil, api.ViaSystem)
		_, _ = r.Deliver(ctx, InboxItem{SessionID: a.SessionID, Kind: KindActionResult, Sender: senderSystem,
			Text: fmt.Sprintf("你发起的 %s（%s）长时间无人处理，已过期，未执行。", a.ToolName, a.ActionID)})
	}
}

// emitResolved tells clients a pending action left the pending state.
// decision is an approval decision (allow_once, deny…), "answered", "released"
// or "expired".
func (r *Runtime) emitResolved(ctx context.Context, a Action, decision string, answers map[string]string, via string) {
	if r.host != nil {
		r.host.ActionResolved(ctx, a, decision, via)
	}
	switch a.Kind {
	case ActionQuestion:
		r.emit(a.SessionID, a.RunID, api.EventQuestionAnswered, api.QuestionAnswered{ActionID: a.ActionID, ToolCallID: a.ToolCallID, Answers: answers, Decision: decision, Via: via})
	case ActionTakeover:
		botID := ""
		if s, err := r.store.GetSession(ctx, a.SessionID); err == nil {
			botID = s.BotID
		}
		r.emit(a.SessionID, a.RunID, api.EventTakeoverResolved, api.TakeoverResolved{ActionID: a.ActionID, ToolCallID: a.ToolCallID, BotID: botID, Decision: decision, Via: via})
	default:
		r.emit(a.SessionID, a.RunID, api.EventApprovalResolved, api.ApprovalResolved{ActionID: a.ActionID, ToolCallID: a.ToolCallID, Decision: decision, Via: via})
	}
}

// Decision answers a pending action.
type Decision struct {
	Remember RememberApproval
	Allow    bool
	Feedback string
	// Args replaces the frozen arguments (an approval edited by the user).
	Args    json.RawMessage
	Answers map[string]string
	// Via names where the user answered (desktop, feishu…), for the event.
	Via string
	// Decision is the approval decision reported to clients (allow_once,
	// allow_with_patch, allow_always); empty means allow_once or deny by Allow.
	Decision string
}

// RespondAction decides a pending action. An allowed call runs now with its
// frozen arguments; the outcome reaches the employee as an inbox message.
func (r *Runtime) RespondAction(ctx context.Context, actionID string, d Decision) (Action, error) {
	a, err := r.store.GetAction(ctx, actionID)
	if err != nil {
		return a, err
	}
	approve := d.Allow && a.Kind != ActionQuestion
	if approve && managedAction(a.ToolName) && (len(d.Args) > 0 || d.Remember != nil || (d.Decision != "" && d.Decision != api.DecisionAllowOnce)) {
		return a, fmt.Errorf("MCP 仅接受原始参数的一次确认，请重新提交")
	}
	switch {
	case approve:
		err = r.store.approve(ctx, a.ActionID, d.Args, d.Feedback, d.Remember)
		a.Status = statusApproved
	case a.Kind == ActionQuestion:
		err = r.store.DecideAction(ctx, a.ActionID, statusAnswered)
		a.Status = statusAnswered
	default:
		err = r.store.DecideAction(ctx, a.ActionID, statusDenied)
		a.Status = statusDenied
	}
	if err != nil {
		return a, err
	}
	decision := api.DecisionDeny
	switch {
	case a.Kind == ActionQuestion:
		decision = statusAnswered
	case a.Kind == ActionTakeover && d.Allow:
		decision = "released"
	case d.Allow && d.Decision != "":
		decision = d.Decision
	case d.Allow:
		decision = api.DecisionAllowOnce
	}
	r.emitResolved(ctx, a, decision, d.Answers, d.Via)
	switch {
	case a.Kind == ActionQuestion:
		_, err = r.Deliver(ctx, InboxItem{SessionID: a.SessionID, Kind: KindActionResult, Sender: SenderUser, SenderName: defaultUserDisplay,
			Text: answersText(a, d.Answers, d.Feedback), DedupeKey: "action:" + a.ActionID})
	case !d.Allow:
		text := fmt.Sprintf("用户拒绝了 %s（%s），未执行。", a.ToolName, a.ActionID)
		if strings.TrimSpace(d.Feedback) != "" {
			text += "\n用户说明：" + d.Feedback
		}
		_, err = r.Deliver(ctx, InboxItem{SessionID: a.SessionID, Kind: KindActionResult, Sender: SenderUser, SenderName: defaultUserDisplay, Text: text, Data: resultData(a)})
	default:
		// The employee's loop runs it: under the session lease, with the
		// computer awake, on whichever pod picks the session up.
		r.Wake(a.SessionID)
	}
	return a, err
}

// ResolvePendingTool approves the session's pending actions for toolName whose
// arguments contain match (e.g. an app connected out of band).
func (r *Runtime) ResolvePendingTool(ctx context.Context, sessionID, toolName, match string, d Decision) int {
	acts, err := r.store.PendingActions(ctx, sessionID)
	if err != nil {
		return 0
	}
	n := 0
	for _, a := range acts {
		if a.ToolName != toolName || match != "" && !strings.Contains(string(a.Arguments), match) {
			continue
		}
		if _, err := r.RespondAction(ctx, a.ActionID, d); err == nil {
			n++
		}
	}
	return n
}

func (r *Runtime) emit(sessionID, runID, kind string, payload any) {
	if _, err := r.store.AppendEvent(context.Background(), sessionID, runID, kind, payload); err != nil {
		log.Printf("agent: event %s for %s: %v", kind, sessionID, err)
	}
}

// activity sends the one-line progress for clients (transient).
func (r *Runtime) activity(sessionID, runID, step string, phase api.ActivityPhase) {
	r.emit(sessionID, runID, api.EventActivity, api.Activity{TurnID: runID, Step: step, Phase: phase})
}

// MessageIDOf is the chat message id of an incoming inbox message.
func MessageIDOf(inboxID string) string { return "m_" + inboxID }
