package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"strconv"
)

// ── Background tasks ────────────────────────────────────────────────────────

func (s *Store) CreateTask(ctx context.Context, t Task) (Task, error) {
	if t.Handle == "" {
		t.Handle = newID("task_")
	}
	t.Status = taskRunning
	if t.StartedAtMs == 0 {
		t.StartedAtMs = nowMs()
	}
	_, err := s.exec(ctx, `INSERT INTO agent_tasks (handle, session_id, kind, title, remote_id, status, timeout_ms, started_at_ms, runner_id, runner_lease, launch_key, poll_until_ms, foreground,desktop_key,device_revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?,?)`,
		t.Handle, t.SessionID, t.Kind, t.Title, t.RemoteID, t.Status, t.TimeoutMs, t.StartedAtMs, t.runnerID, t.runnerLease, t.launchKey, t.pollUntil, boolInt(t.foreground), t.desktopKey, t.deviceRevision)
	return t, err
}

// Under the employee session lease, block writes while an earlier shell
// still owns this workspace. Read-only operations can proceed.
func (s *Store) workspaceBusy(ctx context.Context, sid, runnerID string) bool {
	var busy bool
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT EXISTS(SELECT 1 FROM agent_tasks WHERE session_id=? AND runner_id=? AND status='running')`), sid, runnerID).Scan(&busy)
	return err != nil || busy
}

func (s *Store) queryTasks(ctx context.Context, q string, args ...any) ([]Task, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		var t Task
		if err := rows.Scan(&t.Handle, &t.SessionID, &t.Kind, &t.Title, &t.RemoteID, &t.Status, &t.Result, &t.TimeoutMs, &t.StartedAtMs, &t.EndedAtMs, &t.runnerID, &t.runnerLease, &t.launchKey, &t.outputOffset, &t.pollUntil, &t.foreground, &t.CancelRequested, &t.desktopKey, &t.deviceRevision); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

const taskCols = `handle, session_id, kind, title, remote_id, status, result, timeout_ms, started_at_ms, ended_at_ms, runner_id, runner_lease, launch_key, output_offset, poll_until_ms, foreground, cancel_requested, desktop_key, device_revision`

// ListTasks lists a session's tasks, running first, then the latest finished.
func (s *Store) ListTasks(ctx context.Context, sessionID string, limit int) ([]Task, error) {
	if limit <= 0 {
		limit = 20
	}
	return s.queryTasks(ctx, `SELECT `+taskCols+` FROM agent_tasks WHERE session_id = ? AND foreground = 0 ORDER BY CASE WHEN status = 'running' THEN 0 ELSE 1 END, started_at_ms DESC LIMIT `+strconv.Itoa(limit), sessionID)
}

func (s *Store) GetTask(ctx context.Context, handle string) (Task, error) {
	ts, err := s.queryTasks(ctx, `SELECT `+taskCols+` FROM agent_tasks WHERE handle = ?`, handle)
	if err != nil {
		return Task{}, err
	}
	if len(ts) == 0 {
		return Task{}, ErrTaskNotFound
	}
	return ts[0], nil
}

// RunningTasks lists running tasks of every session.
func (s *Store) RunningTasks(ctx context.Context, limit int) ([]Task, error) {
	return s.queryTasks(ctx, `SELECT `+taskCols+` FROM agent_tasks WHERE status = ? ORDER BY started_at_ms ASC LIMIT `+strconv.Itoa(limit), taskRunning)
}

// HasRunningTaskOnRunner reports whether a session on the computer has a running
// background task (the computer must stay awake).
func (s *Store) HasRunningTaskOnRunner(ctx context.Context, runnerID string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_tasks t JOIN agent_sessions a ON a.session_id = t.session_id
		WHERE t.status = ? AND COALESCE(NULLIF(t.runner_id, ''), a.runner_id) = ?`), taskRunning, runnerID).Scan(&n)
	return err == nil && n > 0
}

// ── Pending actions ─────────────────────────────────────────────────────────

func (s *Store) CreateAction(ctx context.Context, a Action) (Action, error) {
	if a.ActionID == "" {
		a.ActionID = newID("act_")
	}
	a.Status = statusPending
	a.CreatedAtMs = nowMs()
	_, err := s.exec(ctx, `INSERT INTO agent_actions (id, session_id, run_id, kind, tool_call_id, tool_name, args_json, reason, preview_json, tainted, precondition_hash, status, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ActionID, a.SessionID, a.RunID, a.Kind, a.ToolCallID, a.ToolName, string(a.Arguments), a.Reason, string(a.Preview), boolInt(a.Tainted), a.PreconditionHash, a.Status, a.CreatedAtMs)
	return a, err
}

const actionCols = `id, session_id, run_id, kind, tool_call_id, tool_name, args_json, reason, preview_json, tainted, precondition_hash, feedback, patched, status, created_at_ms`

func (s *Store) queryActions(ctx context.Context, q string, args ...any) ([]Action, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Action
	for rows.Next() {
		var a Action
		var args, preview string
		var tainted, patched int
		if err := rows.Scan(&a.ActionID, &a.SessionID, &a.RunID, &a.Kind, &a.ToolCallID, &a.ToolName, &args, &a.Reason, &preview, &tainted, &a.PreconditionHash, &a.Feedback, &patched, &a.Status, &a.CreatedAtMs); err != nil {
			return nil, err
		}
		if args != "" {
			a.Arguments = json.RawMessage(args)
		}
		if preview != "" {
			a.Preview = json.RawMessage(preview)
		}
		a.Tainted, a.Patched = tainted != 0, patched != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAction(ctx context.Context, id string) (Action, error) {
	as, err := s.queryActions(ctx, `SELECT `+actionCols+` FROM agent_actions WHERE id = ?`, id)
	if err != nil {
		return Action{}, err
	}
	if len(as) == 0 {
		return Action{}, ErrActionNotFound
	}
	return as[0], nil
}

// DecideAction moves a pending action to status; it fails when already decided.
func (s *Store) DecideAction(ctx context.Context, id, status string) error {
	res, err := s.exec(ctx, `UPDATE agent_actions SET status = ?, decided_at_ms = ? WHERE id = ? AND status = ?`, status, nowMs(), id, statusPending)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrActionDecided
	}
	return nil
}

// ApproveAction moves a pending action to approved, to be run by the
// session's loop. args (an edit by the user) replace the frozen arguments
// when non-empty; feedback is the user's note for the employee.
func (s *Store) ApproveAction(ctx context.Context, id string, args json.RawMessage, feedback string) error {
	return s.approve(ctx, id, args, feedback, nil)
}

// RememberApproval commits a standing permission with the pending-action CAS.
type RememberApproval func(context.Context, *sql.Tx) error

func (s *Store) approve(ctx context.Context, id string, args json.RawMessage, feedback string, remember RememberApproval) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := `UPDATE agent_actions SET status = ?, feedback = ?, decided_at_ms = ?`
	params := []any{statusApproved, feedback, nowMs()}
	if len(args) > 0 {
		q += `, args_json = ?, patched = 1`
		params = append(params, string(args))
	}
	res, err := tx.ExecContext(ctx, s.rebind(q+` WHERE id = ? AND status = ?`), append(params, id, statusPending)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrActionDecided
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE agent_sessions SET fail_count=0,resume_at_ms=? WHERE session_id=(SELECT session_id FROM agent_actions WHERE id=?)`), nowMs(), id); err != nil {
		return err
	}
	if remember != nil {
		if err := remember(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MoveAction changes an action's status from one value to another; ok is
// false when it was not in from (another run took it).
func (s *Store) MoveAction(ctx context.Context, id, from, to string) (bool, error) {
	res, err := s.exec(ctx, `UPDATE agent_actions SET status = ? WHERE id = ? AND status = ?`, to, id, from)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ActionsIn lists a session's actions in status, oldest decision first.
func (s *Store) ActionsIn(ctx context.Context, sessionID, status string) ([]Action, error) {
	return s.queryActions(ctx, `SELECT `+actionCols+` FROM agent_actions WHERE session_id = ? AND status = ? ORDER BY decided_at_ms ASC, created_at_ms ASC`, sessionID, status)
}

// PendingActions lists a session's pending actions.
func (s *Store) PendingActions(ctx context.Context, sessionID string) ([]Action, error) {
	return s.queryActions(ctx, `SELECT `+actionCols+` FROM agent_actions WHERE session_id = ? AND status = ? ORDER BY created_at_ms ASC`, sessionID, statusPending)
}

// PendingActionsForUser lists every pending action of a user's employees.
func (s *Store) PendingActionsForUser(ctx context.Context, orgID, userID string) ([]Action, error) {
	return s.queryActions(ctx, `SELECT a.id, a.session_id, a.run_id, a.kind, a.tool_call_id, a.tool_name, a.args_json, a.reason, a.preview_json, a.tainted, a.precondition_hash, a.feedback, a.patched, a.status, a.created_at_ms
		FROM agent_actions a JOIN agent_sessions s ON s.session_id = a.session_id
		WHERE s.org_id = ? AND s.user_id = ? AND a.status = ? ORDER BY a.created_at_ms ASC`, orgID, userID, statusPending)
}

// StaleActions lists pending actions created before cutoff.
func (s *Store) StaleActions(ctx context.Context, cutoffMs int64) ([]Action, error) {
	return s.queryActions(ctx, `SELECT `+actionCols+` FROM agent_actions WHERE status = ? AND created_at_ms < ? LIMIT 100`, statusPending, cutoffMs)
}

// ── Client events ───────────────────────────────────────────────────────────

// transientEvent kinds stream through the bus only.
func transientEvent(kind string) bool { return api.Transient(kind) }

// AppendEvent publishes a client event and persists the non-transient ones.
func (s *Store) AppendEvent(ctx context.Context, sessionID, runID, kind string, payload any) (protocol.SessionEventParams, error) {
	if adv, ok := s.bus.(cluster.SequenceAdvancer); ok {
		var maxSeq uint64
		if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM agent_events WHERE session_id = ?`), sessionID).Scan(&maxSeq); err == nil && maxSeq > 0 {
			adv.EnsureMinSequence(sessionID, maxSeq)
		}
	}
	evt, err := s.bus.Publish(ctx, sessionID, runID, kind, payload)
	if err != nil {
		return evt, err
	}
	if !transientEvent(kind) {
		_, err = s.exec(ctx, `INSERT INTO agent_events (session_id, seq, run_id, kind, payload_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (session_id, seq) DO NOTHING`,
			sessionID, int64(evt.Seq), runID, kind, string(evt.Payload), int64(evt.TimestampMs))
	}
	return evt, err
}

// TurnStartSeq is the seq of the turn_started event of runID, or 0.
func (s *Store) TurnStartSeq(ctx context.Context, sessionID, runID string) uint64 {
	var seq int64
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MIN(seq), 0) FROM agent_events WHERE session_id = ? AND run_id = ? AND kind = ?`),
		sessionID, runID, api.EventTurnStarted).Scan(&seq)
	return uint64(seq)
}

// ListEventsSince merges persisted events with the bus's recent ones.
func (s *Store) ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT run_id, seq, created_at_ms, kind, payload_json FROM agent_events WHERE session_id = ? AND seq > ? ORDER BY seq ASC`), sessionID, int64(afterSeq))
	if err != nil {
		return nil, err
	}
	bySeq := map[uint64]protocol.SessionEventParams{}
	for rows.Next() {
		var e protocol.SessionEventParams
		var payload string
		var seq, ts int64
		if err := rows.Scan(&e.TurnID, &seq, &ts, &e.Kind, &payload); err != nil {
			rows.Close()
			return nil, err
		}
		e.SessionID, e.Seq, e.TimestampMs, e.Payload = sessionID, uint64(seq), uint64(ts), json.RawMessage(payload)
		bySeq[e.Seq] = e
	}
	rows.Close()
	if hot, err := s.bus.ReplaySince(ctx, sessionID, afterSeq); err == nil {
		for _, e := range hot {
			bySeq[e.Seq] = e
		}
	}
	out := make([]protocol.SessionEventParams, 0, len(bySeq))
	for _, e := range bySeq {
		out = append(out, e)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].Seq > out[j].Seq; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out, nil
}

func (s *Store) LatestEventSeq(ctx context.Context, sessionID string) (uint64, error) {
	var sqlSeq int64
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM agent_events WHERE session_id = ?`), sessionID).Scan(&sqlSeq)
	hot, err := s.bus.LatestSequence(ctx, sessionID)
	if err != nil || uint64(sqlSeq) > hot {
		return uint64(sqlSeq), nil
	}
	return hot, nil
}

func (s *Store) SubscribeEvents(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	return s.bus.Subscribe(sessionID)
}
