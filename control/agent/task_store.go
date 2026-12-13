package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
)

// finishAndNotify commits the terminal transition and the employee's input
// together. Event subscribers may reconnect and read the committed task.
func (s *Store) finishAndNotify(ctx context.Context, t Task, status, result string, taint bool) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := nowMs()
	q := `UPDATE agent_tasks SET status=?,result=?,ended_at_ms=?,foreground=0,cancel_requested=0
 WHERE handle=? AND session_id=? AND status='running'`
	args := []any{status, result, now, t.Handle, t.SessionID}
	if t.pollUntil != 0 {
		q += " AND poll_until_ms=?"
		args = append(args, t.pollUntil)
	}
	res, err := tx.ExecContext(ctx, s.rebind(q), args...)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	body := fmt.Sprintf("后台任务 %s（%s）%s。\n%s", t.Handle, t.Title, taskLabel(status), result)
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO agent_inbox
 (id,session_id,kind,sender,text,taint,deliver_at_ms,dedupe_key,status,created_at_ms)
 VALUES(?,?,?,?,?,?,?,?,?,?)`), newID("in_"), t.SessionID, KindTaskDone, senderSystem, body, boolInt(taint), now, "task:"+t.Handle, statusPending, now)
	if err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// reportGate rolls back the progress update if the corresponding notification
// cannot be persisted. Re-observing the same gate only releases the lease.
func (s *Store) reportGate(ctx context.Context, t Task, gateID string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := nowMs()
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE agent_tasks SET result=?,poll_until_ms=? WHERE handle=? AND status='running' AND poll_until_ms=?`), t.Result, now, t.Handle, t.pollUntil)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	res, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO agent_inbox
 (id,session_id,kind,sender,text,taint,deliver_at_ms,dedupe_key,status,created_at_ms)
 VALUES(?,?,?,?,?,1,?,?,?,?) ON CONFLICT (dedupe_key) WHERE dedupe_key <> '' DO NOTHING`), newID("in_"), t.SessionID, KindSystem, senderSystem, t.Result, now, "gate:"+t.Handle+":"+gateID, statusPending, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

func (s *Store) dueTasks(ctx context.Context, now int64) ([]Task, error) {
	return s.queryTasks(ctx, `SELECT `+taskCols+` FROM agent_tasks WHERE status='running' AND poll_until_ms<=? AND next_poll_ms<=? ORDER BY poll_until_ms, started_at_ms LIMIT 200`, now, now)
}

type pollTrigger int

const (
	scheduledPoll pollTrigger = iota
	immediatePoll
)

// The acquired deadline is also a fencing token. Refetch after the CAS so
// another pod's output cursor and cancellation request cannot be lost.
func (s *Store) claimTask(ctx context.Context, candidate Task, now int64, trigger pollTrigger) (Task, bool) {
	until := now + (20 * time.Second).Milliseconds()
	// Reserve the next scheduled read in the same CAS. Signed callbacks and
	// explicit stops bypass the interval but never an active owner's lease.
	var next int64
	if candidate.Kind == api.TaskVCoder {
		next = now + (15 * time.Second).Milliseconds()
	}
	q := `UPDATE agent_tasks SET poll_until_ms=?,next_poll_ms=?,foreground=0 WHERE handle=? AND status='running' AND poll_until_ms<=? AND poll_until_ms=?`
	args := []any{until, next, candidate.Handle, now, candidate.pollUntil}
	if trigger == scheduledPoll {
		q += " AND next_poll_ms<=?"
		args = append(args, now)
	}
	res, err := s.exec(ctx, q, args...)
	if err != nil {
		return Task{}, false
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Task{}, false
	}
	t, err := s.GetTask(ctx, candidate.Handle)
	return t, err == nil && t.Status == taskRunning && t.pollUntil == until
}

func (s *Store) saveProgress(ctx context.Context, t Task, next int64) error {
	res, err := s.exec(ctx, `UPDATE agent_tasks SET remote_id=?,runner_lease=?,output_offset=?,result=?,poll_until_ms=?,foreground=?
 WHERE handle=? AND status='running' AND poll_until_ms=?`, t.RemoteID, t.runnerLease, t.outputOffset, t.Result, next, boolInt(t.foreground), t.Handle, t.pollUntil)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("lost task lease %s", t.Handle)
	}
	return nil
}

func (s *Store) discardForeground(ctx context.Context, t Task) error {
	res, err := s.exec(ctx, `DELETE FROM agent_tasks WHERE handle=? AND foreground=1 AND poll_until_ms=?`, t.Handle, t.pollUntil)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("lost foreground task %s", t.Handle)
	}
	return nil
}

func (s *Store) requestStop(ctx context.Context, t Task) bool {
	res, err := s.exec(ctx, `UPDATE agent_tasks SET cancel_requested=1,next_poll_ms=0 WHERE handle=? AND session_id=? AND status='running'`, t.Handle, t.SessionID)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}
