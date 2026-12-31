package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// finishAndNotify commits the terminal transition and the employee's input
// together. Event subscribers may reconnect and read the committed task.
func (s *Store) finishAndNotify(ctx context.Context, t Task, status, result string, taint bool) (bool, error) {
	won := false
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := nowMs()
		q := tx.Model(&controldb.AgentTaskRecord{}).
			Where("handle = ? AND session_id = ? AND status = ?", t.Handle, t.SessionID, taskRunning)
		if t.pollUntil != 0 {
			q = q.Where("poll_until_ms = ?", t.pollUntil)
		}
		res := q.Updates(map[string]any{
			"status":           status,
			"result":           result,
			"ended_at_ms":      now,
			"foreground":       0,
			"cancel_requested": 0,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return nil
		}
		body := fmt.Sprintf("后台任务 %s（%s）%s。\n%s", t.Handle, t.Title, taskLabel(status), result)
		inbox := controldb.AgentInboxRecord{
			ID:          newID("in_"),
			SessionID:   t.SessionID,
			Kind:        KindTaskDone,
			Sender:      senderSystem,
			Text:        body,
			Taint:       boolInt(taint),
			DeliverAtMs: now,
			DedupeKey:   "task:" + t.Handle,
			Status:      statusPending,
			CreatedAtMs: now,
		}
		if err := tx.Create(&inbox).Error; err != nil {
			return err
		}
		won = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return won, nil
}

// reportGate rolls back the progress update if the corresponding notification
// cannot be persisted. Re-observing the same gate only releases the lease.
func (s *Store) reportGate(ctx context.Context, t Task, gateID string) (bool, error) {
	added := false
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := nowMs()
		res := tx.Model(&controldb.AgentTaskRecord{}).
			Where("handle = ? AND status = ? AND poll_until_ms = ?", t.Handle, taskRunning, t.pollUntil).
			Updates(map[string]any{
				"result":        t.Result,
				"poll_until_ms": now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return nil
		}
		inbox := controldb.AgentInboxRecord{
			ID:          newID("in_"),
			SessionID:   t.SessionID,
			Kind:        KindSystem,
			Sender:      senderSystem,
			Text:        t.Result,
			Taint:       1,
			DeliverAtMs: now,
			DedupeKey:   "gate:" + t.Handle + ":" + gateID,
			Status:      statusPending,
			CreatedAtMs: now,
		}
		ins := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "dedupe_key"}},
			TargetWhere: clause.Where{Exprs: []clause.Expression{
				clause.Expr{SQL: "dedupe_key <> ''"},
			}},
			DoNothing: true,
		}).Create(&inbox)
		if ins.Error != nil {
			return ins.Error
		}
		added = ins.RowsAffected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return added, nil
}

func (s *Store) dueTasks(ctx context.Context, now int64) ([]Task, error) {
	var rows []controldb.AgentTaskRecord
	if err := s.gdb.WithContext(ctx).
		Where("status = ? AND poll_until_ms <= ? AND next_poll_ms <= ?", taskRunning, now, now).
		Order("poll_until_ms ASC, started_at_ms ASC").
		Limit(200).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toTasks(rows), nil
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
	if candidate.Kind == api.TaskRemote || candidate.Kind == api.TaskVCoder {
		next = now + (15 * time.Second).Milliseconds()
	}
	q := s.gdb.WithContext(ctx).
		Model(&controldb.AgentTaskRecord{}).
		Where("handle = ? AND status = ? AND poll_until_ms <= ? AND poll_until_ms = ?",
			candidate.Handle, taskRunning, now, candidate.pollUntil)
	if trigger == scheduledPoll {
		q = q.Where("next_poll_ms <= ?", now)
	}
	res := q.Updates(map[string]any{
		"poll_until_ms": until,
		"next_poll_ms":  next,
		"foreground":    0,
	})
	if res.Error != nil || res.RowsAffected != 1 {
		return Task{}, false
	}
	t, err := s.GetTask(ctx, candidate.Handle)
	return t, err == nil && t.Status == taskRunning && t.pollUntil == until
}

func (s *Store) saveProgress(ctx context.Context, t Task, next int64) error {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentTaskRecord{}).
		Where("handle = ? AND status = ? AND poll_until_ms = ?", t.Handle, taskRunning, t.pollUntil).
		Updates(map[string]any{
			"remote_id":     t.RemoteID,
			"runner_lease":  t.runnerLease,
			"output_offset": t.outputOffset,
			"result":        t.Result,
			"poll_until_ms": next,
			"foreground":    boolInt(t.foreground),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("lost task lease %s", t.Handle)
	}
	return nil
}

func (s *Store) discardForeground(ctx context.Context, t Task) error {
	res := s.gdb.WithContext(ctx).
		Where("handle = ? AND foreground = 1 AND poll_until_ms = ?", t.Handle, t.pollUntil).
		Delete(&controldb.AgentTaskRecord{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("lost foreground task %s", t.Handle)
	}
	return nil
}

func (s *Store) requestStop(ctx context.Context, t Task) bool {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentTaskRecord{}).
		Where("handle = ? AND session_id = ? AND status = ?", t.Handle, t.SessionID, taskRunning).
		Updates(map[string]any{
			"cancel_requested": 1,
			"next_poll_ms":     0,
		})
	return res.Error == nil && res.RowsAffected == 1
}
