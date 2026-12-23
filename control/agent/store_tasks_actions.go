package agent

import (
	"context"
	"encoding/json"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ── Background tasks ────────────────────────────────────────────────────────

func fromDBTask(r controldb.AgentTaskRecord) Task {
	return Task{
		Handle:          r.Handle,
		SessionID:       r.SessionID,
		Kind:            r.Kind,
		Title:           r.Title,
		RemoteID:        r.RemoteID,
		Status:          r.Status,
		Result:          r.Result,
		TimeoutMs:       r.TimeoutMs,
		StartedAtMs:     r.StartedAtMs,
		EndedAtMs:       r.EndedAtMs,
		runnerID:        r.RunnerID,
		runnerLease:     r.RunnerLease,
		launchKey:       r.LaunchKey,
		outputOffset:    r.OutputOffset,
		pollUntil:       r.PollUntilMs,
		foreground:      r.Foreground != 0,
		CancelRequested: r.CancelRequested != 0,
		desktopKey:      r.DesktopKey,
		deviceRevision:  r.DeviceRevision,
	}
}

func fromDBAction(r controldb.AgentActionRecord) Action {
	a := Action{
		ActionID:         r.ID,
		SessionID:        r.SessionID,
		RunID:            r.RunID,
		Kind:             r.Kind,
		ToolCallID:       r.ToolCallID,
		ToolName:         r.ToolName,
		Reason:           r.Reason,
		Tainted:          r.Tainted != 0,
		PreconditionHash: r.PreconditionHash,
		Feedback:         r.Feedback,
		Patched:          r.Patched != 0,
		Status:           r.Status,
		CreatedAtMs:      r.CreatedAtMs,
	}
	if r.ArgsJSON != "" {
		a.Arguments = json.RawMessage(r.ArgsJSON)
	}
	if r.PreviewJSON != "" {
		a.Preview = json.RawMessage(r.PreviewJSON)
	}
	return a
}

func (s *Store) CreateTask(ctx context.Context, t Task) (Task, error) {
	if t.Handle == "" {
		t.Handle = newID("task_")
	}
	t.Status = taskRunning
	if t.StartedAtMs == 0 {
		t.StartedAtMs = nowMs()
	}
	rec := controldb.AgentTaskRecord{
		Handle:         t.Handle,
		SessionID:      t.SessionID,
		Kind:           t.Kind,
		Title:          t.Title,
		RemoteID:       t.RemoteID,
		Status:         t.Status,
		TimeoutMs:      t.TimeoutMs,
		StartedAtMs:    t.StartedAtMs,
		RunnerID:       t.runnerID,
		RunnerLease:    t.runnerLease,
		LaunchKey:      t.launchKey,
		PollUntilMs:    t.pollUntil,
		Foreground:     boolInt(t.foreground),
		DesktopKey:     t.desktopKey,
		DeviceRevision: t.deviceRevision,
	}
	err := s.gdb.WithContext(ctx).Create(&rec).Error
	return t, err
}

// Under the employee session lease, block writes while an earlier shell
// still owns this workspace. Read-only operations can proceed.
func (s *Store) workspaceBusy(ctx context.Context, sid, runnerID string) bool {
	var count int64
	err := s.gdb.WithContext(ctx).
		Model(&controldb.AgentTaskRecord{}).
		Where("session_id = ? AND runner_id = ? AND status = ?", sid, runnerID, taskRunning).
		Limit(1).
		Count(&count).Error
	return err != nil || count > 0
}

func toTasks(rows []controldb.AgentTaskRecord) []Task {
	out := make([]Task, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBTask(r))
	}
	return out
}

// ListTasks lists a session's tasks, running first, then the latest finished.
func (s *Store) ListTasks(ctx context.Context, sessionID string, limit int) ([]Task, error) {
	if limit <= 0 {
		limit = 20
	}
	var rows []controldb.AgentTaskRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND foreground = 0", sessionID).
		Order("CASE WHEN status = 'running' THEN 0 ELSE 1 END, started_at_ms DESC").
		Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toTasks(rows), nil
}

func (s *Store) GetTask(ctx context.Context, handle string) (Task, error) {
	var rows []controldb.AgentTaskRecord
	if err := s.gdb.WithContext(ctx).
		Where("handle = ?", handle).
		Limit(1).
		Find(&rows).Error; err != nil {
		return Task{}, err
	}
	if len(rows) == 0 {
		return Task{}, ErrTaskNotFound
	}
	return fromDBTask(rows[0]), nil
}

// RunningTasks lists running tasks of every session.
func (s *Store) RunningTasks(ctx context.Context, limit int) ([]Task, error) {
	var rows []controldb.AgentTaskRecord
	if err := s.gdb.WithContext(ctx).
		Where("status = ?", taskRunning).
		Order("started_at_ms ASC").
		Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toTasks(rows), nil
}

func (s *Store) runningRemoteTasksForUser(ctx context.Context, kind, remoteID, orgID, userID string) ([]Task, error) {
	sub := s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Select("session_id").
		Where("org_id = ? AND user_id = ?", orgID, userID)
	var rows []controldb.AgentTaskRecord
	if err := s.gdb.WithContext(ctx).
		Where("status = ? AND kind = ? AND remote_id = ? AND session_id IN (?)", taskRunning, kind, remoteID, sub).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toTasks(rows), nil
}

// HasRunningTaskOnRunner reports whether the computer has an active foreground
// session (holding a live loop lease) or a running background task.
func (s *Store) HasRunningTaskOnRunner(ctx context.Context, runnerID string) bool {
	var n int64
	err := s.gdb.WithContext(ctx).
		Table("agent_tasks AS t").
		Joins("JOIN agent_sessions a ON a.session_id = t.session_id").
		Where("t.status = ? AND COALESCE(NULLIF(t.runner_id, ''), a.runner_id) = ?", taskRunning, runnerID).
		Count(&n).Error
	if err == nil && n > 0 {
		return true
	}
	var activeSessions int64
	err = s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("runner_id = ? AND loop_owner <> '' AND lease_until_ms >= ?", runnerID, nowMs()).
		Count(&activeSessions).Error
	return err == nil && activeSessions > 0
}

// ── Pending actions ─────────────────────────────────────────────────────────

func (s *Store) CreateAction(ctx context.Context, a Action) (Action, error) {
	if a.ActionID == "" {
		a.ActionID = newID("act_")
	}
	a.Status = statusPending
	a.CreatedAtMs = nowMs()
	rec := controldb.AgentActionRecord{
		ID:               a.ActionID,
		SessionID:        a.SessionID,
		RunID:            a.RunID,
		Kind:             a.Kind,
		ToolCallID:       a.ToolCallID,
		ToolName:         a.ToolName,
		ArgsJSON:         string(a.Arguments),
		Reason:           a.Reason,
		PreviewJSON:      string(a.Preview),
		Tainted:          boolInt(a.Tainted),
		PreconditionHash: a.PreconditionHash,
		Status:           a.Status,
		CreatedAtMs:      a.CreatedAtMs,
	}
	err := s.gdb.WithContext(ctx).Create(&rec).Error
	return a, err
}

func toActions(rows []controldb.AgentActionRecord) []Action {
	out := make([]Action, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBAction(r))
	}
	return out
}

func (s *Store) GetAction(ctx context.Context, id string) (Action, error) {
	var rows []controldb.AgentActionRecord
	if err := s.gdb.WithContext(ctx).
		Where("id = ?", id).
		Limit(1).
		Find(&rows).Error; err != nil {
		return Action{}, err
	}
	if len(rows) == 0 {
		return Action{}, ErrActionNotFound
	}
	return fromDBAction(rows[0]), nil
}

// DecideAction moves a pending action to status; it fails when already decided.
func (s *Store) DecideAction(ctx context.Context, id, status string) error {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentActionRecord{}).
		Where("id = ? AND status = ?", id, statusPending).
		Updates(map[string]any{
			"status":        status,
			"decided_at_ms": nowMs(),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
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
type RememberApproval func(context.Context, *gorm.DB) error

func (s *Store) approve(ctx context.Context, id string, args json.RawMessage, feedback string, remember RememberApproval) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := nowMs()
		updates := map[string]any{
			"status":        statusApproved,
			"feedback":      feedback,
			"decided_at_ms": now,
		}
		if len(args) > 0 {
			updates["args_json"] = string(args)
			updates["patched"] = 1
		}
		res := tx.Model(&controldb.AgentActionRecord{}).
			Where("id = ? AND status = ?", id, statusPending).
			Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrActionDecided
		}
		sub := tx.Model(&controldb.AgentActionRecord{}).
			Select("session_id").
			Where("id = ?", id)
		if err := tx.Model(&controldb.AgentSessionRecord{}).
			Where("session_id = (?)", sub).
			Updates(map[string]any{
				"fail_count":   0,
				"resume_at_ms": now,
			}).Error; err != nil {
			return err
		}
		if remember != nil {
			if err := remember(ctx, tx); err != nil {
				return err
			}
		}
		return nil
	})
}

// MoveAction changes an action's status from one value to another; ok is
// false when it was not in from (another run took it).
func (s *Store) MoveAction(ctx context.Context, id, from, to string) (bool, error) {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentActionRecord{}).
		Where("id = ? AND status = ?", id, from).
		Update("status", to)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ActionsIn lists a session's actions in status, oldest decision first.
func (s *Store) ActionsIn(ctx context.Context, sessionID, status string) ([]Action, error) {
	var rows []controldb.AgentActionRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND status = ?", sessionID, status).
		Order("decided_at_ms ASC, created_at_ms ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toActions(rows), nil
}

// PendingActions lists a session's pending actions.
func (s *Store) PendingActions(ctx context.Context, sessionID string) ([]Action, error) {
	var rows []controldb.AgentActionRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND status = ?", sessionID, statusPending).
		Order("created_at_ms ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toActions(rows), nil
}

// PendingActionsForUser lists every pending action of a user's employees.
func (s *Store) PendingActionsForUser(ctx context.Context, orgID, userID string) ([]Action, error) {
	var rows []controldb.AgentActionRecord
	if err := s.gdb.WithContext(ctx).
		Table("agent_actions AS a").
		Select("a.*").
		Joins("JOIN agent_sessions s ON s.session_id = a.session_id").
		Where("s.org_id = ? AND s.user_id = ? AND a.status = ?", orgID, userID, statusPending).
		Order("a.created_at_ms ASC").
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	return toActions(rows), nil
}

// StaleActions lists pending actions created before cutoff.
func (s *Store) StaleActions(ctx context.Context, cutoffMs int64) ([]Action, error) {
	var rows []controldb.AgentActionRecord
	if err := s.gdb.WithContext(ctx).
		Where("status = ? AND created_at_ms < ?", statusPending, cutoffMs).
		Limit(100).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return toActions(rows), nil
}

// ── Client events ───────────────────────────────────────────────────────────

// transientEvent kinds stream through the bus only.
func transientEvent(kind string) bool { return api.Transient(kind) }

// AppendEvent publishes a client event and persists the non-transient ones.
func (s *Store) AppendEvent(ctx context.Context, sessionID, runID, kind string, payload any) (protocol.SessionEventParams, error) {
	if adv, ok := s.bus.(cluster.SequenceAdvancer); ok {
		var maxSeq int64
		if err := s.gdb.WithContext(ctx).
			Model(&controldb.AgentEventRecord{}).
			Select("COALESCE(MAX(seq), 0)").
			Where("session_id = ?", sessionID).
			Scan(&maxSeq).Error; err == nil && maxSeq > 0 {
			adv.EnsureMinSequence(sessionID, uint64(maxSeq))
		}
	}
	evt, err := s.bus.Publish(ctx, sessionID, runID, kind, payload)
	if err != nil {
		return evt, err
	}
	if !transientEvent(kind) {
		rec := controldb.AgentEventRecord{
			SessionID:   sessionID,
			Seq:         int64(evt.Seq),
			RunID:       runID,
			Kind:        kind,
			PayloadJSON: string(evt.Payload),
			CreatedAtMs: int64(evt.TimestampMs),
		}
		err = s.gdb.WithContext(ctx).
			Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "session_id"}, {Name: "seq"}},
				DoNothing: true,
			}).
			Create(&rec).Error
	}
	return evt, err
}

// TurnStartSeq is the seq of the turn_started event of runID, or 0.
func (s *Store) TurnStartSeq(ctx context.Context, sessionID, runID string) uint64 {
	var seq int64
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AgentEventRecord{}).
		Select("COALESCE(MIN(seq), 0)").
		Where("session_id = ? AND run_id = ? AND kind = ?", sessionID, runID, api.EventTurnStarted).
		Scan(&seq).Error
	return uint64(seq)
}

// ListEventsSince merges persisted events with the bus's recent ones.
func (s *Store) ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	var rows []controldb.AgentEventRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND seq > ?", sessionID, int64(afterSeq)).
		Order("seq ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	bySeq := make(map[uint64]protocol.SessionEventParams, len(rows))
	for _, r := range rows {
		e := protocol.SessionEventParams{
			SessionID:   sessionID,
			TurnID:      r.RunID,
			Seq:         uint64(r.Seq),
			TimestampMs: uint64(r.CreatedAtMs),
			Kind:        r.Kind,
			Payload:     json.RawMessage(r.PayloadJSON),
		}
		bySeq[e.Seq] = e
	}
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
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AgentEventRecord{}).
		Select("COALESCE(MAX(seq), 0)").
		Where("session_id = ?", sessionID).
		Scan(&sqlSeq).Error
	hot, err := s.bus.LatestSequence(ctx, sessionID)
	if err != nil || uint64(sqlSeq) > hot {
		return uint64(sqlSeq), nil
	}
	return hot, nil
}

func (s *Store) SubscribeEvents(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	return s.bus.Subscribe(sessionID)
}
