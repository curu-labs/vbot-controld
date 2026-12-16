package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/telemetry"
	"gorm.io/gorm"
)

// ── Inbox ───────────────────────────────────────────────────────────────────

func fromDBInboxItem(r controldb.AgentInboxRecord) InboxItem {
	it := InboxItem{
		ID:          r.ID,
		SessionID:   r.SessionID,
		Kind:        r.Kind,
		Sender:      r.Sender,
		SenderName:  r.SenderName,
		Text:        r.Text,
		DeliverAtMs: r.DeliverAtMs,
		DedupeKey:   r.DedupeKey,
		Status:      r.Status,
		CreatedAtMs: r.CreatedAtMs,
		Depth:       r.Depth,
		Taint:       r.Taint != 0,
		Traceparent: r.Traceparent,
	}
	if r.DataJSON != "" {
		it.Data = json.RawMessage(r.DataJSON)
	}
	return it
}

// Enqueue adds an inbox item. A duplicate dedupe key returns ok=false.
func (s *Store) Enqueue(ctx context.Context, it InboxItem) (InboxItem, bool, error) {
	if it.ID == "" {
		it.ID = newID("in_")
	}
	now := nowMs()
	if it.CreatedAtMs == 0 {
		it.CreatedAtMs = now
	}
	if it.DeliverAtMs == 0 {
		it.DeliverAtMs = now
	}
	it.Status = statusPending
	if it.Traceparent == "" {
		it.Traceparent = telemetry.ExtractTraceparent(ctx)
	}
	if it.DedupeKey != "" {
		var n int64
		if err := s.gdb.WithContext(ctx).
			Model(&controldb.AgentInboxRecord{}).
			Where("dedupe_key = ?", it.DedupeKey).
			Count(&n).Error; err == nil && n > 0 {
			return it, false, nil
		}
	}
	rec := controldb.AgentInboxRecord{
		ID:          it.ID,
		SessionID:   it.SessionID,
		Kind:        it.Kind,
		Sender:      it.Sender,
		SenderName:  it.SenderName,
		Text:        it.Text,
		DataJSON:    string(it.Data),
		Depth:       it.Depth,
		Taint:       boolInt(it.Taint),
		DeliverAtMs: it.DeliverAtMs,
		DedupeKey:   it.DedupeKey,
		Status:      it.Status,
		Traceparent: it.Traceparent,
		CreatedAtMs: it.CreatedAtMs,
	}
	err := s.gdb.WithContext(ctx).Create(&rec).Error
	if err != nil && it.DedupeKey != "" && strings.Contains(strings.ToLower(err.Error()), "unique") {
		return it, false, nil
	}
	return it, err == nil, err
}

// The inbox is consumed in two phases: ClaimDue marks due items processing for
// a run, and CommitInbox writes them into the stream and marks them consumed
// in one transaction. Items a dead run claimed but never committed go back to
// pending (ReleaseClaims), so a message is neither lost nor streamed twice.

// ClaimDue marks the session's due items processing for runID and returns
// them oldest first.
func (s *Store) ClaimDue(ctx context.Context, sessionID, runID string, at int64) ([]InboxItem, error) {
	var rows []controldb.AgentInboxRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND status = ? AND deliver_at_ms <= ?", sessionID, statusPending, at).
		Order("deliver_at_ms ASC, created_at_ms ASC").
		Limit(50).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]InboxItem, 0, len(rows))
	for _, r := range rows {
		res := s.gdb.WithContext(ctx).
			Model(&controldb.AgentInboxRecord{}).
			Where("id = ? AND status = ?", r.ID, statusPending).
			Updates(map[string]any{
				"status":         statusProcessing,
				"claimed_run_id": runID,
			})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 1 {
			it := fromDBInboxItem(r)
			it.Status = statusProcessing
			out = append(out, it)
		}
	}
	return out, nil
}

// CommitInbox appends e (the claimed items rendered as one entry) to the
// stream, marks the items runID claimed consumed, and flags the session to
// resume until the run ends, all in one transaction.
func (s *Store) CommitInbox(ctx context.Context, runID string, ids []string, e Entry) (Entry, error) {
	var out Entry
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		if out, err = s.appendEntry(ctx, tx, e); err != nil {
			return err
		}
		now := nowMs()
		for _, id := range ids {
			res := tx.Model(&controldb.AgentInboxRecord{}).
				Where("id = ? AND status = ? AND claimed_run_id = ?", id, statusProcessing, runID).
				Updates(map[string]any{
					"status":         statusConsumed,
					"consumed_at_ms": now,
				})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected != 1 {
				return fmt.Errorf("inbox item %s is no longer claimed by run %s", id, runID)
			}
		}
		return tx.Model(&controldb.AgentSessionRecord{}).
			Where("session_id = ? AND resume_at_ms = 0", out.SessionID).
			Update("resume_at_ms", now).Error
	})
	if err != nil {
		return e, err
	}
	return out, nil
}

// ReleaseClaims returns items claimed by a run that never committed them to
// pending. Call it holding the session's lease, before claiming.
func (s *Store) ReleaseClaims(ctx context.Context, sessionID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentInboxRecord{}).
		Where("session_id = ? AND status = ?", sessionID, statusProcessing).
		Updates(map[string]any{
			"status":         statusPending,
			"claimed_run_id": "",
		}).Error
}

// FindByDedupe returns the inbox item holding a dedupe key.
func (s *Store) FindByDedupe(ctx context.Context, key string) (InboxItem, bool, error) {
	var rows []controldb.AgentInboxRecord
	if err := s.gdb.WithContext(ctx).
		Where("dedupe_key = ?", key).
		Limit(1).
		Find(&rows).Error; err != nil || len(rows) == 0 {
		return InboxItem{}, false, err
	}
	return fromDBInboxItem(rows[0]), true, nil
}

// Runnable reports whether the session should run now: a resume is due, or
// it has due inbox items and is not backing off after a failure.
func (s *Store) Runnable(ctx context.Context, sessionID string, at int64) bool {
	var n int64
	_ = s.gdb.WithContext(ctx).
		Table("agent_sessions AS a").
		Where(`a.session_id = ? AND (
			(a.resume_at_ms > 0 AND a.resume_at_ms <= ?)
			OR ((a.fail_count = 0 OR (a.resume_at_ms > 0 AND a.resume_at_ms <= ?)) AND EXISTS (
				SELECT 1 FROM agent_inbox i WHERE i.session_id = a.session_id AND i.status IN (?, ?) AND i.deliver_at_ms <= ?)))`,
			sessionID, at, at, statusPending, statusProcessing, at).
		Count(&n).Error
	return n > 0
}

// PendingInbox lists a session's undelivered items (queued messages and reminders).
func (s *Store) PendingInbox(ctx context.Context, sessionID string) ([]InboxItem, error) {
	var rows []controldb.AgentInboxRecord
	if err := s.gdb.WithContext(ctx).
		Where("session_id = ? AND status = ?", sessionID, statusPending).
		Order("deliver_at_ms ASC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]InboxItem, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBInboxItem(r))
	}
	return out, nil
}

// CancelInbox cancels pending items; empty ids cancels the session's pending
// user messages. It returns the cancelled ids.
func (s *Store) CancelInbox(ctx context.Context, sessionID string, ids []string) ([]string, error) {
	pending, err := s.PendingInbox(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []string
	for _, it := range pending {
		if len(ids) == 0 && it.Sender != SenderUser || len(ids) > 0 && !want[it.ID] {
			continue
		}
		res := s.gdb.WithContext(ctx).
			Model(&controldb.AgentInboxRecord{}).
			Where("id = ? AND status = ?", it.ID, statusPending).
			Update("status", statusCancelled)
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected == 1 {
			out = append(out, it.ID)
		}
	}
	return out, nil
}

// UpdateInboxText edits a still-pending item.
func (s *Store) UpdateInboxText(ctx context.Context, sessionID, id, text string) (bool, error) {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentInboxRecord{}).
		Where("id = ? AND session_id = ? AND status = ?", id, sessionID, statusPending).
		Update("text", text)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// DueSessions lists sessions with no live loop that should run: a resume is
// due (unprocessed input in the stream, or a retry after a failure), or due
// inbox items wait and the session is not backing off.
func (s *Store) DueSessions(ctx context.Context, at int64, limit int) ([]string, error) {
	var out []string
	err := s.gdb.WithContext(ctx).
		Raw(`SELECT i.session_id FROM agent_inbox i JOIN agent_sessions a ON a.session_id = i.session_id
			WHERE i.status IN (?, ?) AND i.deliver_at_ms <= ? AND (a.loop_owner = '' OR a.lease_until_ms < ?) AND (a.fail_count = 0 OR (a.resume_at_ms > 0 AND a.resume_at_ms <= ?))
			UNION
			SELECT a.session_id FROM agent_sessions a
			WHERE a.resume_at_ms > 0 AND a.resume_at_ms <= ? AND (a.loop_owner = '' OR a.lease_until_ms < ?)
			LIMIT ?`, statusPending, statusProcessing, at, at, at, at, at, limit).
		Scan(&out).Error
	return out, err
}

// CountFuture counts pending items scheduled after now (reminders).
func (s *Store) CountFuture(ctx context.Context, sessionID string, at int64) int {
	var n int64
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AgentInboxRecord{}).
		Where("session_id = ? AND status = ? AND deliver_at_ms > ?", sessionID, statusPending, at).
		Count(&n).Error
	return int(n)
}
