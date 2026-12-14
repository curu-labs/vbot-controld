package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ── Inbox ───────────────────────────────────────────────────────────────────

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
	if it.DedupeKey != "" {
		var n int
		if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_inbox WHERE dedupe_key = ?`), it.DedupeKey).Scan(&n); err == nil && n > 0 {
			return it, false, nil
		}
	}
	_, err := s.exec(ctx, `INSERT INTO agent_inbox (id, session_id, kind, sender, sender_name, text, data_json, depth, taint, deliver_at_ms, dedupe_key, status, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		it.ID, it.SessionID, it.Kind, it.Sender, it.SenderName, it.Text, string(it.Data), it.Depth, boolInt(it.Taint), it.DeliverAtMs, it.DedupeKey, it.Status, it.CreatedAtMs)
	if err != nil && it.DedupeKey != "" && strings.Contains(strings.ToLower(err.Error()), "unique") {
		return it, false, nil
	}
	return it, err == nil, err
}

const inboxCols = `id, session_id, kind, sender, sender_name, text, data_json, depth, taint, deliver_at_ms, dedupe_key, status, created_at_ms`

func (s *Store) queryInbox(ctx context.Context, q string, args ...any) ([]InboxItem, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InboxItem
	for rows.Next() {
		var it InboxItem
		var data string
		var taint int
		if err := rows.Scan(&it.ID, &it.SessionID, &it.Kind, &it.Sender, &it.SenderName, &it.Text, &data, &it.Depth, &taint, &it.DeliverAtMs, &it.DedupeKey, &it.Status, &it.CreatedAtMs); err != nil {
			return nil, err
		}
		if data != "" {
			it.Data = json.RawMessage(data)
		}
		it.Taint = taint != 0
		out = append(out, it)
	}
	return out, rows.Err()
}

// The inbox is consumed in two phases: ClaimDue marks due items processing for
// a run, and CommitInbox writes them into the stream and marks them consumed
// in one transaction. Items a dead run claimed but never committed go back to
// pending (ReleaseClaims), so a message is neither lost nor streamed twice.

// ClaimDue marks the session's due items processing for runID and returns
// them oldest first.
func (s *Store) ClaimDue(ctx context.Context, sessionID, runID string, at int64) ([]InboxItem, error) {
	items, err := s.queryInbox(ctx, `SELECT `+inboxCols+` FROM agent_inbox WHERE session_id = ? AND status = ? AND deliver_at_ms <= ? ORDER BY deliver_at_ms ASC, created_at_ms ASC LIMIT 50`, sessionID, statusPending, at)
	if err != nil {
		return nil, err
	}
	out := items[:0]
	for _, it := range items {
		res, err := s.exec(ctx, `UPDATE agent_inbox SET status = ?, claimed_run_id = ? WHERE id = ? AND status = ?`, statusProcessing, runID, it.ID, statusPending)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return e, err
	}
	defer tx.Rollback()
	if e, err = s.appendEntry(ctx, tx, e); err != nil {
		return e, err
	}
	now := nowMs()
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, s.rebind(`UPDATE agent_inbox SET status = ?, consumed_at_ms = ? WHERE id = ? AND status = ? AND claimed_run_id = ?`),
			statusConsumed, now, id, statusProcessing, runID)
		if err != nil {
			return e, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return e, fmt.Errorf("inbox item %s is no longer claimed by run %s", id, runID)
		}
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE agent_sessions SET resume_at_ms = ? WHERE session_id = ? AND resume_at_ms = 0`), now, e.SessionID); err != nil {
		return e, err
	}
	return e, tx.Commit()
}

// ReleaseClaims returns items claimed by a run that never committed them to
// pending. Call it holding the session's lease, before claiming.
func (s *Store) ReleaseClaims(ctx context.Context, sessionID string) error {
	_, err := s.exec(ctx, `UPDATE agent_inbox SET status = ?, claimed_run_id = '' WHERE session_id = ? AND status = ?`, statusPending, sessionID, statusProcessing)
	return err
}

// FindByDedupe returns the inbox item holding a dedupe key.
func (s *Store) FindByDedupe(ctx context.Context, key string) (InboxItem, bool, error) {
	items, err := s.queryInbox(ctx, `SELECT `+inboxCols+` FROM agent_inbox WHERE dedupe_key = ? LIMIT 1`, key)
	if err != nil || len(items) == 0 {
		return InboxItem{}, false, err
	}
	return items[0], true, nil
}

// Runnable reports whether the session should run now: a resume is due, or
// it has due inbox items and is not backing off after a failure.
func (s *Store) Runnable(ctx context.Context, sessionID string, at int64) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_sessions a WHERE a.session_id = ? AND (
		(a.resume_at_ms > 0 AND a.resume_at_ms <= ?)
		OR ((a.fail_count = 0 OR (a.resume_at_ms > 0 AND a.resume_at_ms <= ?)) AND EXISTS (
			SELECT 1 FROM agent_inbox i WHERE i.session_id = a.session_id AND i.status IN (?, ?) AND i.deliver_at_ms <= ?)))`),
		sessionID, at, at, statusPending, statusProcessing, at).Scan(&n)
	return n > 0
}

// PendingInbox lists a session's undelivered items (queued messages and reminders).
func (s *Store) PendingInbox(ctx context.Context, sessionID string) ([]InboxItem, error) {
	return s.queryInbox(ctx, `SELECT `+inboxCols+` FROM agent_inbox WHERE session_id = ? AND status = ? ORDER BY deliver_at_ms ASC`, sessionID, statusPending)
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
		res, err := s.exec(ctx, `UPDATE agent_inbox SET status = ? WHERE id = ? AND status = ?`, statusCancelled, it.ID, statusPending)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out = append(out, it.ID)
		}
	}
	return out, nil
}

// UpdateInboxText edits a still-pending item.
func (s *Store) UpdateInboxText(ctx context.Context, sessionID, id, text string) (bool, error) {
	res, err := s.exec(ctx, `UPDATE agent_inbox SET text = ? WHERE id = ? AND session_id = ? AND status = ?`, text, id, sessionID, statusPending)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DueSessions lists sessions with no live loop that should run: a resume is
// due (unprocessed input in the stream, or a retry after a failure), or due
// inbox items wait and the session is not backing off.
func (s *Store) DueSessions(ctx context.Context, at int64, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT i.session_id FROM agent_inbox i JOIN agent_sessions a ON a.session_id = i.session_id
		WHERE i.status IN (?, ?) AND i.deliver_at_ms <= ? AND (a.loop_owner = '' OR a.lease_until_ms < ?) AND (a.fail_count = 0 OR (a.resume_at_ms > 0 AND a.resume_at_ms <= ?))
		UNION
		SELECT a.session_id FROM agent_sessions a
		WHERE a.resume_at_ms > 0 AND a.resume_at_ms <= ? AND (a.loop_owner = '' OR a.lease_until_ms < ?)
		LIMIT `+strconv.Itoa(limit)), statusPending, statusProcessing, at, at, at, at, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CountFuture counts pending items scheduled after now (reminders).
func (s *Store) CountFuture(ctx context.Context, sessionID string, at int64) int {
	var n int
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_inbox WHERE session_id = ? AND status = ? AND deliver_at_ms > ?`), sessionID, statusPending, at).Scan(&n)
	return n
}
