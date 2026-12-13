package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/google/uuid"
)

// Store persists the runtime: sessions, the model stream, chat messages,
// client events, the inbox, background tasks and pending actions.
type Store struct {
	db       *sql.DB
	postgres bool
	bus      cluster.EventBus
}

// NewStore creates the runtime tables. bus carries client events across pods;
// nil uses an in-memory bus.
func NewStore(db *sql.DB, postgres bool, bus cluster.EventBus) (*Store, error) {
	if bus == nil {
		bus = cluster.NewMemoryEventBus(0)
	}
	s := &Store{db: db, postgres: postgres, bus: bus}
	if err := migrations.Apply(db, postgres); err != nil {
		return nil, err
	}
	return s, nil
}

// DB exposes the underlying connection for business stores sharing it.
func (s *Store) DB() (*sql.DB, bool) { return s.db, s.postgres }

func (s *Store) rebind(q string) string {
	if !s.postgres {
		return q
	}
	var b strings.Builder
	n := 1
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			n++
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, s.rebind(q), args...)
}

func nowMs() int64 { return time.Now().UnixMilli() }

func newID(prefix string) string { return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")[:20] }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ── Sessions ────────────────────────────────────────────────────────────────

const sessionCols = `session_id, org_id, user_id, bot_id, runner_id, status, active_run_id, notes_md, notes_version, window_start_seq, created_at_ms, updated_at_ms`

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var m Session
	err := row.Scan(&m.SessionID, &m.OrgID, &m.UserID, &m.BotID, &m.RunnerID, &m.Status, &m.ActiveRunID, &m.Notes, &m.NotesVersion, &m.WindowStartSeq, &m.CreatedAtMs, &m.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionNotFound
	}
	return m, err
}

// CreateSession inserts a session; SessionID is generated when empty.
func (s *Store) CreateSession(ctx context.Context, m Session) (Session, error) {
	if m.SessionID == "" {
		m.SessionID = uuid.NewString()
	}
	now := nowMs()
	m.Status, m.CreatedAtMs, m.UpdatedAtMs = SessionIdle, now, now
	_, err := s.exec(ctx, `INSERT INTO agent_sessions (session_id, org_id, user_id, bot_id, runner_id, status, created_at_ms, updated_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, m.SessionID, m.OrgID, m.UserID, m.BotID, m.RunnerID, m.Status, now, now)
	return m, err
}

func (s *Store) GetSession(ctx context.Context, sessionID string) (Session, error) {
	return scanSession(s.db.QueryRowContext(ctx, s.rebind(`SELECT `+sessionCols+` FROM agent_sessions WHERE session_id = ?`), sessionID))
}

// ListSessions lists a user's sessions, most recently updated first.
func (s *Store) ListSessions(ctx context.Context, orgID, userID string, limit int) ([]Session, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(`SELECT `+sessionCols+` FROM agent_sessions WHERE org_id = ? AND user_id = ?
		ORDER BY updated_at_ms DESC LIMIT `+strconv.Itoa(limit)), orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		m, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetBot binds a session to its bot.
func (s *Store) SetBot(ctx context.Context, sessionID, botID string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET bot_id = ?, updated_at_ms = ? WHERE session_id = ?`, botID, nowMs(), sessionID)
	return err
}

func (s *Store) SetRunner(ctx context.Context, sessionID, runnerID string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET runner_id = ?, updated_at_ms = ? WHERE session_id = ?`, runnerID, nowMs(), sessionID)
	return err
}

// DeleteSession removes a session and everything it owns.
func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	for _, t := range []string{"agent_entries", "agent_messages", "agent_events", "agent_inbox", "agent_tasks", "agent_actions", "agent_sessions"} {
		if _, err := s.exec(ctx, `DELETE FROM `+t+` WHERE session_id = ?`, sessionID); err != nil {
			return err
		}
	}
	return nil
}

// TryAcquire takes the session's loop lease when it is free or expired.
func (s *Store) TryAcquire(ctx context.Context, sessionID, owner string, leaseMs int64) (bool, error) {
	return s.TryAcquireLimited(ctx, sessionID, owner, leaseMs, 0)
}

// TryAcquireLimited serializes admission per user, not the actual turn.
// A full account leaves the inbox intact for the next scheduling pass.
func (s *Store) TryAcquireLimited(ctx context.Context, sessionID, owner string, leaseMs int64, limit int) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if limit > 0 {
		if s.postgres {
			// The count runs in the next statement to see the preceding commit.
			_, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(org_id || ':' || user_id, 173))
    FROM agent_sessions WHERE session_id=$1`, sessionID)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE agent_sessions SET loop_owner=loop_owner WHERE 0")
		}
		if err != nil {
			return false, err
		}
		var active int
		err = tx.QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM agent_sessions a JOIN agent_sessions b ON a.org_id=b.org_id AND a.user_id=b.user_id
  WHERE b.session_id=? AND a.session_id<>b.session_id AND a.loop_owner<>'' AND a.lease_until_ms>=?`), sessionID, nowMs()).Scan(&active)
		if err != nil || active >= limit {
			return false, err
		}
	}
	now := nowMs()
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE agent_sessions SET loop_owner=?,lease_until_ms=?,cancel_requested=0
 WHERE session_id=? AND (loop_owner='' OR lease_until_ms<?)`), owner, now+leaseMs, sessionID, now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// Renew extends a held lease and reports whether it is still held and whether
// a cancel was requested.
func (s *Store) Renew(ctx context.Context, sessionID, owner string, leaseMs int64) (held, cancel bool, err error) {
	now := nowMs()
	res, err := s.exec(ctx, `UPDATE agent_sessions SET lease_until_ms = ? WHERE session_id = ? AND loop_owner = ? AND lease_until_ms>=?`, now+leaseMs, sessionID, owner, now)
	if err != nil {
		return false, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, false, nil
	}
	var c int
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT cancel_requested FROM agent_sessions WHERE session_id = ?`), sessionID).Scan(&c)
	return true, c != 0, nil
}

func (s *Store) Release(ctx context.Context, sessionID, owner string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET loop_owner = '', lease_until_ms = 0, cancel_requested = 0 WHERE session_id = ? AND loop_owner = ?`, sessionID, owner)
	return err
}

// ── Resume and failure backoff ──────────────────────────────────────────────
//
// resume_at_ms > 0 means the stream holds input the employee has not finished
// with: the session should run (again) at that time. CommitInbox sets it, a
// failed run pushes it out by the backoff, and a run that ends cleanly clears
// it. It survives crashes and restarts, and every pod sees it.

// NoteFailure records a failed run of the loop owner holds: it backs the
// session off (1m doubling, up to 30m) and returns the failure count and the
// backoff. After maxFails consecutive failures it gives up instead: it clears
// the resume and keeps the failure count until new input resets it.
// This also pauses failures before the first inbox claim (e.g. VM offline).
func (s *Store) NoteFailure(ctx context.Context, sessionID, owner string, maxFails int) (count int, backoff time.Duration, gaveUp bool, err error) {
	if err = s.db.QueryRowContext(ctx, s.rebind(`SELECT fail_count FROM agent_sessions WHERE session_id = ?`), sessionID).Scan(&count); err != nil {
		return 0, 0, false, err
	}
	count++
	if count >= maxFails {
		_, err = s.exec(ctx, `UPDATE agent_sessions SET fail_count = ?, resume_at_ms = 0 WHERE session_id = ? AND loop_owner = ?`, count, sessionID, owner)
		return count, 0, true, err
	}
	backoff = min(time.Minute<<min(count-1, 5), 30*time.Minute)
	_, err = s.exec(ctx, `UPDATE agent_sessions SET fail_count = ?, resume_at_ms = ? WHERE session_id = ? AND loop_owner = ?`,
		count, nowMs()+backoff.Milliseconds(), sessionID, owner)
	return count, backoff, false, err
}

// ClearResume marks the session's input handled after a clean run or a user
// cancel. It only applies while owner still holds the lease, so a run that
// lost its lease does not clear a resume another pod now owns.
func (s *Store) ClearResume(ctx context.Context, sessionID, owner string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET resume_at_ms = CASE WHEN EXISTS(
        SELECT 1 FROM agent_actions a WHERE a.session_id=agent_sessions.session_id AND a.status='approved')
        THEN CAST(? AS BIGINT) ELSE 0 END, fail_count = 0 WHERE session_id = ? AND loop_owner = ?`, nowMs(), sessionID, owner)
	return err
}

func (s *Store) ResumeWaiting(ctx context.Context, orgID, userID, runnerID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`UPDATE agent_sessions SET fail_count=0,resume_at_ms=?
        WHERE org_id=? AND user_id=? AND runner_id=? AND fail_count>0
        AND (EXISTS(SELECT 1 FROM agent_inbox i WHERE i.session_id=agent_sessions.session_id AND i.status='pending' AND deliver_at_ms<=?)
        OR EXISTS(SELECT 1 FROM agent_actions a WHERE a.session_id=agent_sessions.session_id AND a.status='approved'))
        RETURNING session_id`), nowMs(), orgID, userID, runnerID, nowMs())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RequestResume makes the session's loop run now on whichever pod picks it up
// (approved actions wait for it). It cuts a failure backoff short.
func (s *Store) RequestResume(ctx context.Context, sessionID string) error {
	now := nowMs()
	_, err := s.exec(ctx, `UPDATE agent_sessions SET resume_at_ms = ? WHERE session_id = ? AND (resume_at_ms = 0 OR resume_at_ms > ?)`, now, sessionID, now)
	return err
}

// ResetBackoff gives the session a fresh attempt (new human input): it clears
// the failure count and makes a pending resume due now.
func (s *Store) ResetBackoff(ctx context.Context, sessionID string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET fail_count = 0, resume_at_ms = CASE WHEN resume_at_ms > 0 THEN CAST(? AS BIGINT) ELSE 0 END WHERE session_id = ?`, nowMs(), sessionID)
	return err
}

// ReplyOwed reports whether a human message the loop has taken in is newer
// than the employee's last message to the user.
func (s *Store) ReplyOwed(ctx context.Context, sessionID string) bool {
	var in, out int64
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(consumed_at_ms), 0) FROM agent_inbox WHERE session_id = ? AND kind = ? AND sender = ? AND status = ?`),
		sessionID, KindMessage, SenderUser, statusConsumed).Scan(&in)
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(created_at_ms), 0) FROM agent_messages WHERE session_id = ? AND direction = 'out' AND peer = ?`),
		sessionID, recipientUser).Scan(&out)
	return in > out
}

// RequestCancel flags a running loop on any pod to stop.
func (s *Store) RequestCancel(ctx context.Context, sessionID string) (bool, error) {
	res, err := s.exec(ctx, `UPDATE agent_sessions SET cancel_requested = 1 WHERE session_id = ? AND loop_owner <> ''`, sessionID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) SetStatus(ctx context.Context, sessionID, status, runID string) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET status = ?, active_run_id = ?, updated_at_ms = ? WHERE session_id = ?`, status, runID, nowMs(), sessionID)
	return err
}

// SaveNotes replaces the employee's notes and returns the new notes version.
func (s *Store) SaveNotes(ctx context.Context, sessionID, notes string) (int64, error) {
	if _, err := s.exec(ctx, `UPDATE agent_sessions SET notes_md = ?, notes_version = notes_version + 1, updated_at_ms = ? WHERE session_id = ?`, notes, nowMs(), sessionID); err != nil {
		return 0, err
	}
	var v int64
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT notes_version FROM agent_sessions WHERE session_id = ?`), sessionID).Scan(&v)
	return v, err
}

func (s *Store) SetWindowStart(ctx context.Context, sessionID string, seq int64) error {
	_, err := s.exec(ctx, `UPDATE agent_sessions SET window_start_seq = ? WHERE session_id = ?`, seq, sessionID)
	return err
}

// ── Stream entries ──────────────────────────────────────────────────────────

// AppendEntry appends to the stream; only the loop holding the lease writes.
func (s *Store) AppendEntry(ctx context.Context, e Entry) (Entry, error) {
	return s.appendEntry(ctx, s.db, e)
}

// dbtx is a *sql.DB or a *sql.Tx.
type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) appendEntry(ctx context.Context, q dbtx, e Entry) (Entry, error) {
	if e.CreatedAtMs == 0 {
		e.CreatedAtMs = nowMs()
	}
	raw, err := json.Marshal(e.Blocks)
	if err != nil {
		return e, err
	}
	var maxSeq int64
	if err := q.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM agent_entries WHERE session_id = ?`), e.SessionID).Scan(&maxSeq); err != nil {
		return e, err
	}
	e.Seq = maxSeq + 1
	_, err = q.ExecContext(ctx, s.rebind(`INSERT INTO agent_entries (session_id, seq, run_id, role, kind, blocks_json, thinking, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		e.SessionID, e.Seq, e.RunID, string(e.Role), e.Kind, string(raw), e.Thinking, e.CreatedAtMs)
	return e, err
}

// ListEntries returns entries with seq in [fromSeq, toSeq] (toSeq 0 = no bound),
// oldest first, at most limit (0 = all).
func (s *Store) ListEntries(ctx context.Context, sessionID string, fromSeq, toSeq int64, limit int) ([]Entry, error) {
	q := `SELECT seq, run_id, role, kind, blocks_json, thinking, created_at_ms FROM agent_entries WHERE session_id = ? AND seq >= ?`
	args := []any{sessionID, fromSeq}
	if toSeq > 0 {
		q += ` AND seq <= ?`
		args = append(args, toSeq)
	}
	q += ` ORDER BY seq ASC`
	if limit > 0 {
		q += ` LIMIT ` + strconv.Itoa(limit)
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e := Entry{SessionID: sessionID}
		var role, blocks string
		if err := rows.Scan(&e.Seq, &e.RunID, &role, &e.Kind, &blocks, &e.Thinking, &e.CreatedAtMs); err != nil {
			return nil, err
		}
		e.Role = roleOf(role)
		_ = json.Unmarshal([]byte(blocks), &e.Blocks)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListEntriesBefore pages the stream backwards: up to limit entries with seq
// below beforeSeq (0 = from the end), optionally of one run, oldest first.
func (s *Store) ListEntriesBefore(ctx context.Context, sessionID string, beforeSeq int64, runID string, limit int) ([]Entry, error) {
	q := `SELECT seq FROM agent_entries WHERE session_id = ?`
	args := []any{sessionID}
	if beforeSeq > 0 {
		q += ` AND seq < ?`
		args = append(args, beforeSeq)
	}
	if runID != "" {
		q += ` AND run_id = ?`
		args = append(args, runID)
	}
	q += ` ORDER BY seq DESC LIMIT ` + strconv.Itoa(limit)
	var from, to int64
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			rows.Close()
			return nil, err
		}
		if to == 0 {
			to = seq
		}
		from = seq
	}
	rows.Close()
	if to == 0 {
		return nil, rows.Err()
	}
	entries, err := s.ListEntries(ctx, sessionID, from, to, 0)
	if err != nil || runID == "" {
		return entries, err
	}
	out := entries[:0]
	for _, e := range entries {
		if e.RunID == runID {
			out = append(out, e)
		}
	}
	return out, nil
}

// ── Chat messages ───────────────────────────────────────────────────────────

func (s *Store) AppendMessage(ctx context.Context, m ChatMessage) (ChatMessage, error) {
	if m.ID == "" {
		m.ID = newID("msg_")
	}
	if m.CreatedAtMs == 0 {
		m.CreatedAtMs = nowMs()
	}
	_, err := s.exec(ctx, `INSERT INTO agent_messages (id, session_id, direction, peer, peer_name, text, attachments_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.SessionID, m.Direction, m.Peer, m.PeerName, m.Text, string(m.Attachments), m.CreatedAtMs)
	return m, err
}

// ListMessages returns chat messages newest last. peer filters by counterpart,
// query by substring; beforeMs pages backwards.
func (s *Store) ListMessages(ctx context.Context, sessionID, peer, query string, beforeMs int64, limit int) ([]ChatMessage, error) {
	q := `SELECT id, direction, peer, peer_name, text, attachments_json, created_at_ms FROM agent_messages WHERE session_id = ?`
	args := []any{sessionID}
	if peer != "" {
		q += ` AND peer = ?`
		args = append(args, peer)
	}
	if query != "" {
		q += ` AND text LIKE ?`
		args = append(args, "%"+query+"%")
	}
	if beforeMs > 0 {
		q += ` AND created_at_ms < ?`
		args = append(args, beforeMs)
	}
	if limit <= 0 {
		limit = 50
	}
	q += ` ORDER BY created_at_ms DESC LIMIT ` + strconv.Itoa(limit)
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatMessage
	for rows.Next() {
		m := ChatMessage{SessionID: sessionID}
		var att string
		if err := rows.Scan(&m.ID, &m.Direction, &m.Peer, &m.PeerName, &m.Text, &att, &m.CreatedAtMs); err != nil {
			return nil, err
		}
		if att != "" {
			m.Attachments = json.RawMessage(att)
		}
		out = append(out, m)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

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
