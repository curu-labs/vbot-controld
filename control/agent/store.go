package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/google/uuid"
	"strconv"
	"strings"
	"time"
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
	for _, t := range []string{"agent_entries", "agent_messages", "agent_events", "agent_inbox", "agent_tasks", "agent_actions", "agent_components", "agent_mcp_routes", "agent_mcp_versions", "agent_sessions"} {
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
	return s.resetBackoff(ctx, s.db, sessionID)
}

func (s *Store) resetBackoff(ctx context.Context, q dbtx, sessionID string) error {
	_, err := q.ExecContext(ctx, s.rebind(`UPDATE agent_sessions SET fail_count = 0, resume_at_ms = CASE WHEN resume_at_ms > 0 THEN CAST(? AS BIGINT) ELSE 0 END WHERE session_id = ?`), nowMs(), sessionID)
	return err
}

// ReplyOwed reports whether a human message the loop has taken in is newer
// than the employee's last message to the user.
func (s *Store) ReplyOwed(ctx context.Context, sessionID string) bool {
	var in, out int64
	_ = s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(consumed_at_ms), 0) FROM agent_inbox
		WHERE session_id = ? AND (kind = ? OR (kind = ? AND data_json = ?)) AND sender = ? AND status = ?`),
		sessionID, KindMessage, KindActionResult, reportResult, SenderUser, statusConsumed).Scan(&in)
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
	return s.appendMessage(ctx, s.db, m)
}

func (s *Store) appendMessage(ctx context.Context, q dbtx, m ChatMessage) (ChatMessage, error) {
	if m.ID == "" {
		m.ID = newID("msg_")
	}
	if m.CreatedAtMs == 0 {
		m.CreatedAtMs = nowMs()
	}
	_, err := q.ExecContext(ctx, s.rebind(`INSERT INTO agent_messages (id, session_id, direction, peer, peer_name, text, attachments_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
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

// LatestInboundUserMessageText returns the most recent inbound user message text across a user's sessions.
func (s *Store) LatestInboundUserMessageText(ctx context.Context, orgID, userID string) string {
	var text string
	_ = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT m.text FROM agent_messages m
			JOIN agent_sessions s ON s.session_id = m.session_id
			WHERE s.org_id = ? AND s.user_id = ? AND m.direction = 'in' AND m.peer = 'user'
			ORDER BY m.created_at_ms DESC LIMIT 1`),
		orgID, userID,
	).Scan(&text)
	return text
}
