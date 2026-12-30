package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/storage/cluster"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Store persists the runtime: sessions, the model stream, chat messages,
// client events, the inbox, background tasks and pending actions.
type Store struct {
	gdb      *gorm.DB
	postgres bool
	bus      cluster.EventBus
}

// NewStore wraps an initialized *gorm.DB handle. bus carries client events
// across pods; nil uses an in-memory bus.
func NewStore(gdb *gorm.DB, bus cluster.EventBus) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("nil gorm database handle")
	}
	if bus == nil {
		bus = cluster.NewMemoryEventBus(0)
	}
	return &Store{
		gdb:      gdb,
		postgres: gdb.Name() == "postgres",
		bus:      bus,
	}, nil
}

// GORM exposes the underlying *gorm.DB handle for domain stores sharing it.
func (s *Store) GORM() *gorm.DB { return s.gdb }

func nowMs() int64 { return time.Now().UnixMilli() }

func newID(prefix string) string { return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")[:20] }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ── Sessions ────────────────────────────────────────────────────────────────

func fromDBSession(r controldb.AgentSessionRecord) Session {
	return Session{
		SessionID:      r.SessionID,
		UserID:         r.UserID,
		BotID:          r.BotID,
		RunnerID:       r.RunnerID,
		Status:         r.Status,
		ActiveRunID:    r.ActiveRunID,
		Notes:          r.NotesMD,
		NotesVersion:   r.NotesVersion,
		WindowStartSeq: r.WindowStartSeq,
		CreatedAtMs:    r.CreatedAtMs,
		UpdatedAtMs:    r.UpdatedAtMs,
	}
}

// CreateSession inserts a session; SessionID is generated when empty.
func (s *Store) CreateSession(ctx context.Context, m Session) (Session, error) {
	if m.SessionID == "" {
		m.SessionID = uuid.NewString()
	}
	now := nowMs()
	m.Status, m.CreatedAtMs, m.UpdatedAtMs = SessionIdle, now, now
	rec := controldb.AgentSessionRecord{
		SessionID:   m.SessionID,
		UserID:      m.UserID,
		BotID:       m.BotID,
		RunnerID:    m.RunnerID,
		Status:      m.Status,
		CreatedAtMs: now,
		UpdatedAtMs: now,
	}
	err := s.gdb.WithContext(ctx).Create(&rec).Error
	return m, err
}

func (s *Store) GetSession(ctx context.Context, sessionID string) (Session, error) {
	var rec controldb.AgentSessionRecord
	err := s.gdb.WithContext(ctx).
		Where("session_id = ?", sessionID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Session{}, ErrSessionNotFound
	}
	if err != nil {
		return Session{}, err
	}
	return fromDBSession(rec), nil
}

// ListSessions lists a user's sessions, most recently updated first.
func (s *Store) ListSessions(ctx context.Context, userID string, limit int) ([]Session, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var rows []controldb.AgentSessionRecord
	err := s.gdb.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("updated_at_ms DESC").
		Limit(limit).
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBSession(r))
	}
	return out, nil
}

// SetBot binds a session to its bot.
func (s *Store) SetBot(ctx context.Context, sessionID, botID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{
			"bot_id":        botID,
			"updated_at_ms": nowMs(),
		}).Error
}

func (s *Store) SetRunner(ctx context.Context, sessionID, runnerID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{
			"runner_id":     runnerID,
			"updated_at_ms": nowMs(),
		}).Error
}

// DeleteSession removes a session and everything it owns.
func (s *Store) DeleteSession(ctx context.Context, sessionID string) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentEntryRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentMessageRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentEventRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentInboxRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentTaskRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentActionRecord{}).Error; err != nil {
			return err
		}
		return tx.Where("session_id = ?", sessionID).Delete(&controldb.AgentSessionRecord{}).Error
	})
}

// TryAcquire takes the session's loop lease when it is free or expired.
func (s *Store) TryAcquire(ctx context.Context, sessionID, owner string, leaseMs int64) (bool, error) {
	return s.TryAcquireLimited(ctx, sessionID, owner, leaseMs, 0)
}

// TryAcquireLimited serializes admission per user, not the actual turn.
// A full account leaves the inbox intact for the next scheduling pass.
func (s *Store) TryAcquireLimited(ctx context.Context, sessionID, owner string, leaseMs int64, limit int) (bool, error) {
	acquired := false
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if limit > 0 {
			if s.postgres {
				// The count runs in the next statement to see the preceding commit.
				if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended(user_id, 173)) FROM agent_sessions WHERE session_id = ?`, sessionID).Error; err != nil {
					return err
				}
			} else {
				if err := tx.Exec("UPDATE agent_sessions SET loop_owner = loop_owner WHERE 0").Error; err != nil {
					return err
				}
			}
			var active int64
			err := tx.Table("agent_sessions AS a").
				Joins("JOIN agent_sessions b ON a.user_id = b.user_id").
				Where("b.session_id = ? AND a.session_id <> b.session_id AND a.loop_owner <> '' AND a.lease_until_ms >= ?", sessionID, nowMs()).
				Count(&active).Error
			if err != nil {
				return err
			}
			if int(active) >= limit {
				return nil
			}
		}
		now := nowMs()
		res := tx.Model(&controldb.AgentSessionRecord{}).
			Where("session_id = ? AND (loop_owner = '' OR lease_until_ms < ?)", sessionID, now).
			Updates(map[string]any{
				"loop_owner":       owner,
				"lease_until_ms":   now + leaseMs,
				"cancel_requested": 0,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 1 {
			acquired = true
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return acquired, nil
}

// Renew extends a held lease and reports whether it is still held and whether
// a cancel was requested.
func (s *Store) Renew(ctx context.Context, sessionID, owner string, leaseMs int64) (held, cancel bool, err error) {
	now := nowMs()
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND loop_owner = ? AND lease_until_ms >= ?", sessionID, owner, now).
		Update("lease_until_ms", now+leaseMs)
	if res.Error != nil {
		return false, false, res.Error
	}
	if res.RowsAffected != 1 {
		return false, false, nil
	}
	var rec controldb.AgentSessionRecord
	_ = s.gdb.WithContext(ctx).
		Select("cancel_requested").
		Where("session_id = ?", sessionID).
		First(&rec).Error
	return true, rec.CancelRequested != 0, nil
}

func (s *Store) Release(ctx context.Context, sessionID, owner string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND loop_owner = ?", sessionID, owner).
		Updates(map[string]any{
			"loop_owner":       "",
			"lease_until_ms":   0,
			"cancel_requested": 0,
		}).Error
}

// ReleaseByOwner clears every loop lease held by owner so peer pods can resume
// interrupted sessions immediately without waiting for lease expiry.
func (s *Store) ReleaseByOwner(ctx context.Context, owner string) (int64, error) {
	if strings.TrimSpace(owner) == "" {
		return 0, nil
	}
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("loop_owner = ?", owner).
		Updates(map[string]any{
			"loop_owner":       "",
			"lease_until_ms":   0,
			"cancel_requested": 0,
		})
	return res.RowsAffected, res.Error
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
	var rec controldb.AgentSessionRecord
	if err = s.gdb.WithContext(ctx).
		Select("fail_count").
		Where("session_id = ?", sessionID).
		First(&rec).Error; err != nil {
		return 0, 0, false, err
	}
	count = rec.FailCount + 1
	if count >= maxFails {
		err = s.gdb.WithContext(ctx).
			Model(&controldb.AgentSessionRecord{}).
			Where("session_id = ? AND loop_owner = ?", sessionID, owner).
			Updates(map[string]any{
				"fail_count":   count,
				"resume_at_ms": 0,
			}).Error
		return count, 0, true, err
	}
	backoff = min(time.Minute<<min(count-1, 5), 30*time.Minute)
	err = s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND loop_owner = ?", sessionID, owner).
		Updates(map[string]any{
			"fail_count":   count,
			"resume_at_ms": nowMs() + backoff.Milliseconds(),
		}).Error
	return count, backoff, false, err
}

// ClearResume marks the session's input handled after a clean run or a user
// cancel. It only applies while owner still holds the lease, so a run that
// lost its lease does not clear a resume another pod now owns.
func (s *Store) ClearResume(ctx context.Context, sessionID, owner string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND loop_owner = ?", sessionID, owner).
		Updates(map[string]any{
			"resume_at_ms": gorm.Expr(
				"CASE WHEN EXISTS(SELECT 1 FROM agent_actions a WHERE a.session_id = agent_sessions.session_id AND a.status = 'approved') THEN CAST(? AS BIGINT) ELSE 0 END",
				nowMs(),
			),
			"fail_count": 0,
		}).Error
}

func (s *Store) ResumeWaiting(ctx context.Context, userID, runnerID string) ([]string, error) {
	now := nowMs()
	var updated []controldb.AgentSessionRecord
	err := s.gdb.WithContext(ctx).
		Model(&updated).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "session_id"}}}).
		Where(`user_id = ? AND runner_id = ? AND fail_count > 0
			AND (EXISTS(SELECT 1 FROM agent_inbox i WHERE i.session_id = agent_sessions.session_id AND i.status = 'pending' AND deliver_at_ms <= ?)
			OR EXISTS(SELECT 1 FROM agent_actions a WHERE a.session_id = agent_sessions.session_id AND a.status = 'approved'))`,
			userID, runnerID, now).
		Updates(map[string]any{
			"fail_count":   0,
			"resume_at_ms": now,
		}).Error
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(updated))
	for _, u := range updated {
		ids = append(ids, u.SessionID)
	}
	return ids, nil
}

// RequestResume makes the session's loop run now on whichever pod picks it up
// (approved actions wait for it). It cuts a failure backoff short.
func (s *Store) RequestResume(ctx context.Context, sessionID string) error {
	now := nowMs()
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND (resume_at_ms = 0 OR resume_at_ms > ?)", sessionID, now).
		Update("resume_at_ms", now).Error
}

// ResetBackoff gives the session a fresh attempt (new human input): it clears
// the failure count and makes a pending resume due now.
func (s *Store) ResetBackoff(ctx context.Context, sessionID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{
			"fail_count":   0,
			"resume_at_ms": gorm.Expr("CASE WHEN resume_at_ms > 0 THEN CAST(? AS BIGINT) ELSE 0 END", nowMs()),
		}).Error
}

// ReplyOwed reports whether a human message the loop has taken in is newer
// than the employee's last message to the user.
func (s *Store) ReplyOwed(ctx context.Context, sessionID string) bool {
	var in, out int64
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AgentInboxRecord{}).
		Select("COALESCE(MAX(consumed_at_ms), 0)").
		Where("session_id = ? AND kind = ? AND sender = ? AND status = ?", sessionID, KindMessage, SenderUser, statusConsumed).
		Scan(&in).Error
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.AgentMessageRecord{}).
		Select("COALESCE(MAX(created_at_ms), 0)").
		Where("session_id = ? AND direction = 'out' AND peer = ?", sessionID, recipientUser).
		Scan(&out).Error
	return in > out
}

// RequestCancel flags a running loop on any pod to stop.
func (s *Store) RequestCancel(ctx context.Context, sessionID string) (bool, error) {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ? AND loop_owner <> ''", sessionID).
		Update("cancel_requested", 1)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

func (s *Store) SetStatus(ctx context.Context, sessionID, status, runID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{
			"status":        status,
			"active_run_id": runID,
			"updated_at_ms": nowMs(),
		}).Error
}

// SaveNotes replaces the employee's notes and returns the new notes version.
func (s *Store) SaveNotes(ctx context.Context, sessionID, notes string) (int64, error) {
	err := s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Updates(map[string]any{
			"notes_md":      notes,
			"notes_version": gorm.Expr("notes_version + 1"),
			"updated_at_ms": nowMs(),
		}).Error
	if err != nil {
		return 0, err
	}
	var rec controldb.AgentSessionRecord
	if err := s.gdb.WithContext(ctx).
		Select("notes_version").
		Where("session_id = ?", sessionID).
		First(&rec).Error; err != nil {
		return 0, err
	}
	return rec.NotesVersion, nil
}

func (s *Store) SetWindowStart(ctx context.Context, sessionID string, seq int64) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.AgentSessionRecord{}).
		Where("session_id = ?", sessionID).
		Update("window_start_seq", seq).Error
}

// ── Stream entries ──────────────────────────────────────────────────────────

// AppendEntry appends to the stream; only the loop holding the lease writes.
func (s *Store) AppendEntry(ctx context.Context, e Entry) (Entry, error) {
	return s.appendEntry(ctx, s.gdb.WithContext(ctx), e)
}

func (s *Store) appendEntry(ctx context.Context, db *gorm.DB, e Entry) (Entry, error) {
	if e.CreatedAtMs == 0 {
		e.CreatedAtMs = nowMs()
	}
	raw, err := json.Marshal(e.Blocks)
	if err != nil {
		return e, err
	}
	var maxSeq int64
	if err := db.WithContext(ctx).
		Model(&controldb.AgentEntryRecord{}).
		Select("COALESCE(MAX(seq), 0)").
		Where("session_id = ?", e.SessionID).
		Scan(&maxSeq).Error; err != nil {
		return e, err
	}
	e.Seq = maxSeq + 1
	rec := controldb.AgentEntryRecord{
		SessionID:   e.SessionID,
		Seq:         e.Seq,
		RunID:       e.RunID,
		Role:        string(e.Role),
		Kind:        e.Kind,
		BlocksJSON:  string(raw),
		Thinking:    e.Thinking,
		CreatedAtMs: e.CreatedAtMs,
	}
	return e, db.WithContext(ctx).Create(&rec).Error
}

// ListEntries returns entries with seq in [fromSeq, toSeq] (toSeq 0 = no bound),
// oldest first, at most limit (0 = all).
func (s *Store) ListEntries(ctx context.Context, sessionID string, fromSeq, toSeq int64, limit int) ([]Entry, error) {
	q := s.gdb.WithContext(ctx).
		Model(&controldb.AgentEntryRecord{}).
		Where("session_id = ? AND seq >= ?", sessionID, fromSeq)
	if toSeq > 0 {
		q = q.Where("seq <= ?", toSeq)
	}
	q = q.Order("seq ASC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var rows []controldb.AgentEntryRecord
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	var out []Entry
	for _, r := range rows {
		e := Entry{
			SessionID:   sessionID,
			Seq:         r.Seq,
			RunID:       r.RunID,
			Role:        roleOf(r.Role),
			Kind:        r.Kind,
			Thinking:    r.Thinking,
			CreatedAtMs: r.CreatedAtMs,
		}
		_ = json.Unmarshal([]byte(r.BlocksJSON), &e.Blocks)
		out = append(out, e)
	}
	return out, nil
}

// ListEntriesBefore pages the stream backwards: up to limit entries with seq
// below beforeSeq (0 = from the end), optionally of one run, oldest first.
func (s *Store) ListEntriesBefore(ctx context.Context, sessionID string, beforeSeq int64, runID string, limit int) ([]Entry, error) {
	q := s.gdb.WithContext(ctx).
		Model(&controldb.AgentEntryRecord{}).
		Select("seq").
		Where("session_id = ?", sessionID)
	if beforeSeq > 0 {
		q = q.Where("seq < ?", beforeSeq)
	}
	if runID != "" {
		q = q.Where("run_id = ?", runID)
	}
	var seqs []int64
	if err := q.Order("seq DESC").Limit(limit).Pluck("seq", &seqs).Error; err != nil {
		return nil, err
	}
	if len(seqs) == 0 {
		return nil, nil
	}
	to := seqs[0]
	from := seqs[len(seqs)-1]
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
	rec := controldb.AgentMessageRecord{
		ID:              m.ID,
		SessionID:       m.SessionID,
		Direction:       m.Direction,
		Peer:            m.Peer,
		PeerName:        m.PeerName,
		Text:            m.Text,
		AttachmentsJSON: string(m.Attachments),
		CreatedAtMs:     m.CreatedAtMs,
	}
	return m, s.gdb.WithContext(ctx).Create(&rec).Error
}

// ListMessages returns chat messages newest last. peer filters by counterpart,
// query by substring; beforeMs pages backwards.
func (s *Store) ListMessages(ctx context.Context, sessionID, peer, query string, beforeMs int64, limit int) ([]ChatMessage, error) {
	q := s.gdb.WithContext(ctx).
		Model(&controldb.AgentMessageRecord{}).
		Where("session_id = ?", sessionID)
	if peer != "" {
		q = q.Where("peer = ?", peer)
	}
	if query != "" {
		q = q.Where("text LIKE ?", "%"+query+"%")
	}
	if beforeMs > 0 {
		q = q.Where("created_at_ms < ?", beforeMs)
	}
	if limit <= 0 {
		limit = 50
	}
	var rows []controldb.AgentMessageRecord
	if err := q.Order("created_at_ms DESC").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ChatMessage, 0, len(rows))
	for _, r := range rows {
		m := ChatMessage{
			ID:          r.ID,
			SessionID:   sessionID,
			Direction:   r.Direction,
			Peer:        r.Peer,
			PeerName:    r.PeerName,
			Text:        r.Text,
			CreatedAtMs: r.CreatedAtMs,
		}
		if r.AttachmentsJSON != "" {
			m.Attachments = json.RawMessage(r.AttachmentsJSON)
		}
		out = append(out, m)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// LatestInboundUserMessageText returns the most recent inbound user message text across a user's sessions.
func (s *Store) LatestInboundUserMessageText(ctx context.Context, userID string) string {
	var text string
	_ = s.gdb.WithContext(ctx).
		Table("agent_messages AS m").
		Select("m.text").
		Joins("JOIN agent_sessions s ON s.session_id = m.session_id").
		Where("s.user_id = ? AND m.direction = 'in' AND m.peer = 'user'", userID).
		Order("m.created_at_ms DESC").
		Limit(1).
		Scan(&text).Error
	return text
}
