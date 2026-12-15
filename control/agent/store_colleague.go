package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

type colleagueDelivery struct {
	in, out  ChatMessage
	inboxID  string
	replayed bool
}

// Private provenance lives beside any other message data. The input set
// describes the context of this send, not an inferred single assignment.
type colleagueLink struct {
	SessionID string   `json:"source_session_id"`
	MessageID string   `json:"source_message_id"`
	InputIDs  []string `json:"source_inbox_ids,omitempty"`
	ReplyTo   string   `json:"reply_to_inbox_id,omitempty"`
}

// ResolveBot chooses a colleague. Lock both durable bindings in the same
// order for sends in opposite directions, and verify them against that choice.
func (s *Store) lockColleagues(ctx context.Context, tx *sql.Tx, src Session, target, botID string) error {
	q := `SELECT session_id FROM agent_sessions WHERE org_id=? AND user_id=?
		AND ((session_id=? AND bot_id=?) OR (session_id=? AND bot_id=?)) ORDER BY session_id`
	if s.postgres {
		q += " FOR UPDATE"
	} else if _, err := tx.ExecContext(ctx, "UPDATE agent_sessions SET loop_owner=loop_owner WHERE 0"); err != nil {
		// Acquire the SQLite write reservation before reading either binding.
		return err
	}
	rows, err := tx.QueryContext(ctx, s.rebind(q), src.OrgID, src.UserID, src.SessionID, src.BotID, target, botID)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count != 2 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *Store) sendColleague(ctx context.Context, src Session, runID, botID, botName string, it InboxItem) (colleagueDelivery, error) {
	var d colleagueDelivery
	if src.OrgID == "" || src.UserID == "" || src.BotID == "" || botID == "" || src.BotID == botID ||
		src.SessionID == it.SessionID || it.Sender != BotRef(src.BotID) || runID == "" {
		return d, ErrSessionNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	if err := s.lockColleagues(ctx, tx, src, it.SessionID, botID); err != nil {
		return d, err
	}

	// Derive provenance from consumed inputs, never a model-supplied action
	// or call ID. A resumed loop can still see the previous committed batch.
	rows, err := tx.QueryContext(ctx, s.rebind(`SELECT id, sender, taint, claimed_run_id FROM agent_inbox
		WHERE session_id=? AND status=? AND claimed_run_id=COALESCE(
			(SELECT run_id FROM agent_entries WHERE session_id=? AND kind='inbox' ORDER BY seq DESC LIMIT 1), ?)
		ORDER BY id`), src.SessionID, statusConsumed, src.SessionID, runID)
	if err != nil {
		return d, err
	}
	link := colleagueLink{SessionID: src.SessionID, MessageID: newID("msg_")}
	var sender, claimedRun string
	for rows.Next() {
		var id string
		var taint int
		if err := rows.Scan(&id, &sender, &taint, &claimedRun); err != nil {
			rows.Close()
			return d, err
		}
		link.InputIDs = append(link.InputIDs, id)
		it.Taint = it.Taint || taint != 0
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return d, err
	}
	if len(link.InputIDs) == 1 && claimedRun == runID && sender == BotRef(botID) {
		link.ReplyTo = link.InputIDs[0]
	}
	// With no input (e.g. an approved action), confine deduplication to this
	// wake. A new, independently submitted user message has a distinct ID.
	fallback := ""
	if len(link.InputIDs) == 0 {
		fallback = runID
	}
	key, err := json.Marshal([]any{src.OrgID, src.UserID, src.SessionID, src.BotID, it.SessionID, botID, link.InputIDs, fallback, it.Text})
	if err != nil {
		return d, err
	}
	it.DedupeKey = fmt.Sprintf("colleague:%x", sha256.Sum256(key))
	data, err := json.Marshal(map[string]colleagueLink{"colleague": link})
	if err != nil {
		return d, err
	}
	now := nowMs()
	d.inboxID = newID("in_")
	res, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO agent_inbox (`+inboxCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (dedupe_key) WHERE dedupe_key <> '' DO NOTHING`),
		d.inboxID, it.SessionID, KindMessage, it.Sender, it.SenderName, it.Text, string(data), it.Depth, boolInt(it.Taint),
		now, it.DedupeKey, statusPending, now)
	if err != nil {
		return d, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return d, err
	} else if n == 0 {
		var status string
		if err := tx.QueryRowContext(ctx, s.rebind(`SELECT id, status FROM agent_inbox WHERE dedupe_key=? AND session_id=? AND sender=? AND text=?`),
			it.DedupeKey, it.SessionID, it.Sender, it.Text).Scan(&d.inboxID, &status); err != nil {
			return d, err
		}
		if status == statusCancelled {
			return d, errors.New("colleague message cancelled")
		}
		d.replayed = true
		return d, nil
	}
	d.out, err = s.appendMessage(ctx, tx, ChatMessage{ID: link.MessageID, SessionID: src.SessionID, Direction: "out",
		Peer: BotRef(botID), PeerName: botName, Text: it.Text, CreatedAtMs: now})
	if err != nil {
		return d, err
	}
	d.in, err = s.appendMessage(ctx, tx, ChatMessage{ID: MessageIDOf(d.inboxID), SessionID: it.SessionID, Direction: "in",
		Peer: it.Sender, PeerName: it.SenderName, Text: it.Text, CreatedAtMs: now})
	if err != nil {
		return d, err
	}
	if err := s.resetBackoff(ctx, tx, it.SessionID); err != nil {
		return d, err
	}
	return d, tx.Commit()
}
