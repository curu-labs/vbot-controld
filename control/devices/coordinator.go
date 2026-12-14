package devices

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/storage/migrations"
)

const DefaultIdleTimeout = 3 * time.Minute

// Lease is a user's takeover of an employee's desktop (C2 TakeoverLeaseView).
type Lease struct {
	BotID       string `json:"bot_id"`
	ConnID      string `json:"conn_id"`
	TargetURL   string `json:"target_url,omitempty"`
	Active      bool   `json:"active"`
	TakenAtMs   int64  `json:"taken_at_ms"`
	LastTouchMs int64  `json:"last_touch_ms"`
	// LeaseUntilMs is when the lease lapses without another touch.
	LeaseUntilMs int64 `json:"lease_until_ms"`
	// SessionID is the employee's session, for events about the lease.
	SessionID string `json:"-"`
}

// Coordinator keeps desktop takeover leases in the database, so every pod
// sees them and they survive restarts (design R3). While a lease is active the
// employee's browser tools yield to the user. A lease left idle lapses
// (ReapIdle) but its row stays, so the user can still hand the desktop back
// with the same conn_id and complete the takeover action.
type Coordinator struct {
	db          *sql.DB
	postgres    bool
	idleTimeout time.Duration
}

// NewCoordinator creates the desktop_takeovers table on db.
func NewCoordinator(db *sql.DB, postgres bool, idleTimeout time.Duration) (*Coordinator, error) {
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	c := &Coordinator{db: db, postgres: postgres, idleTimeout: idleTimeout}
	err := migrations.Apply(db, postgres)
	return c, err
}

func (c *Coordinator) rebind(q string) string {
	if !c.postgres {
		return q
	}
	var b strings.Builder
	n := 1
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			b.WriteString("$" + strconv.Itoa(n))
			n++
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

func (c *Coordinator) get(ctx context.Context, botID string) (Lease, bool, error) {
	l := Lease{BotID: botID}
	var active int
	err := c.db.QueryRowContext(ctx, c.rebind(`SELECT conn_id, target_url, active, taken_at_ms, last_touch_ms, lease_until_ms FROM desktop_takeovers WHERE bot_id = ?`), botID).
		Scan(&l.ConnID, &l.TargetURL, &active, &l.TakenAtMs, &l.LastTouchMs, &l.LeaseUntilMs)
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{BotID: botID}, false, nil
	}
	l.Active = active != 0
	return l, err == nil, err
}

// Status is the bot's lease; Active is false when none is held now.
func (c *Coordinator) Status(ctx context.Context, botID string, now time.Time) Lease {
	l, ok, err := c.get(ctx, botID)
	if err != nil || !ok {
		return Lease{BotID: botID}
	}
	l.Active = l.Active && l.LeaseUntilMs >= now.UnixMilli()
	return l
}

// IsTakenOver reports whether the user holds the bot's desktop now.
func (c *Coordinator) IsTakenOver(ctx context.Context, botID string, now time.Time) bool {
	if c == nil || botID == "" {
		return false
	}
	return c.Status(ctx, botID, now).Active
}

// Acquire gives connID the bot's desktop, replacing any earlier lease (the
// same user opening it in another window).
func (c *Coordinator) Acquire(ctx context.Context, botID, sessionID, connID, targetURL string, now time.Time) (Lease, error) {
	nowMs := now.UnixMilli()
	l := Lease{BotID: botID, ConnID: connID, TargetURL: targetURL, Active: true, TakenAtMs: nowMs, LastTouchMs: nowMs,
		LeaseUntilMs: nowMs + c.idleTimeout.Milliseconds(), SessionID: sessionID}
	_, err := c.db.ExecContext(ctx, c.rebind(`INSERT INTO desktop_takeovers (bot_id, conn_id, session_id, target_url, active, taken_at_ms, last_touch_ms, lease_until_ms)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT (bot_id) DO UPDATE SET conn_id = EXCLUDED.conn_id, session_id = EXCLUDED.session_id, target_url = EXCLUDED.target_url, active = 1,
			taken_at_ms = EXCLUDED.taken_at_ms, last_touch_ms = EXCLUDED.last_touch_ms, lease_until_ms = EXCLUDED.lease_until_ms`),
		botID, connID, sessionID, targetURL, l.TakenAtMs, l.LastTouchMs, l.LeaseUntilMs)
	return l, err
}

// Touch extends connID's active lease; false when connID does not hold it.
func (c *Coordinator) Touch(ctx context.Context, botID, connID string, now time.Time) (Lease, bool, error) {
	nowMs := now.UnixMilli()
	res, err := c.db.ExecContext(ctx, c.rebind(`UPDATE desktop_takeovers SET last_touch_ms = ?, lease_until_ms = ?
		WHERE bot_id = ? AND conn_id = ? AND active = 1 AND lease_until_ms >= ?`), nowMs, nowMs+c.idleTimeout.Milliseconds(), botID, connID, nowMs)
	if err != nil {
		return Lease{}, false, err
	}
	n, _ := res.RowsAffected()
	return c.Status(ctx, botID, now), n == 1, nil
}

// Release hands the desktop back: it succeeds when connID took the latest
// lease, even if that lease lapsed while idle, and ends it.
func (c *Coordinator) Release(ctx context.Context, botID, connID string) (bool, error) {
	if connID == "" {
		return false, nil
	}
	res, err := c.db.ExecContext(ctx, c.rebind(`DELETE FROM desktop_takeovers WHERE bot_id = ? AND conn_id = ?`), botID, connID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ReapIdle ends active leases with no touch for the idle timeout and returns
// them. Their rows stay, inactive, for a late Release.
func (c *Coordinator) ReapIdle(ctx context.Context, now time.Time) ([]Lease, error) {
	nowMs := now.UnixMilli()
	rows, err := c.db.QueryContext(ctx, c.rebind(`SELECT bot_id, conn_id, session_id FROM desktop_takeovers WHERE active = 1 AND lease_until_ms < ?`), nowMs)
	if err != nil {
		return nil, err
	}
	var idle []Lease
	for rows.Next() {
		var l Lease
		if err := rows.Scan(&l.BotID, &l.ConnID, &l.SessionID); err != nil {
			rows.Close()
			return nil, err
		}
		idle = append(idle, l)
	}
	rows.Close()
	var out []Lease
	for _, l := range idle {
		res, err := c.db.ExecContext(ctx, c.rebind(`UPDATE desktop_takeovers SET active = 0 WHERE bot_id = ? AND conn_id = ? AND active = 1 AND lease_until_ms < ?`), l.BotID, l.ConnID, nowMs)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out = append(out, l)
		}
	}
	return out, nil
}
