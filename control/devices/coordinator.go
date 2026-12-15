package devices

import (
	"context"
	"errors"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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

// Coordinator keeps desktop takeover leases in the database via GORM, so every pod
// sees them and they survive restarts (design R3). While a lease is active the
// employee's browser tools yield to the user. A lease left idle lapses
// (ReapIdle) but its row stays, so the user can still hand the desktop back
// with the same conn_id and complete the takeover action.
type Coordinator struct {
	gdb         *gorm.DB
	idleTimeout time.Duration
}

// NewCoordinator creates a Coordinator backed by an existing `*gorm.DB`.
func NewCoordinator(gdb *gorm.DB, idleTimeout time.Duration) (*Coordinator, error) {
	if gdb == nil {
		return nil, errors.New("devices coordinator requires non-nil *gorm.DB")
	}
	if idleTimeout <= 0 {
		idleTimeout = DefaultIdleTimeout
	}
	return &Coordinator{gdb: gdb, idleTimeout: idleTimeout}, nil
}

func (c *Coordinator) get(ctx context.Context, botID string) (Lease, bool, error) {
	var rec controldb.DesktopTakeoverRecord
	err := c.gdb.WithContext(ctx).
		Where("bot_id = ?", botID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Lease{BotID: botID}, false, nil
	}
	if err != nil {
		return Lease{}, false, err
	}
	return Lease{
		BotID:        rec.BotID,
		ConnID:       rec.ConnID,
		TargetURL:    rec.TargetURL,
		Active:       rec.Active != 0,
		TakenAtMs:    rec.TakenAtMs,
		LastTouchMs:  rec.LastTouchMs,
		LeaseUntilMs: rec.LeaseUntilMs,
		SessionID:    rec.SessionID,
	}, true, nil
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
	l := Lease{
		BotID:        botID,
		ConnID:       connID,
		TargetURL:    targetURL,
		Active:       true,
		TakenAtMs:    nowMs,
		LastTouchMs:  nowMs,
		LeaseUntilMs: nowMs + c.idleTimeout.Milliseconds(),
		SessionID:    sessionID,
	}
	rec := controldb.DesktopTakeoverRecord{
		BotID:        botID,
		ConnID:       connID,
		SessionID:    sessionID,
		TargetURL:    targetURL,
		Active:       1,
		TakenAtMs:    l.TakenAtMs,
		LastTouchMs:  l.LastTouchMs,
		LeaseUntilMs: l.LeaseUntilMs,
	}
	err := c.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "bot_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"conn_id",
				"session_id",
				"target_url",
				"active",
				"taken_at_ms",
				"last_touch_ms",
				"lease_until_ms",
			}),
		}).
		Create(&rec).Error
	return l, err
}

// Touch extends connID's active lease; false when connID does not hold it.
func (c *Coordinator) Touch(ctx context.Context, botID, connID string, now time.Time) (Lease, bool, error) {
	nowMs := now.UnixMilli()
	res := c.gdb.WithContext(ctx).
		Model(&controldb.DesktopTakeoverRecord{}).
		Where("bot_id = ? AND conn_id = ? AND active = 1 AND lease_until_ms >= ?", botID, connID, nowMs).
		Updates(map[string]any{
			"last_touch_ms":  nowMs,
			"lease_until_ms": nowMs + c.idleTimeout.Milliseconds(),
		})
	if res.Error != nil {
		return Lease{}, false, res.Error
	}
	return c.Status(ctx, botID, now), res.RowsAffected == 1, nil
}

// Release hands the desktop back: it succeeds when connID took the latest
// lease, even if that lease lapsed while idle, and ends it.
func (c *Coordinator) Release(ctx context.Context, botID, connID string) (bool, error) {
	if connID == "" {
		return false, nil
	}
	res := c.gdb.WithContext(ctx).
		Where("bot_id = ? AND conn_id = ?", botID, connID).
		Delete(&controldb.DesktopTakeoverRecord{})
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

// ReapIdle ends active leases with no touch for the idle timeout and returns
// them. Their rows stay, inactive, for a late Release.
func (c *Coordinator) ReapIdle(ctx context.Context, now time.Time) ([]Lease, error) {
	nowMs := now.UnixMilli()
	var idle []controldb.DesktopTakeoverRecord
	if err := c.gdb.WithContext(ctx).
		Select("bot_id, conn_id, session_id").
		Where("active = 1 AND lease_until_ms < ?", nowMs).
		Find(&idle).Error; err != nil {
		return nil, err
	}
	var out []Lease
	for _, rec := range idle {
		res := c.gdb.WithContext(ctx).
			Model(&controldb.DesktopTakeoverRecord{}).
			Where("bot_id = ? AND conn_id = ? AND active = 1 AND lease_until_ms < ?", rec.BotID, rec.ConnID, nowMs).
			Update("active", 0)
		if res.Error != nil {
			return out, res.Error
		}
		if res.RowsAffected == 1 {
			out = append(out, Lease{
				BotID:     rec.BotID,
				ConnID:    rec.ConnID,
				SessionID: rec.SessionID,
			})
		}
	}
	return out, nil
}
