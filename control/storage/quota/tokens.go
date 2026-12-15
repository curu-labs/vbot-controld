// Package quota performs model admission under shared GORM transactions.
package quota

import (
	"context"
	"errors"
	"fmt"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Limits struct {
	PerUser, PerOrg int
}

type Reservation struct {
	gdb      *gorm.DB
	owner    tenant.Principal
	minute   int64
	reserved int
}

// Reserve locks the organization before the user on every replica, reducing
// the output cap to the space left after estimated input. A lost process can
// hold its estimate at most until the next UTC minute.
func (limits Limits) Reserve(ctx context.Context, gdb *gorm.DB, p tenant.Principal, now time.Time, input, output int) (Reservation, int, error) {
	var empty Reservation
	if limits.PerOrg == 0 && limits.PerUser == 0 {
		return empty, output, nil
	}
	if gdb == nil || p.OrgID == "" || p.UserID == "" || limits.PerOrg <= 0 || limits.PerUser <= 0 || input < 0 || output < 1 {
		return empty, 0, errors.New("invalid model quota configuration or principal")
	}
	minute := now.Unix() / 60
	var outCap int
	var r Reservation
	err := gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		capLeft := output
		for _, bucket := range []struct {
			user  string
			limit int
		}{{"", limits.PerOrg}, {p.UserID, limits.PerUser}} {
			rec := controldb.VBotTokenLimitRecord{
				OrgID:    p.OrgID,
				UserID:   bucket.user,
				MinuteID: minute,
				Tokens:   0,
			}
			res := tx.Clauses(
				clause.OnConflict{
					Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
					DoUpdates: clause.Assignments(map[string]any{
						"tokens":    gorm.Expr("CASE WHEN vbot_token_limits.minute_id = excluded.minute_id THEN vbot_token_limits.tokens ELSE 0 END"),
						"minute_id": gorm.Expr("excluded.minute_id"),
					}),
					Where: clause.Where{Exprs: []clause.Expression{
						gorm.Expr("vbot_token_limits.minute_id <= excluded.minute_id"),
					}},
				},
				clause.Returning{Columns: []clause.Column{{Name: "tokens"}}},
			).Create(&rec)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return tenant.ErrQuotaExceeded
			}
			used := int(rec.Tokens)
			capLeft = min(capLeft, bucket.limit-used-input)
			if capLeft <= 0 {
				return fmt.Errorf("%w: 模型请求超过每分钟 Token 额度", tenant.ErrQuotaExceeded)
			}
		}
		reserved := input + capLeft
		if err := tx.Model(&controldb.VBotTokenLimitRecord{}).
			Where("org_id = ? AND user_id IN ? AND minute_id = ?", p.OrgID, []string{"", p.UserID}, minute).
			UpdateColumn("tokens", gorm.Expr("tokens + ?", reserved)).Error; err != nil {
			return err
		}
		outCap = capLeft
		r = Reservation{gdb: gdb, owner: p, minute: minute, reserved: reserved}
		return nil
	})
	if err != nil {
		return empty, 0, err
	}
	return r, outCap, nil
}

// Settle replaces the estimate with observed usage. Late results cannot refund
// a new minute. Lock the org first to preserve the same order as admission.
func (r Reservation) Settle(ctx context.Context, actual int) error {
	if r.gdb == nil || actual == r.reserved {
		return nil
	}
	delta := max(0, actual) - r.reserved
	return r.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, user := range []string{"", r.owner.UserID} {
			if err := tx.Model(&controldb.VBotTokenLimitRecord{}).
				Where("org_id = ? AND user_id = ? AND minute_id = ?", r.owner.OrgID, user, r.minute).
				UpdateColumn("tokens", gorm.Expr("tokens + ?", delta)).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
