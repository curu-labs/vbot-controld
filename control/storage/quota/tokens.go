// Package quota performs model admission under shared SQL transactions.
package quota

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
)

type Limits struct {
	PerUser, PerOrg int
}

type Reservation struct {
	db       *sql.DB
	owner    tenant.Principal
	minute   int64
	reserved int
}

// Reserve locks the organization before the user on every replica, reducing
// the output cap to the space left after estimated input. A lost process can
// hold its estimate at most until the next UTC minute.
func (limits Limits) Reserve(ctx context.Context, db *sql.DB, p tenant.Principal, now time.Time, input, output int) (Reservation, int, error) {
	var empty Reservation
	if limits.PerOrg == 0 && limits.PerUser == 0 {
		return empty, output, nil
	}
	if p.OrgID == "" || p.UserID == "" || limits.PerOrg <= 0 || limits.PerUser <= 0 || input < 0 || output < 1 {
		return empty, 0, errors.New("invalid model quota configuration or principal")
	}
	minute := now.Unix() / 60
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return empty, 0, err
	}
	defer tx.Rollback()
	for _, bucket := range []struct {
		user  string
		limit int
	}{{"", limits.PerOrg}, {p.UserID, limits.PerUser}} {
		var used int
		err = tx.QueryRowContext(ctx, `INSERT INTO vbot_token_limits(org_id,user_id,minute_id,tokens) VALUES ($1,$2,$3,0)
  ON CONFLICT(org_id,user_id) DO UPDATE SET
   tokens=CASE WHEN vbot_token_limits.minute_id=excluded.minute_id THEN vbot_token_limits.tokens ELSE 0 END,
   minute_id=excluded.minute_id WHERE vbot_token_limits.minute_id<=excluded.minute_id
  RETURNING tokens`, p.OrgID, bucket.user, minute).Scan(&used)
		if errors.Is(err, sql.ErrNoRows) {
			return empty, 0, tenant.ErrQuotaExceeded
		}
		if err != nil {
			return empty, 0, err
		}
		output = min(output, bucket.limit-used-input)
		if output <= 0 {
			return empty, 0, fmt.Errorf("%w: 模型请求超过每分钟 Token 额度", tenant.ErrQuotaExceeded)
		}
	}
	r := Reservation{db: db, owner: p, minute: minute, reserved: input + output}
	if _, err := tx.ExecContext(ctx, adjust, r.reserved, p.OrgID, p.UserID, minute); err != nil {
		return empty, 0, err
	}
	if err := tx.Commit(); err != nil {
		return empty, 0, err
	}
	return r, output, nil
}

const adjust = `UPDATE vbot_token_limits SET tokens=tokens+$1 WHERE org_id=$2 AND user_id IN ('',$3) AND minute_id=$4`

// Settle replaces the estimate with observed usage. Late results cannot refund
// a new minute. Lock the org first to preserve the same order as admission.
func (r Reservation) Settle(ctx context.Context, actual int) error {
	if r.db == nil || actual == r.reserved {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, user := range []string{"", r.owner.UserID} {
		if _, err := tx.ExecContext(ctx, `UPDATE vbot_token_limits SET tokens=tokens+$1 WHERE org_id=$2 AND user_id=$3 AND minute_id=$4`, max(0, actual)-r.reserved, r.owner.OrgID, user, r.minute); err != nil {
			return err
		}
	}
	return tx.Commit()
}
