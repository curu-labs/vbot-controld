package devices

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

// Registry stores durable grants. Online status is always read from the hub.
type Registry struct{ DB *sql.DB }
type Record struct {
	api.DeviceView
	Revision     string
	WorkspaceKey string
}

func (r Registry) Register(ctx context.Context, p protocol.RunnerRegisterParams) error {
	if p.Mode != protocol.RunnerModeDesktopLocal || p.OrgID == "" || p.OwnerUserID == "" || p.RunnerID == "" {
		return tenant.ErrForbidden
	}
	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A runner ID reused for a different root must not inherit edit access
	// or remembered commands. Keep an explicit opt-out in force.
	rev := uuid.NewString()
	_, err = tx.ExecContext(ctx, `INSERT INTO user_devices(org_id,user_id,runner_id,hostname,os,arch,workspace_key,last_seen_ms,revision)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
        ON CONFLICT(org_id,user_id,runner_id) DO UPDATE SET
        hostname=excluded.hostname, os=excluded.os, arch=excluded.arch, last_seen_ms=excluded.last_seen_ms,
        grant_mode=CASE WHEN user_devices.workspace_key=excluded.workspace_key OR user_devices.grant_mode='never' THEN user_devices.grant_mode ELSE 'ask' END,
        revision=CASE WHEN user_devices.workspace_key=excluded.workspace_key THEN user_devices.revision ELSE excluded.revision END,
        workspace_key=excluded.workspace_key`, p.OrgID, p.OwnerUserID, p.RunnerID, p.Hostname, p.OS, p.Arch, p.WorkspaceKey(), time.Now().UnixMilli(), rev)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM device_rules WHERE org_id=$1 AND user_id=$2 AND runner_id=$3 AND EXISTS
        (SELECT 1 FROM user_devices WHERE org_id=$1 AND user_id=$2 AND runner_id=$3 AND revision=$4)`, p.OrgID, p.OwnerUserID, p.RunnerID, rev)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (r Registry) List(ctx context.Context, p tenant.Principal) ([]Record, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT d.runner_id,d.hostname,d.os,d.arch,COALESCE(NULLIF(d.name,''),d.hostname),d.grant_mode,d.last_seen_ms,d.revision,d.workspace_key,COALESCE(a.rule,'')
        FROM user_devices d LEFT JOIN device_rules a USING(org_id,user_id,runner_id)
        WHERE d.org_id=$1 AND d.user_id=$2 ORDER BY d.last_seen_ms DESC,d.runner_id,a.rule`, p.OrgID, p.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []Record
	for rows.Next() {
		var d Record
		var rule string
		if err := rows.Scan(&d.RunnerID, &d.Hostname, &d.OS, &d.Arch, &d.Name, &d.Grant, &d.LastSeenMs, &d.Revision, &d.WorkspaceKey, &rule); err != nil {
			return nil, err
		}
		if len(records) == 0 || records[len(records)-1].RunnerID != d.RunnerID {
			d.AllowRules = []string{}
			records = append(records, d)
		}
		if rule != "" {
			last := &records[len(records)-1]
			last.AllowRules = append(last.AllowRules, rule)
		}
	}
	return records, rows.Err()
}

var ErrChanged = errors.New("设备授权已更改，请刷新后重试")

// Update invalidates previously frozen approvals, even if a revoked grant
// is subsequently re-enabled. CAS also prevents deleting a changed device.
func (r Registry) Update(ctx context.Context, p tenant.Principal, d Record, method string, grant api.DeviceGrant, name, rule string) error {
	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	args := []any{p.OrgID, p.UserID, d.RunnerID, d.Revision}
	q := "UPDATE user_devices SET revision=$5"
	switch method {
	case "device.delete":
		q = "DELETE FROM user_devices"
	case "device.set_grant":
		q += ", grant_mode=$6,name=COALESCE(NULLIF($7,''),name)"
		args = append(args, uuid.NewString(), grant, name)
	case "device.rules.delete":
		args = append(args, uuid.NewString())
	default:
		return tenant.ErrForbidden
	}
	res, err := tx.ExecContext(ctx, q+" WHERE org_id=$1 AND user_id=$2 AND runner_id=$3 AND revision=$4", args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrChanged
	}
	if method != "device.set_grant" || grant == api.GrantNever {
		q = "DELETE FROM device_rules WHERE org_id=$1 AND user_id=$2 AND runner_id=$3"
		args = args[:3]
		if method == "device.rules.delete" {
			q += " AND rule=$4"
			args = append(args, rule)
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Remember participates in the same transaction as pending -> approved.
func Remember(ctx context.Context, tx *sql.Tx, p tenant.Principal, id, rev, rule string) error {
	res, err := tx.ExecContext(ctx, `UPDATE user_devices SET revision=revision WHERE org_id=$1 AND user_id=$2 AND runner_id=$3 AND revision=$4 AND grant_mode<>'never'`, p.OrgID, p.UserID, id, rev)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrChanged
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO device_rules(org_id,user_id,runner_id,rule) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, p.OrgID, p.UserID, id, rule)
	return err
}
