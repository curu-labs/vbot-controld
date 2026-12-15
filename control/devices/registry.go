package devices

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Registry stores durable grants via GORM. Online status is always read from the hub.
type Registry struct {
	GDB *gorm.DB
}

type Record struct {
	api.DeviceView
	Revision     string
	WorkspaceKey string
}

func (r Registry) gormDB() (*gorm.DB, error) {
	if r.GDB == nil {
		return nil, errors.New("devices registry requires non-nil *gorm.DB")
	}
	return r.GDB, nil
}

func (r Registry) Register(ctx context.Context, p protocol.RunnerRegisterParams) error {
	if p.Mode != protocol.RunnerModeDesktopLocal || p.OrgID == "" || p.OwnerUserID == "" || p.RunnerID == "" {
		return tenant.ErrForbidden
	}
	gdb, err := r.gormDB()
	if err != nil {
		return err
	}
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// A runner ID reused for a different root must not inherit edit access
		// or remembered commands. Keep an explicit opt-out in force.
		rev := uuid.NewString()
		rec := controldb.UserDeviceRecord{
			OrgID:        p.OrgID,
			UserID:       p.OwnerUserID,
			RunnerID:     p.RunnerID,
			Hostname:     p.Hostname,
			OS:           p.OS,
			Arch:         p.Arch,
			WorkspaceKey: p.WorkspaceKey(),
			GrantMode:    string(api.GrantAsk),
			Revision:     rev,
			LastSeenMs:   time.Now().UnixMilli(),
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "org_id"}, {Name: "user_id"}, {Name: "runner_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"hostname":      gorm.Expr("excluded.hostname"),
				"os":            gorm.Expr("excluded.os"),
				"arch":          gorm.Expr("excluded.arch"),
				"last_seen_ms":  gorm.Expr("excluded.last_seen_ms"),
				"grant_mode":    gorm.Expr("CASE WHEN user_devices.workspace_key = excluded.workspace_key OR user_devices.grant_mode = 'never' THEN user_devices.grant_mode ELSE 'ask' END"),
				"revision":      gorm.Expr("CASE WHEN user_devices.workspace_key = excluded.workspace_key THEN user_devices.revision ELSE excluded.revision END"),
				"workspace_key": gorm.Expr("excluded.workspace_key"),
			}),
		}).Create(&rec).Error; err != nil {
			return err
		}

		sub := tx.Model(&controldb.UserDeviceRecord{}).
			Select("1").
			Where("org_id = ? AND user_id = ? AND runner_id = ? AND revision = ?", p.OrgID, p.OwnerUserID, p.RunnerID, rev)
		return tx.Where("org_id = ? AND user_id = ? AND runner_id = ? AND EXISTS (?)", p.OrgID, p.OwnerUserID, p.RunnerID, sub).
			Delete(&controldb.DeviceRuleRecord{}).Error
	})
}

func (r Registry) List(ctx context.Context, p tenant.Principal) ([]Record, error) {
	gdb, err := r.gormDB()
	if err != nil {
		return nil, err
	}
	var devs []controldb.UserDeviceRecord
	if err := gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", p.OrgID, p.UserID).
		Order("last_seen_ms DESC, runner_id").
		Find(&devs).Error; err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, nil
	}
	var ruleRows []controldb.DeviceRuleRecord
	if err := gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", p.OrgID, p.UserID).
		Order("runner_id, rule").
		Find(&ruleRows).Error; err != nil {
		return nil, err
	}
	rulesByRunner := make(map[string][]string, len(devs))
	for _, rr := range ruleRows {
		if rr.Rule != "" {
			rulesByRunner[rr.RunnerID] = append(rulesByRunner[rr.RunnerID], rr.Rule)
		}
	}
	records := make([]Record, 0, len(devs))
	for _, d := range devs {
		name := d.Name
		if name == "" {
			name = d.Hostname
		}
		allowRules := rulesByRunner[d.RunnerID]
		if allowRules == nil {
			allowRules = []string{}
		}
		records = append(records, Record{
			DeviceView: api.DeviceView{
				RunnerID:   d.RunnerID,
				Hostname:   d.Hostname,
				OS:         d.OS,
				Arch:       d.Arch,
				Name:       name,
				Grant:      api.DeviceGrant(d.GrantMode),
				LastSeenMs: d.LastSeenMs,
				AllowRules: allowRules,
			},
			Revision:     d.Revision,
			WorkspaceKey: d.WorkspaceKey,
		})
	}
	return records, nil
}

var ErrChanged = errors.New("设备授权已更改，请刷新后重试")

// Update invalidates previously frozen approvals, even if a revoked grant
// is subsequently re-enabled. CAS also prevents deleting a changed device.
func (r Registry) Update(ctx context.Context, p tenant.Principal, d Record, method string, grant api.DeviceGrant, name, rule string) error {
	switch method {
	case "device.delete", "device.set_grant", "device.rules.delete":
	default:
		return tenant.ErrForbidden
	}
	gdb, err := r.gormDB()
	if err != nil {
		return err
	}
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		scope := tx.Model(&controldb.UserDeviceRecord{}).
			Where("org_id = ? AND user_id = ? AND runner_id = ? AND revision = ?", p.OrgID, p.UserID, d.RunnerID, d.Revision)
		var res *gorm.DB
		switch method {
		case "device.delete":
			res = scope.Delete(&controldb.UserDeviceRecord{})
		case "device.set_grant":
			updates := map[string]any{
				"revision":   uuid.NewString(),
				"grant_mode": string(grant),
			}
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				updates["name"] = trimmed
			}
			res = scope.Updates(updates)
		case "device.rules.delete":
			res = scope.Update("revision", uuid.NewString())
		}
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrChanged
		}
		if method != "device.set_grant" || grant == api.GrantNever {
			del := tx.Where("org_id = ? AND user_id = ? AND runner_id = ?", p.OrgID, p.UserID, d.RunnerID)
			if method == "device.rules.delete" {
				del = del.Where("rule = ?", rule)
			}
			if err := del.Delete(&controldb.DeviceRuleRecord{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// Remember participates in the same GORM transaction as pending -> approved.
func Remember(ctx context.Context, tx *gorm.DB, p tenant.Principal, id, rev, rule string) error {
	res := tx.WithContext(ctx).
		Model(&controldb.UserDeviceRecord{}).
		Where("org_id = ? AND user_id = ? AND runner_id = ? AND revision = ? AND grant_mode <> 'never'", p.OrgID, p.UserID, id, rev).
		UpdateColumn("revision", gorm.Expr("revision"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrChanged
	}
	rec := controldb.DeviceRuleRecord{
		OrgID:    p.OrgID,
		UserID:   p.UserID,
		RunnerID: id,
		Rule:     rule,
	}
	return tx.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&rec).Error
}
