// Package jobs coordinates debounced background work across replicas via GORM.
// A job's revision identifies its input. The lease identifies one attempt.
package jobs

import (
	"context"
	"errors"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	Memory  = "memory"
	Hub     = "hub"
	Timeout = 2 * time.Minute
	lease   = Timeout + 30*time.Second
)

var ErrLost = errors.New("background job lease expired")

type Queue struct {
	GDB *gorm.DB
}

type Job struct {
	Kind, Target, Revision string
	id                     string
	failures               int
}

func (q Queue) gormDB() (*gorm.DB, error) {
	if q.GDB == nil {
		return nil, errors.New("jobs queue requires non-nil *gorm.DB")
	}
	return q.GDB, nil
}

// Schedule preserves an outstanding lease. Equal revisions are idempotent, so
// polling a directory cannot postpone a pending retry or rewrite a live job.
// A manual request brings a job forward only when nobody owns it.
func (q Queue) Schedule(ctx context.Context, kind, target, revision string, due time.Time, manual bool) error {
	gdb, err := q.gormDB()
	if err != nil {
		return err
	}
	force := 0
	if manual {
		force = 1
	}
	rec := controldb.VBotJobRecord{
		Kind:     kind,
		Target:   target,
		Revision: revision,
		DueMs:    due.UnixMilli(),
	}
	return gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "kind"}, {Name: "target"}},
			DoUpdates: clause.Assignments(map[string]any{
				"revision": gorm.Expr("excluded.revision"),
				"due_ms":   gorm.Expr("excluded.due_ms"),
				"failures": 0,
			}),
			Where: clause.Where{Exprs: []clause.Expression{
				gorm.Expr("(vbot_jobs.revision <> excluded.revision AND ? = 0) OR (? = 1 AND vbot_jobs.lease_until_ms <= excluded.due_ms)", force, force),
			}},
		}).
		Create(&rec).Error
}

func (q Queue) Due(ctx context.Context, kind string, now time.Time, limit int) ([]string, error) {
	gdb, err := q.gormDB()
	if err != nil {
		return nil, err
	}
	nowMs := now.UnixMilli()
	var targets []string
	err = gdb.WithContext(ctx).
		Model(&controldb.VBotJobRecord{}).
		Where("kind = ? AND due_ms > 0 AND due_ms <= ? AND lease_until_ms <= ?", kind, nowMs, nowMs).
		Order("due_ms, target").
		Limit(limit).
		Pluck("target", &targets).Error
	return targets, err
}

func (q Queue) Claim(ctx context.Context, kind, target string, now time.Time) (Job, bool, error) {
	gdb, err := q.gormDB()
	if err != nil {
		return Job{}, false, err
	}
	nowMs := now.UnixMilli()
	leaseID := uuid.NewString()
	var claimed []controldb.VBotJobRecord
	res := gdb.WithContext(ctx).
		Model(&claimed).
		Clauses(clause.Returning{Columns: []clause.Column{{Name: "revision"}, {Name: "failures"}}}).
		Where("kind = ? AND target = ? AND due_ms > 0 AND due_ms <= ? AND lease_until_ms <= ?", kind, target, nowMs, nowMs).
		Updates(map[string]any{
			"lease_id":       leaseID,
			"lease_until_ms": now.Add(lease).UnixMilli(),
		})
	if res.Error != nil {
		return Job{}, false, res.Error
	}
	if len(claimed) == 0 {
		return Job{}, false, nil
	}
	return Job{
		Kind:     kind,
		Target:   target,
		Revision: claimed[0].Revision,
		id:       leaseID,
		failures: claimed[0].Failures,
	}, true, nil
}

// Finish releases only this lease. Preserve a newer debounce deadline if
// another conversation finished during the model call. A zero due time is idle.
func (q Queue) Finish(ctx context.Context, j Job, now time.Time, result string, failed bool) error {
	gdb, err := q.gormDB()
	if err != nil {
		return err
	}
	failures := 0
	var due int64
	if failed {
		failures = j.failures + 1
		due = now.Add(min(30*time.Minute, time.Minute<<min(j.failures, 5))).UnixMilli()
	}
	res := gdb.WithContext(ctx).
		Model(&controldb.VBotJobRecord{}).
		Where("kind = ? AND target = ? AND lease_id = ? AND lease_until_ms > ?", j.Kind, j.Target, j.id, now.UnixMilli()).
		Updates(map[string]any{
			"lease_id":       "",
			"lease_until_ms": 0,
			"result_json":    result,
			"due_ms":         gorm.Expr("CASE WHEN revision = ? THEN ? ELSE due_ms END", j.Revision, due),
			"failures":       gorm.Expr("CASE WHEN revision = ? THEN ? ELSE failures END", j.Revision, failures),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrLost
	}
	return nil
}

func (q Queue) Result(ctx context.Context, kind, target string) (string, error) {
	gdb, err := q.gormDB()
	if err != nil {
		return "", err
	}
	var rec controldb.VBotJobRecord
	err = gdb.WithContext(ctx).
		Select("result_json").
		Where("kind = ? AND target = ?", kind, target).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	return rec.ResultJSON, err
}
