// Package jobs coordinates debounced background work across replicas.
// A job's revision identifies its input. The lease identifies one attempt.
package jobs

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

const (
	Memory  = "memory"
	Hub     = "hub"
	Timeout = 2 * time.Minute
	lease   = Timeout + 30*time.Second
)

var ErrLost = errors.New("background job lease expired")

type Queue struct{ DB *sql.DB }

type Job struct {
	Kind, Target, Revision string
	id                     string
	failures               int
}

// Schedule preserves an outstanding lease. Equal revisions are idempotent, so
// polling a directory cannot postpone a pending retry or rewrite a live job.
// A manual request brings a job forward only when nobody owns it.
func (q Queue) Schedule(ctx context.Context, kind, target, revision string, due time.Time, manual bool) error {
	force := 0
	if manual {
		force = 1
	}
	_, err := q.DB.ExecContext(ctx, `INSERT INTO vbot_jobs(kind,target,revision,due_ms) VALUES ($1,$2,$3,$4)
 ON CONFLICT (kind,target) DO UPDATE SET revision=excluded.revision,due_ms=excluded.due_ms,failures=0
 WHERE (vbot_jobs.revision<>excluded.revision AND $5=0) OR ($6=1 AND vbot_jobs.lease_until_ms<=excluded.due_ms)`,
		kind, target, revision, due.UnixMilli(), force, force)
	return err
}

func (q Queue) Due(ctx context.Context, kind string, now time.Time, limit int) ([]string, error) {
	rows, err := q.DB.QueryContext(ctx, `SELECT target FROM vbot_jobs WHERE kind=$1 AND due_ms>0 AND due_ms<=$2 AND lease_until_ms<=$3 ORDER BY due_ms,target LIMIT $4`, kind, now.UnixMilli(), now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		targets = append(targets, key)
	}
	return targets, rows.Err()
}

func (q Queue) Claim(ctx context.Context, kind, target string, now time.Time) (Job, bool, error) {
	j := Job{Kind: kind, Target: target, id: uuid.NewString()}
	err := q.DB.QueryRowContext(ctx, `UPDATE vbot_jobs SET lease_id=$1,lease_until_ms=$2
 WHERE kind=$3 AND target=$4 AND due_ms>0 AND due_ms<=$5 AND lease_until_ms<=$6 RETURNING revision,failures`,
		j.id, now.Add(lease).UnixMilli(), kind, target, now.UnixMilli(), now.UnixMilli()).Scan(&j.Revision, &j.failures)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}
	return j, err == nil, err
}

// Finish releases only this lease. Preserve a newer debounce deadline if
// another conversation finished during the model call. A zero due time is idle.
func (q Queue) Finish(ctx context.Context, j Job, now time.Time, result string, failed bool) error {
	failures := 0
	var due int64
	if failed {
		failures = j.failures + 1
		due = now.Add(min(30*time.Minute, time.Minute<<min(j.failures, 5))).UnixMilli()
	}
	r, err := q.DB.ExecContext(ctx, `UPDATE vbot_jobs SET lease_id='',lease_until_ms=0,result_json=$1,
 due_ms=CASE WHEN revision=$2 THEN $3 ELSE due_ms END,
 failures=CASE WHEN revision=$4 THEN $5 ELSE failures END
 WHERE kind=$6 AND target=$7 AND lease_id=$8 AND lease_until_ms>$9`,
		result, j.Revision, due, j.Revision, failures, j.Kind, j.Target, j.id, now.UnixMilli())
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n != 1 {
		return ErrLost
	}
	return err
}

func (q Queue) Result(ctx context.Context, kind, target string) (string, error) {
	var raw string
	err := q.DB.QueryRowContext(ctx, `SELECT result_json FROM vbot_jobs WHERE kind=$1 AND target=$2`, kind, target).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return raw, err
}
