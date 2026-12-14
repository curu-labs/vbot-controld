package bot

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

type SaveScheduleInput struct {
	ScheduleID      string `json:"schedule_id,omitempty"`
	BotID           string `json:"bot_id"`
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	OnceAtMs        int64  `json:"once_at_ms,omitempty"`
	Prompt          string `json:"prompt"`
	Enabled         *bool  `json:"enabled,omitempty"`
}

// RoutineDeliverFunc hands a due routine to its employee.
type RoutineDeliverFunc func(ctx context.Context, sessionID, runnerID, name, prompt string) error

const (
	scheduleClaimLeaseMs       = 60_000
	maxScheduleDeliveryRetries = 5
)

// ValidateCronMinGap ensures a 5-field cron expression never fires twice within `MinScheduleGapMs` (3 minutes),
// catching intra-hour bursts like `0,1 9 * * *` even when evaluated after 09:01.
func ValidateCronMinGap(cronExpr string, from time.Time) (time.Time, error) {
	first, err := NextCronTick(cronExpr, from)
	if err != nil {
		return time.Time{}, err
	}
	prev := first
	for i := 0; i < 8; i++ {
		nxt, err := NextCronTick(cronExpr, prev)
		if err != nil {
			return time.Time{}, err
		}
		if nxt.Sub(prev).Milliseconds() < MinScheduleGapMs {
			return time.Time{}, fmt.Errorf("%w: cron interval must be at least 3 minutes", ErrInvalidSchedule)
		}
		prev = nxt
	}
	return first, nil
}

// SaveSchedule creates or updates a Bot schedule (`cron`, `interval_minutes`, or `once_at_ms`),
// enforcing the >= 3-minute gap rule from `bot-lite`.
func (s *SQLStore) SaveSchedule(ctx context.Context, caller tenant.Principal, in SaveScheduleInput, now time.Time) (Schedule, error) {
	b, err := s.GetBot(ctx, caller, in.BotID)
	if err != nil {
		return Schedule{}, err
	}
	promptText := strings.TrimSpace(in.Prompt)
	if promptText == "" {
		return Schedule{}, fmt.Errorf("%w: prompt cannot be empty", ErrInvalidSchedule)
	}
	cronExpr := strings.TrimSpace(in.CronExpr)
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var nextMs int64
	switch {
	case cronExpr != "":
		t1, err := ValidateCronMinGap(cronExpr, now)
		if err != nil {
			return Schedule{}, err
		}
		nextMs = t1.UnixMilli()
	case in.IntervalMinutes > 0:
		if in.IntervalMinutes < 3 {
			return Schedule{}, fmt.Errorf("%w: interval_minutes must be >= 3", ErrInvalidSchedule)
		}
		nextMs = now.Add(time.Duration(in.IntervalMinutes) * time.Minute).UnixMilli()
	case in.OnceAtMs > 0:
		if in.OnceAtMs <= now.UnixMilli() {
			return Schedule{}, fmt.Errorf("%w: once_at_ms must be in the future", ErrInvalidSchedule)
		}
		nextMs = in.OnceAtMs
	default:
		return Schedule{}, fmt.Errorf("%w: specify cron_expr, interval_minutes, or once_at_ms", ErrInvalidSchedule)
	}

	schedID := strings.TrimSpace(in.ScheduleID)
	if schedID == "" {
		schedID = "sched_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "例行任务"
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	nowMs := now.UnixMilli()

	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_schedules (schedule_id, bot_id, org_id, user_id, name, cron_expr, interval_minutes, once_at_ms, prompt, enabled, next_run_ms, last_run_ms, last_status, created_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)
			ON CONFLICT (schedule_id) DO UPDATE SET
				bot_id = EXCLUDED.bot_id,
				name = EXCLUDED.name,
				cron_expr = EXCLUDED.cron_expr,
				interval_minutes = EXCLUDED.interval_minutes,
				once_at_ms = EXCLUDED.once_at_ms,
				prompt = EXCLUDED.prompt,
				enabled = EXCLUDED.enabled,
				next_run_ms = EXCLUDED.next_run_ms,
				claim_until_ms = 0,
				retry_count = 0
			WHERE bot_schedules.org_id = EXCLUDED.org_id AND bot_schedules.user_id = EXCLUDED.user_id`),
		schedID, b.BotID, caller.OrgID, caller.UserID, name, cronExpr, in.IntervalMinutes, in.OnceAtMs,
		promptText, enInt, nextMs, nowMs,
	)
	if err != nil {
		return Schedule{}, err
	}
	if rows, rerr := res.RowsAffected(); rerr == nil && rows == 0 {
		return Schedule{}, tenant.ErrForbidden
	}
	return Schedule{
		ScheduleID:      schedID,
		BotID:           b.BotID,
		OrgID:           caller.OrgID,
		UserID:          caller.UserID,
		Name:            name,
		CronExpr:        cronExpr,
		IntervalMinutes: in.IntervalMinutes,
		OnceAtMs:        in.OnceAtMs,
		Prompt:          promptText,
		Enabled:         enabled,
		NextRunMs:       nextMs,
		CreatedAtMs:     nowMs,
	}, nil
}

func (s *SQLStore) ListSchedules(ctx context.Context, caller tenant.Principal, botID string) ([]Schedule, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT schedule_id, bot_id, org_id, user_id, name, cron_expr, interval_minutes, once_at_ms, prompt, enabled, next_run_ms, last_run_ms, last_status, created_at_ms FROM bot_schedules WHERE bot_id = ? ORDER BY created_at_ms ASC`),
		botID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Schedule
	for rows.Next() {
		var sc Schedule
		var en int
		if err := rows.Scan(
			&sc.ScheduleID, &sc.BotID, &sc.OrgID, &sc.UserID, &sc.Name,
			&sc.CronExpr, &sc.IntervalMinutes, &sc.OnceAtMs, &sc.Prompt,
			&en, &sc.NextRunMs, &sc.LastRunMs, &sc.LastStatus, &sc.CreatedAtMs,
		); err != nil {
			return nil, err
		}
		sc.Enabled = en != 0
		out = append(out, sc)
	}
	if out == nil {
		out = []Schedule{}
	}
	return out, rows.Err()
}

func (s *SQLStore) DeleteSchedule(ctx context.Context, caller tenant.Principal, botID, scheduleID string) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`DELETE FROM bot_schedules WHERE bot_id = ? AND schedule_id = ?`),
		botID, scheduleID,
	)
	return err
}

// DispatchDue claims due routines (multi-pod safe) and hands each to deliver:
//   - Missed multiple cron/interval ticks while offline catch up at most once.
//   - Transient deliver failures retry with bounded exponential backoff.
func (s *SQLStore) DispatchDue(ctx context.Context, now time.Time, deliver RoutineDeliverFunc) int {
	if s == nil || deliver == nil {
		return 0
	}
	nowMs := now.UnixMilli()
	claimUntil := nowMs + scheduleClaimLeaseMs
	fired := 0

	// 1. Due schedules (ordered oldest-first)
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT s.schedule_id, s.bot_id, s.name, s.cron_expr, s.interval_minutes, s.once_at_ms, s.prompt, s.next_run_ms, s.retry_count, b.session_id, b.runner_id
			FROM bot_schedules s JOIN bots b ON s.bot_id = b.bot_id
			WHERE s.enabled = 1 AND s.next_run_ms <= ? AND s.claim_until_ms <= ?
			ORDER BY s.next_run_ms ASC LIMIT 20`),
		nowMs, nowMs,
	)
	if err == nil {
		type dueSched struct {
			id, botID, name, cronExpr, prompt, sessionID, runnerID string
			intervalMin, retryCount                                int
			onceMs, nextRunMs                                      int64
		}
		var list []dueSched
		for rows.Next() {
			var d dueSched
			if err := rows.Scan(&d.id, &d.botID, &d.name, &d.cronExpr, &d.intervalMin, &d.onceMs, &d.prompt, &d.nextRunMs, &d.retryCount, &d.sessionID, &d.runnerID); err == nil {
				list = append(list, d)
			}
		}
		rows.Close()

		for _, d := range list {
			// Phase 1: Atomic SQL claim lease so only ONE pod dispatches this due tick.
			res, uerr := s.db.ExecContext(
				ctx,
				s.rebind(`UPDATE bot_schedules SET claim_until_ms = ?
					WHERE schedule_id = ? AND enabled = 1 AND next_run_ms = ? AND claim_until_ms <= ?`),
				claimUntil, d.id, d.nextRunMs, nowMs,
			)
			if uerr != nil {
				continue
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}

			var nextMs int64
			nextEnabled := 1
			if d.cronExpr != "" {
				if nxt, cerr := NextCronTick(d.cronExpr, now); cerr == nil {
					nextMs = nxt.UnixMilli()
				} else {
					nextEnabled = 0
					nextMs = nowMs + 86400_000
				}
			} else if d.intervalMin >= 3 {
				nextMs = now.Add(time.Duration(d.intervalMin) * time.Minute).UnixMilli()
			} else {
				nextEnabled = 0
				nextMs = d.onceMs
			}

			if err := deliver(ctx, d.sessionID, d.runnerID, d.name, d.prompt); err != nil {
				attempts := d.retryCount + 1
				backoffMs := int64(30_000) << (attempts - 1)
				retryAtMs := nowMs + backoffMs
				if attempts < maxScheduleDeliveryRetries && (nextEnabled == 0 || nextMs <= nowMs || retryAtMs < nextMs) {
					_, _ = s.db.ExecContext(
						ctx,
						s.rebind(`UPDATE bot_schedules SET claim_until_ms = ?, retry_count = ?, last_status = ? WHERE schedule_id = ?`),
						retryAtMs, attempts, fmt.Sprintf("retrying (%d/%d): %s", attempts, maxScheduleDeliveryRetries, err.Error()), d.id,
					)
				} else {
					_, _ = s.db.ExecContext(
						ctx,
						s.rebind(`UPDATE bot_schedules SET next_run_ms = ?, enabled = ?, claim_until_ms = 0, retry_count = 0, last_run_ms = ?, last_status = ? WHERE schedule_id = ?`),
						nextMs, nextEnabled, nowMs, "error: "+err.Error(), d.id,
					)
				}
			} else {
				_, _ = s.db.ExecContext(
					ctx,
					s.rebind(`UPDATE bot_schedules SET next_run_ms = ?, enabled = ?, claim_until_ms = 0, retry_count = 0, last_run_ms = ?, last_status = 'triggered' WHERE schedule_id = ?`),
					nextMs, nextEnabled, nowMs, d.id,
				)
				fired++
			}
		}
	}

	return fired
}

// NextCronTick evaluates standard 5-field cron (`min hour dom month dow`) in local server timezone.
func NextCronTick(expr string, after time.Time) (time.Time, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return time.Time{}, fmt.Errorf("%w: expected 5 cron fields (min hour dom month dow)", ErrInvalidSchedule)
	}
	mins, err := parseCronField(fields[0], 0, 59)
	if err != nil {
		return time.Time{}, err
	}
	hours, err := parseCronField(fields[1], 0, 23)
	if err != nil {
		return time.Time{}, err
	}
	domWild := fields[2] == "*"
	doms, err := parseCronField(fields[2], 1, 31)
	if err != nil {
		return time.Time{}, err
	}
	months, err := parseCronField(fields[3], 1, 12)
	if err != nil {
		return time.Time{}, err
	}
	dowWild := fields[4] == "*"
	dows, err := parseCronField(fields[4], 0, 7)
	if err != nil {
		return time.Time{}, err
	}
	if dows[7] {
		dows[0] = true
	}

	cand := after.Truncate(time.Minute).Add(time.Minute)
	limit := cand.Add(366 * 24 * time.Hour)
	for cand.Before(limit) {
		if !months[int(cand.Month())] {
			cand = time.Date(cand.Year(), cand.Month()+1, 1, 0, 0, 0, 0, cand.Location())
			continue
		}
		domMatch := doms[cand.Day()]
		dowMatch := dows[int(cand.Weekday())]
		dayOK := false
		switch {
		case !domWild && !dowWild:
			dayOK = domMatch || dowMatch
		case !domWild:
			dayOK = domMatch
		case !dowWild:
			dayOK = dowMatch
		default:
			dayOK = true
		}
		if !dayOK {
			cand = time.Date(cand.Year(), cand.Month(), cand.Day()+1, 0, 0, 0, 0, cand.Location())
			continue
		}
		if !hours[cand.Hour()] {
			cand = time.Date(cand.Year(), cand.Month(), cand.Day(), cand.Hour()+1, 0, 0, 0, cand.Location())
			continue
		}
		if !mins[cand.Minute()] {
			cand = cand.Add(time.Minute)
			continue
		}
		return cand, nil
	}
	return time.Time{}, fmt.Errorf("%w: no matching cron tick within 1 year", ErrInvalidSchedule)
}

func parseCronField(spec string, minVal, maxVal int) (map[int]bool, error) {
	allowed := make(map[int]bool, maxVal-minVal+1)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		step := 1
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			s, err := strconv.Atoi(part[slash+1:])
			if err != nil || s <= 0 {
				return nil, fmt.Errorf("%w: invalid step in %q", ErrInvalidSchedule, spec)
			}
			step = s
			part = part[:slash]
		}
		var lo, hi int
		switch {
		case part == "*":
			lo, hi = minVal, maxVal
		case strings.Contains(part, "-"):
			bounds := strings.SplitN(part, "-", 2)
			var err1, err2 error
			lo, err1 = strconv.Atoi(bounds[0])
			hi, err2 = strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || lo < minVal || hi > maxVal || lo > hi {
				return nil, fmt.Errorf("%w: invalid range in %q", ErrInvalidSchedule, spec)
			}
		default:
			v, err := strconv.Atoi(part)
			if err != nil || v < minVal || v > maxVal {
				return nil, fmt.Errorf("%w: invalid value in %q", ErrInvalidSchedule, spec)
			}
			lo, hi = v, v
		}
		for v := lo; v <= hi; v += step {
			allowed[v] = true
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: empty cron field %q", ErrInvalidSchedule, spec)
	}
	return allowed, nil
}
