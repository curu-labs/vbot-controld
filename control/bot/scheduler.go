package bot

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/tenant"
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

type RegisterWakeupInput struct {
	SessionID    string
	EventKind    string // "timer" | "process_exit"
	TargetID     string
	Minutes      int
	Note         string
	OriginPrompt string
}

type TurnTriggerFunc func(ctx context.Context, sessionID, runnerID, prompt string) error

// ProcessExitProbeFunc checks whether a background task on `runnerID` has finished (`exited=true`).
type ProcessExitProbeFunc func(ctx context.Context, runnerID, processID string) (exited bool, exitCode int, notFound bool)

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

// RegisterWakeup records a `wait_for(timer | process_exit)` self-wakeup (`max 5 waiting per session`, `1..1440 min`).
func (s *SQLStore) RegisterWakeup(ctx context.Context, in RegisterWakeupInput, now time.Time) (Wakeup, error) {
	b, ok, err := s.GetBotBySession(ctx, in.SessionID)
	if err != nil {
		return Wakeup{}, err
	}
	if !ok {
		return Wakeup{}, errors.New("wait_for is only supported on persistent Bot sessions")
	}
	if in.EventKind != "timer" && in.EventKind != "process_exit" && in.EventKind != "vcoder_task" {
		return Wakeup{}, errors.New("event must be 'timer', 'process_exit', or 'vcoder_task'")
	}
	if (in.EventKind == "process_exit" || in.EventKind == "vcoder_task") && strings.TrimSpace(in.TargetID) == "" {
		return Wakeup{}, errors.New("process_id (target task id) is required when event='process_exit' or 'vcoder_task'")
	}
	if in.Minutes < 1 || in.Minutes > 1440 {
		return Wakeup{}, errors.New("minutes must be between 1 and 1440 (24 hours)")
	}
	note := strings.TrimSpace(in.Note)
	if note == "" {
		return Wakeup{}, errors.New("note is required so your future self knows what to do upon waking")
	}

	var count int
	if err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT COUNT(1) FROM bot_wakeups WHERE session_id = ? AND status = 'waiting'`),
		in.SessionID,
	).Scan(&count); err != nil {
		return Wakeup{}, err
	}
	if count >= 5 {
		return Wakeup{}, errors.New("maximum 5 concurrent waiting wakeups per Bot reached")
	}

	origin := strings.TrimSpace(in.OriginPrompt)
	if len(origin) > 1500 {
		origin = origin[:1500]
	}
	nowMs := now.UnixMilli()
	w := Wakeup{
		WakeupID:     "wake_" + strings.ReplaceAll(uuid.NewString()[:10], "-", ""),
		BotID:        b.BotID,
		SessionID:    in.SessionID,
		OrgID:        b.OrgID,
		UserID:       b.UserID,
		EventKind:    in.EventKind,
		TargetID:     strings.TrimSpace(in.TargetID),
		Note:         note,
		OriginPrompt: origin,
		DeadlineMs:   now.Add(time.Duration(in.Minutes) * time.Minute).UnixMilli(),
		Status:       "waiting",
		CreatedAtMs:  nowMs,
	}
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_wakeups (wakeup_id, bot_id, session_id, org_id, user_id, event_kind, target_id, note, origin_prompt, deadline_ms, status, created_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'waiting', ?)`),
		w.WakeupID, w.BotID, w.SessionID, w.OrgID, w.UserID, w.EventKind, w.TargetID, w.Note, w.OriginPrompt, w.DeadlineMs, w.CreatedAtMs,
	)
	return w, err
}

func (s *SQLStore) ListWakeups(ctx context.Context, caller tenant.Principal, botID string) ([]Wakeup, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT wakeup_id, bot_id, session_id, org_id, user_id, event_kind, target_id, note, origin_prompt, deadline_ms, status, created_at_ms FROM bot_wakeups WHERE bot_id = ? AND status = 'waiting' ORDER BY deadline_ms ASC`),
		botID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Wakeup
	for rows.Next() {
		var w Wakeup
		if err := rows.Scan(
			&w.WakeupID, &w.BotID, &w.SessionID, &w.OrgID, &w.UserID,
			&w.EventKind, &w.TargetID, &w.Note, &w.OriginPrompt, &w.DeadlineMs, &w.Status, &w.CreatedAtMs,
		); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	if out == nil {
		out = []Wakeup{}
	}
	return out, rows.Err()
}

func (s *SQLStore) CancelWakeup(ctx context.Context, caller tenant.Principal, botID, wakeupID string) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_wakeups SET status = 'cancelled' WHERE bot_id = ? AND wakeup_id = ? AND status = 'waiting'`),
		botID, wakeupID,
	)
	return err
}

// HasActiveProcessWakeupForRunner plugs into `sandbox-provider/service.Manager.SetActivityGuard` so a Machine
// running a background job awaited via `wait_for(event="process_exit")` is exempted from idle sleep.
func (s *SQLStore) HasActiveProcessWakeupForRunner(ctx context.Context, runnerID string) bool {
	if s == nil || strings.TrimSpace(runnerID) == "" {
		return false
	}
	var cnt int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT COUNT(1) FROM bot_wakeups w JOIN bots b ON w.bot_id = b.bot_id WHERE b.runner_id = ? AND w.status = 'waiting' AND w.event_kind = 'process_exit'`),
		runnerID,
	).Scan(&cnt)
	return err == nil && cnt > 0
}

// DispatchDue scans due schedules and wakeups atomically (`missed multiple ticks -> fire once`)
// and triggers turns via `submit`.
func (s *SQLStore) DispatchDue(ctx context.Context, now time.Time, submit TurnTriggerFunc) int {
	return s.DispatchDueWithProbe(ctx, now, nil, submit)
}

// DispatchDueWithProbe implements multi-pod two-phase SQL claim-and-commit delivery for schedules and wakeups:
//   - Missed multiple cron/interval ticks while offline catch up at most once (`NextCronTick(expr, now)`).
//   - Transient `submit` failures (quota contention, waking VM) preserve one-shot and recurring schedules
//     with bounded exponential backoff instead of silently dropping the run.
//   - Optional `probe` wakes `process_exit` waiters as soon as the background task finishes.
func (s *SQLStore) DispatchDueWithProbe(ctx context.Context, now time.Time, probe ProcessExitProbeFunc, submit TurnTriggerFunc) int {
	if s == nil || submit == nil {
		return 0
	}
	nowMs := now.UnixMilli()
	claimUntil := nowMs + scheduleClaimLeaseMs
	fired := 0

	// 1. Due schedules (ordered oldest-first)
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT s.schedule_id, s.bot_id, s.cron_expr, s.interval_minutes, s.once_at_ms, s.prompt, s.next_run_ms, s.retry_count, b.session_id, b.runner_id
			FROM bot_schedules s JOIN bots b ON s.bot_id = b.bot_id
			WHERE s.enabled = 1 AND s.next_run_ms <= ? AND s.claim_until_ms <= ?
			ORDER BY s.next_run_ms ASC LIMIT 20`),
		nowMs, nowMs,
	)
	if err == nil {
		type dueSched struct {
			id, botID, cronExpr, prompt, sessionID, runnerID string
			intervalMin, retryCount                          int
			onceMs, nextRunMs                                int64
		}
		var list []dueSched
		for rows.Next() {
			var d dueSched
			if err := rows.Scan(&d.id, &d.botID, &d.cronExpr, &d.intervalMin, &d.onceMs, &d.prompt, &d.nextRunMs, &d.retryCount, &d.sessionID, &d.runnerID); err == nil {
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

			fullPrompt := fmt.Sprintf("[定时任务]\n%s\n\n（提示：若本次检查无任何新变化或异常需要汇报，请调用 no_update 工具静默结束本轮。）", d.prompt)
			if err := submit(ctx, d.sessionID, d.runnerID, fullPrompt); err != nil {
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

	// 2. Wakeups (`timer` deadline, `process_exit` / `vcoder_task` early resolution via `probe`, or timeout)
	wakeQuery := `SELECT w.wakeup_id, w.session_id, w.event_kind, w.target_id, w.note, w.origin_prompt, w.deadline_ms, w.retry_count, b.runner_id
		FROM bot_wakeups w JOIN bots b ON w.bot_id = b.bot_id
		WHERE w.status = 'waiting' AND w.claim_until_ms <= ? AND (w.deadline_ms <= ?`
	wakeArgs := []any{nowMs, nowMs}
	if probe != nil {
		wakeQuery += ` OR w.event_kind IN ('process_exit', 'vcoder_task')`
	}
	wakeQuery += `) ORDER BY w.deadline_ms ASC LIMIT 20`

	wrows, werr := s.db.QueryContext(ctx, s.rebind(wakeQuery), wakeArgs...)
	if werr == nil {
		type dueWake struct {
			id, sessionID, kind, target, note, origin, runnerID string
			deadlineMs                                          int64
			retryCount                                          int
		}
		var wlist []dueWake
		for wrows.Next() {
			var dw dueWake
			if err := wrows.Scan(&dw.id, &dw.sessionID, &dw.kind, &dw.target, &dw.note, &dw.origin, &dw.deadlineMs, &dw.retryCount, &dw.runnerID); err == nil {
				wlist = append(wlist, dw)
			}
		}
		wrows.Close()

		for _, dw := range wlist {
			header := "[唤醒] 约定的等待时间已到。"
			if dw.kind == "process_exit" {
				if dw.deadlineMs > nowMs {
					if probe == nil || dw.runnerID == "" || dw.target == "" {
						continue
					}
					exited, exitCode, notFound := probe(ctx, dw.runnerID, dw.target)
					if !exited && !notFound {
						continue
					}
					if notFound {
						header = fmt.Sprintf("[唤醒] 后台进程 %s 已不存在（可能已结束或执行器重启），请检查工作区状态。", dw.target)
					} else {
						header = fmt.Sprintf("[唤醒] 后台进程 %s 已结束（退出码：%d），请使用 TaskOutput 查看完整输出。", dw.target, exitCode)
					}
				} else {
					header = fmt.Sprintf("[唤醒] 等待后台进程 %s 已到达最长等待时限（请检查其最新状态）。", dw.target)
				}
			} else if dw.kind == "vcoder_task" {
				if dw.deadlineMs > nowMs {
					if probe == nil || dw.target == "" {
						continue
					}
					ready, code, notFound := probe(ctx, "vcoder_task:"+dw.sessionID, dw.target)
					if !ready && !notFound {
						continue
					}
					switch {
					case notFound:
						header = fmt.Sprintf("[唤醒] VCoder Cloud 编程任务 %s 未找到，请调用 vcoder_task_status 核实。", dw.target)
					case code == 2:
						header = fmt.Sprintf("[唤醒] VCoder Cloud 编程任务 %s 正处于待审批或待确认状态，请调用 vcoder_task_status 查看详情并同步给用户。", dw.target)
					case code != 0:
						header = fmt.Sprintf("[唤醒] VCoder Cloud 编程任务 %s 执行失败或已取消，请调用 vcoder_task_status 查看原因及 Coder Web IDE 现场接手链接。", dw.target)
					default:
						header = fmt.Sprintf("[唤醒] VCoder Cloud 编程任务 %s 已完成，请调用 vcoder_task_status 获取结果摘要与 PR 链接汇报给用户。", dw.target)
					}
				} else {
					header = fmt.Sprintf("[唤醒] 等待 VCoder Cloud 编程任务 %s 已到达最长等待时限，请调用 vcoder_task_status 检查最新状态。", dw.target)
				}
			}

			res, uerr := s.db.ExecContext(
				ctx,
				s.rebind(`UPDATE bot_wakeups SET claim_until_ms = ? WHERE wakeup_id = ? AND status = 'waiting' AND claim_until_ms <= ?`),
				claimUntil, dw.id, nowMs,
			)
			if uerr != nil {
				continue
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}

			msg := fmt.Sprintf("%s\n你之前留下的待办备注：%s", header, dw.note)
			if dw.origin != "" {
				msg += fmt.Sprintf("\n当初的原始请求摘要：%s", dw.origin)
			}
			if err := submit(ctx, dw.sessionID, dw.runnerID, msg); err == nil {
				_, _ = s.db.ExecContext(
					ctx,
					s.rebind(`UPDATE bot_wakeups SET status = 'fired', claim_until_ms = 0 WHERE wakeup_id = ?`),
					dw.id,
				)
				fired++
			} else {
				attempts := dw.retryCount + 1
				if attempts < maxScheduleDeliveryRetries {
					backoffMs := int64(30_000) << (attempts - 1)
					_, _ = s.db.ExecContext(
						ctx,
						s.rebind(`UPDATE bot_wakeups SET claim_until_ms = ?, retry_count = ? WHERE wakeup_id = ?`),
						nowMs+backoffMs, attempts, dw.id,
					)
				} else {
					_, _ = s.db.ExecContext(
						ctx,
						s.rebind(`UPDATE bot_wakeups SET status = 'failed', claim_until_ms = 0, retry_count = ? WHERE wakeup_id = ?`),
						attempts, dw.id,
					)
				}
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
