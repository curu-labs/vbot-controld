package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/tenant"
)

type scheduleCreateArgs struct {
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr"`
	IntervalMinutes int    `json:"interval_minutes"`
	OnceAt          string `json:"once_at"`
	AfterMinutes    int    `json:"after_minutes"`
	OnceAtMs        int64  `json:"once_at_ms"`
	Prompt          string `json:"prompt"`
}

type parsedScheduleCreate struct {
	input       bot.SaveScheduleInput
	reason      string
	cadenceText string
}

type scheduleUpdateArgs struct {
	ScheduleID      string `json:"schedule_id"`
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr"`
	IntervalMinutes int    `json:"interval_minutes"`
	OnceAt          string `json:"once_at"`
	AfterMinutes    int    `json:"after_minutes"`
	OnceAtMs        int64  `json:"once_at_ms"`
	Prompt          string `json:"prompt"`
	Enabled         *bool  `json:"enabled"`
}

func (cp *ControlPlane) prepareScheduleTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error) {
	switch toolName {
	case office.ToolScheduleList:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		parsed, perr := parseScheduleCreateArgs(prof.BotID, rawArgs, time.Now())
		if perr != nil {
			return true, "", "", nil, perr
		}
		existing, _ := bots.ListSchedules(ctx, caller, prof.BotID)
		if len(existing) >= bot.MaxSchedulesPerBot {
			return true, "", "", nil, fmt.Errorf("已有 %d 个定时任务（上限 %d 个），请先删除不需要的旧任务", len(existing), bot.MaxSchedulesPerBot)
		}
		preview := map[string]any{
			"kind":        "schedule_create",
			"title":       parsed.input.Name,
			"description": parsed.cadenceText,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, parsed.reason, preview, nil

	case office.ToolScheduleUpdate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		schedID, err := parseScheduleTargetID(rawArgs)
		if err != nil {
			return true, "", "", nil, err
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return true, "", "", nil, fmt.Errorf("未找到定时任务 %s，请先用 schedule_list 查询", schedID)
		}
		parsed, perr := parseScheduleUpdateArgs(existing, rawArgs, time.Now())
		if perr != nil {
			return true, "", "", nil, perr
		}
		preview := map[string]any{
			"kind":        "schedule_update",
			"title":       parsed.input.Name,
			"description": parsed.cadenceText,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, parsed.reason, preview, nil

	case office.ToolScheduleDelete:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", "", nil, errors.New("bot store unavailable")
		}
		schedID, remID, err := parseScheduleDeleteArgs(rawArgs)
		if err != nil {
			return true, "", "", nil, err
		}
		if remID != "" {
			if cp.Agent == nil {
				return true, "", "", nil, errors.New("reminder store unavailable")
			}
			items, ierr := cp.Agent.Store().PendingInbox(ctx, sessionID)
			if ierr != nil {
				return true, "", "", nil, ierr
			}
			for _, it := range items {
				if it.Kind == agent.KindReminder && it.ID == remID {
					atStr := time.UnixMilli(it.DeliverAtMs).In(time.Local).Format("2006-01-02 15:04")
					note := strings.TrimSpace(it.Text)
					if note == "" {
						note = remID
					}
					preview := map[string]any{
						"kind":        "schedule_delete",
						"title":       note,
						"description": "一次性提醒 · " + atStr,
						"bot_id":      prof.BotID,
					}
					return true, policy.VerdictAsk, fmt.Sprintf("取消一次性提醒「%s」（%s）", note, atStr), preview, nil
				}
			}
			return true, "", "", nil, fmt.Errorf("未找到待触发提醒 %s，可能已触发或已取消", remID)
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return true, "", "", nil, fmt.Errorf("未找到定时任务 %s，请先用 schedule_list 查询", schedID)
		}
		cadence := describeScheduleCadence(existing)
		preview := map[string]any{
			"kind":        "schedule_delete",
			"title":       existing.Name,
			"description": cadence,
			"bot_id":      prof.BotID,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("删除定时任务「%s」（%s）", existing.Name, cadence), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeScheduleTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (handled bool, output string, isError bool, taint bool, err error) {
	switch toolName {
	case office.ToolScheduleList:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		scheds, serr := bots.ListSchedules(ctx, caller, prof.BotID)
		if serr != nil {
			return true, "", true, false, serr
		}
		var reminders []agent.InboxItem
		if cp.Agent != nil && sessionID != "" {
			if items, ierr := cp.Agent.Store().PendingInbox(ctx, sessionID); ierr == nil {
				nowMs := time.Now().UnixMilli()
				for _, it := range items {
					if it.Kind == agent.KindReminder && it.DeliverAtMs > nowMs {
						reminders = append(reminders, it)
					}
				}
			}
		}
		if len(scheds) == 0 && len(reminders) == 0 {
			return true, "当前没有任何定时任务或待触发提醒。", false, false, nil
		}
		var sb strings.Builder
		if len(scheds) > 0 {
			fmt.Fprintf(&sb, "定时任务 / 例行工作（%d 个）：\n", len(scheds))
			for _, sc := range scheds {
				status := "已启用"
				if !sc.Enabled {
					if sc.OnceAtMs > 0 && sc.LastStatus == "triggered" {
						status = "已完成"
					} else {
						status = "已暂停"
					}
				}
				nextStr := "—"
				if sc.Enabled && sc.NextRunMs > 0 {
					nextStr = time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
				}
				fmt.Fprintf(&sb, "- [%s] %s（%s｜%s｜下次执行：%s）\n  指令：%s\n",
					sc.ScheduleID, sc.Name, describeScheduleCadence(sc), status, nextStr, sc.Prompt)
			}
		}
		if len(reminders) > 0 {
			if sb.Len() > 0 {
				sb.WriteString("\n")
			}
			fmt.Fprintf(&sb, "待触发的一次性提醒（%d 条）：\n", len(reminders))
			for _, it := range reminders {
				atStr := time.UnixMilli(it.DeliverAtMs).In(time.Local).Format("2006-01-02 15:04")
				fmt.Fprintf(&sb, "- [%s] %s（触发时间：%s）\n", it.ID, strings.TrimSpace(it.Text), atStr)
			}
		}
		return true, strings.TrimSpace(sb.String()), false, false, nil

	case office.ToolScheduleCreate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		now := time.Now()
		parsed, err := parseScheduleCreateArgs(prof.BotID, rawArgs, now)
		if err != nil {
			return true, "", true, false, err
		}
		sc, serr := bots.SaveSchedule(ctx, caller, parsed.input, now)
		if serr != nil {
			return true, "", true, false, serr
		}
		nextStr := time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
		return true, fmt.Sprintf("已创建定时任务「%s」（ID: %s），下次执行时间：%s。用户可在「例行工作」中查看或管理。", sc.Name, sc.ScheduleID, nextStr), false, false, nil

	case office.ToolScheduleUpdate:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		schedID, err := parseScheduleTargetID(rawArgs)
		if err != nil {
			return true, "", true, false, err
		}
		existing, err := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if err != nil {
			return true, "", true, false, fmt.Errorf("未找到定时任务 %s", schedID)
		}
		now := time.Now()
		parsed, err := parseScheduleUpdateArgs(existing, rawArgs, now)
		if err != nil {
			return true, "", true, false, err
		}
		sc, serr := bots.SaveSchedule(ctx, caller, parsed.input, now)
		if serr != nil {
			return true, "", true, false, serr
		}
		if !sc.Enabled {
			return true, fmt.Sprintf("已更新定时任务「%s」（ID: %s），当前状态：已暂停。", sc.Name, sc.ScheduleID), false, false, nil
		}
		nextStr := time.UnixMilli(sc.NextRunMs).In(time.Local).Format("2006-01-02 15:04")
		return true, fmt.Sprintf("已更新定时任务「%s」（ID: %s），调度：%s，下次执行时间：%s。", sc.Name, sc.ScheduleID, describeScheduleCadence(sc), nextStr), false, false, nil

	case office.ToolScheduleDelete:
		bots := cp.ensureBotStore()
		if bots == nil {
			return true, "", true, false, errors.New("bot store unavailable")
		}
		schedID, remID, err := parseScheduleDeleteArgs(rawArgs)
		if err != nil {
			return true, "", true, false, err
		}
		if remID != "" {
			if cp.Agent == nil {
				return true, "", true, false, errors.New("reminder store unavailable")
			}
			removed, cerr := cp.Agent.Store().CancelInbox(ctx, sessionID, []string{remID})
			if cerr != nil {
				return true, "", true, false, cerr
			}
			if len(removed) == 0 {
				return true, fmt.Sprintf("提醒 %s 已不存在或已触发。", remID), false, false, nil
			}
			cp.emitEvent(ctx, sessionID, "", api.EventMessagesCancelled, api.MessagesCancelled{InboxIDs: removed})
			return true, fmt.Sprintf("已取消一次性提醒（ID: %s）。", remID), false, false, nil
		}
		existing, gerr := bots.GetSchedule(ctx, caller, prof.BotID, schedID)
		if gerr != nil {
			return true, "", true, false, fmt.Errorf("未找到定时任务 %s", schedID)
		}
		if derr := bots.DeleteSchedule(ctx, caller, prof.BotID, schedID); derr != nil {
			return true, "", true, false, derr
		}
		return true, fmt.Sprintf("已删除定时任务「%s」（ID: %s）。", existing.Name, schedID), false, false, nil
	}
	return false, "", false, false, nil
}

func describeScheduleCadence(sc bot.Schedule) string {
	switch {
	case strings.TrimSpace(sc.CronExpr) != "":
		return "Cron " + strings.TrimSpace(sc.CronExpr)
	case sc.IntervalMinutes > 0:
		return fmt.Sprintf("每 %d 分钟", sc.IntervalMinutes)
	case sc.OnceAtMs > 0:
		return "仅一次 · " + time.UnixMilli(sc.OnceAtMs).In(time.Local).Format("2006-01-02 15:04")
	default:
		return "定时任务"
	}
}

func parseScheduleTargetID(rawArgs json.RawMessage) (string, error) {
	var p struct {
		ScheduleID string `json:"schedule_id"`
		ID         string `json:"id"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return "", fmt.Errorf("invalid schedule arguments: %w", err)
	}
	id := strings.TrimSpace(p.ScheduleID)
	if id == "" {
		id = strings.TrimSpace(p.ID)
	}
	if id == "" {
		return "", errors.New("schedule_id is required")
	}
	return id, nil
}

func parseScheduleDeleteArgs(rawArgs json.RawMessage) (scheduleID, reminderID string, err error) {
	var p struct {
		ScheduleID string `json:"schedule_id"`
		ReminderID string `json:"reminder_id"`
		InboxID    string `json:"inbox_id"`
		ID         string `json:"id"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return "", "", fmt.Errorf("invalid schedule_delete arguments: %w", err)
	}
	remID := strings.TrimSpace(p.ReminderID)
	if remID == "" {
		remID = strings.TrimSpace(p.InboxID)
	}
	schedID := strings.TrimSpace(p.ScheduleID)
	if schedID == "" && remID == "" {
		schedID = strings.TrimSpace(p.ID)
	}
	if remID == "" && strings.HasPrefix(schedID, "in_") {
		remID = schedID
		schedID = ""
	}
	if schedID == "" && remID == "" {
		return "", "", errors.New("schedule_id or reminder_id is required for schedule_delete")
	}
	return schedID, remID, nil
}

func parseScheduleOnceTime(raw string, loc *time.Location) (time.Time, error) {
	if loc == nil {
		loc = time.Local
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.In(loc), nil
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
	} {
		if t, err := time.ParseInLocation(layout, raw, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid once_at %q: expected YYYY-MM-DD HH:MM or RFC3339", raw)
}

func parseScheduleCreateArgs(botID string, rawArgs json.RawMessage, now time.Time) (parsedScheduleCreate, error) {
	var p scheduleCreateArgs
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return parsedScheduleCreate{}, fmt.Errorf("invalid schedule_create arguments: %w", err)
	}
	promptText := strings.TrimSpace(p.Prompt)
	if promptText == "" {
		return parsedScheduleCreate{}, errors.New("prompt is required for schedule_create")
	}
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = "定时任务"
	}

	cronExpr := strings.TrimSpace(p.CronExpr)
	onceAt := strings.TrimSpace(p.OnceAt)
	hasCron := cronExpr != ""
	hasInterval := p.IntervalMinutes != 0
	hasOnce := onceAt != "" || p.AfterMinutes != 0 || p.OnceAtMs != 0

	modes := 0
	if hasCron {
		modes++
	}
	if hasInterval {
		modes++
	}
	if hasOnce {
		modes++
	}
	if modes == 0 {
		return parsedScheduleCreate{}, errors.New("specify cron_expr, interval_minutes, or once_at/after_minutes for schedule_create")
	}
	if modes > 1 {
		return parsedScheduleCreate{}, errors.New("specify only one schedule mode: cron_expr, interval_minutes, or once_at/after_minutes")
	}

	in := bot.SaveScheduleInput{
		BotID:  botID,
		Name:   name,
		Prompt: promptText,
	}

	switch {
	case hasCron:
		if _, err := bot.ValidateCronMinGap(cronExpr, now); err != nil {
			return parsedScheduleCreate{}, fmt.Errorf("invalid cron_expr: %w", err)
		}
		in.CronExpr = cronExpr
		cadence := "Cron " + cronExpr
		return parsedScheduleCreate{
			input:       in,
			reason:      fmt.Sprintf("创建定时任务「%s」（%s）", name, cadence),
			cadenceText: cadence,
		}, nil

	case hasInterval:
		if p.IntervalMinutes < 3 {
			return parsedScheduleCreate{}, errors.New("interval_minutes must be >= 3")
		}
		in.IntervalMinutes = p.IntervalMinutes
		cadence := fmt.Sprintf("每 %d 分钟", p.IntervalMinutes)
		return parsedScheduleCreate{
			input:       in,
			reason:      fmt.Sprintf("创建定时任务「%s」（%s）", name, cadence),
			cadenceText: cadence,
		}, nil

	default:
		var at time.Time
		fromAfterMinutes := false
		switch {
		case onceAt != "":
			parsed, err := parseScheduleOnceTime(onceAt, now.Location())
			if err != nil {
				return parsedScheduleCreate{}, err
			}
			at = parsed
		case p.OnceAtMs != 0:
			if p.OnceAtMs <= 0 {
				return parsedScheduleCreate{}, errors.New("once_at_ms must be positive")
			}
			at = time.UnixMilli(p.OnceAtMs).In(now.Location())
		default:
			if p.AfterMinutes < 1 {
				return parsedScheduleCreate{}, errors.New("after_minutes must be >= 1")
			}
			at = now.Add(time.Duration(p.AfterMinutes) * time.Minute)
			fromAfterMinutes = true
		}
		if !at.After(now) {
			return parsedScheduleCreate{}, fmt.Errorf("scheduled time %s must be in the future", at.Format("2006-01-02 15:04"))
		}
		in.OnceAtMs = at.UnixMilli()
		cadence := "仅一次 · " + at.Format("2006-01-02 15:04")
		reason := fmt.Sprintf("创建一次性定时任务「%s」（%s）", name, at.Format("2006-01-02 15:04"))
		if fromAfterMinutes {
			cadence = fmt.Sprintf("%d 分钟后（约 %s）", p.AfterMinutes, at.Format("15:04"))
			reason = fmt.Sprintf("创建一次性定时任务「%s」（%d 分钟后，约 %s）", name, p.AfterMinutes, at.Format("2006-01-02 15:04"))
		}
		return parsedScheduleCreate{
			input:       in,
			reason:      reason,
			cadenceText: cadence,
		}, nil
	}
}

func parseScheduleUpdateArgs(existing bot.Schedule, rawArgs json.RawMessage, now time.Time) (parsedScheduleCreate, error) {
	var p scheduleUpdateArgs
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return parsedScheduleCreate{}, fmt.Errorf("invalid schedule_update arguments: %w", err)
	}
	name := existing.Name
	if s := strings.TrimSpace(p.Name); s != "" {
		name = s
	}
	promptText := existing.Prompt
	if s := strings.TrimSpace(p.Prompt); s != "" {
		promptText = s
	}
	enabled := existing.Enabled
	if p.Enabled != nil {
		enabled = *p.Enabled
	}

	cronExpr := strings.TrimSpace(p.CronExpr)
	onceAt := strings.TrimSpace(p.OnceAt)
	hasCron := cronExpr != ""
	hasInterval := p.IntervalMinutes != 0
	hasOnce := onceAt != "" || p.AfterMinutes != 0 || p.OnceAtMs != 0

	modes := 0
	if hasCron {
		modes++
	}
	if hasInterval {
		modes++
	}
	if hasOnce {
		modes++
	}
	if modes > 1 {
		return parsedScheduleCreate{}, errors.New("specify only one schedule mode when updating: cron_expr, interval_minutes, or once_at/after_minutes")
	}

	in := bot.SaveScheduleInput{
		ScheduleID: existing.ScheduleID,
		BotID:      existing.BotID,
		Name:       name,
		Prompt:     promptText,
		Enabled:    &enabled,
	}

	var cadence string
	switch {
	case hasCron:
		if _, err := bot.ValidateCronMinGap(cronExpr, now); err != nil {
			return parsedScheduleCreate{}, fmt.Errorf("invalid cron_expr: %w", err)
		}
		in.CronExpr = cronExpr
		cadence = "Cron " + cronExpr
	case hasInterval:
		if p.IntervalMinutes < 3 {
			return parsedScheduleCreate{}, errors.New("interval_minutes must be >= 3")
		}
		in.IntervalMinutes = p.IntervalMinutes
		cadence = fmt.Sprintf("每 %d 分钟", p.IntervalMinutes)
	case hasOnce:
		var at time.Time
		switch {
		case onceAt != "":
			parsed, err := parseScheduleOnceTime(onceAt, now.Location())
			if err != nil {
				return parsedScheduleCreate{}, err
			}
			at = parsed
		case p.OnceAtMs != 0:
			if p.OnceAtMs <= 0 {
				return parsedScheduleCreate{}, errors.New("once_at_ms must be positive")
			}
			at = time.UnixMilli(p.OnceAtMs).In(now.Location())
		default:
			if p.AfterMinutes < 1 {
				return parsedScheduleCreate{}, errors.New("after_minutes must be >= 1")
			}
			at = now.Add(time.Duration(p.AfterMinutes) * time.Minute)
		}
		if !at.After(now) {
			return parsedScheduleCreate{}, fmt.Errorf("scheduled time %s must be in the future", at.Format("2006-01-02 15:04"))
		}
		in.OnceAtMs = at.UnixMilli()
		cadence = "仅一次 · " + at.Format("2006-01-02 15:04")
	default:
		in.CronExpr = existing.CronExpr
		in.IntervalMinutes = existing.IntervalMinutes
		in.OnceAtMs = existing.OnceAtMs
		if in.OnceAtMs > 0 && in.OnceAtMs <= now.UnixMilli() {
			return parsedScheduleCreate{}, errors.New("该一次性任务时间已过，请提供新的 once_at / after_minutes 或改用周期调度")
		}
		cadence = describeScheduleCadence(existing)
	}

	stateLabel := "启用"
	if !enabled {
		stateLabel = "暂停"
	}
	cadenceWithState := cadence
	if p.Enabled != nil {
		cadenceWithState = cadence + " · " + stateLabel
	}
	return parsedScheduleCreate{
		input:       in,
		reason:      fmt.Sprintf("修改定时任务「%s」（%s）", name, cadenceWithState),
		cadenceText: cadenceWithState,
	}, nil
}
