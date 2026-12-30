package service

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

type AdminMetricsInfo struct {
	TotalUsers       int64 `json:"total_users"`
	DisabledUsers    int64 `json:"disabled_users"`
	AdminUsers       int64 `json:"admin_users"`
	TotalBots        int64 `json:"total_bots"`
	TotalSessions    int64 `json:"total_sessions"`
	ActiveSessions   int64 `json:"active_sessions"`
	OnlineRunners    int64 `json:"online_runners"`
	OnlineCloudVMs   int64 `json:"online_cloud_vms"`
	OnlineDesktops   int64 `json:"online_desktops"`
	PendingActions   int64 `json:"pending_actions"`
	RunningTasks     int64 `json:"running_tasks"`
	EnabledSchedules int64 `json:"enabled_schedules"`
	TodayTokens      int64 `json:"today_tokens"`
	Tokens7d         int64 `json:"tokens_7d"`
	TodayTurns       int64 `json:"today_turns"`
}

type AdminTopUserItem struct {
	UserID      string `json:"user_id"`
	TodayTokens int64  `json:"today_tokens"`
	Tokens7d    int64  `json:"tokens_7d"`
	Turns7d     int64  `json:"turns_7d"`
	BotCount    int64  `json:"bot_count"`
}

type AdminOperationSchedule struct {
	ScheduleID      string `json:"schedule_id"`
	BotID           string `json:"bot_id"`
	BotName         string `json:"bot_name"`
	UserID          string `json:"user_id"`
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	OnceAtMs        int64  `json:"once_at_ms,omitempty"`
	Enabled         bool   `json:"enabled"`
	NextRunMs       int64  `json:"next_run_ms"`
	LastRunMs       int64  `json:"last_run_ms"`
	LastStatus      string `json:"last_status"`
}

type AdminOperationTask struct {
	Handle      string `json:"handle"`
	SessionID   string `json:"session_id"`
	BotName     string `json:"bot_name"`
	UserID      string `json:"user_id"`
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	Status      string `json:"status"`
	StartedAtMs int64  `json:"started_at_ms"`
	EndedAtMs   int64  `json:"ended_at_ms"`
}

type AdminOperationPendingAction struct {
	ActionID    string `json:"action_id"`
	SessionID   string `json:"session_id"`
	BotName     string `json:"bot_name"`
	UserID      string `json:"user_id"`
	Kind        string `json:"kind"`
	ToolName    string `json:"tool_name"`
	Reason      string `json:"reason"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

const adminOperationsMaxLimit = 200

var adminCSTZone = time.FixedZone("CST", 8*3600)

// QueryAdminSystemMetrics aggregates platform health counts and 7-day top users for the admin console.
func (cp *ControlPlane) QueryAdminSystemMetrics(ctx context.Context) (AdminMetricsInfo, []AdminTopUserItem) {
	var metrics AdminMetricsInfo
	topUsers := make([]AdminTopUserItem, 0)

	if cp.LocalAuth != nil {
		users, err := cp.LocalAuth.ListUsersAdmin(ctx)
		if err != nil {
			slog.WarnContext(ctx, "admin system status: list users failed", "error", err)
		} else {
			metrics.TotalUsers = int64(len(users))
			for _, u := range users {
				if u.Disabled {
					metrics.DisabledUsers++
				}
				p := auth.Principal{UserID: u.UserID, Username: u.Username}
				if u.IsAdmin || cp.IsAdminPrincipal(ctx, p) {
					metrics.AdminUsers++
				}
			}
		}
	}

	if cp.Runners != nil {
		runners := cp.Runners.ListAllRunners()
		metrics.OnlineRunners = int64(len(runners))
		for _, r := range runners {
			if r.Mode == protocol.RunnerModeCloudVM {
				metrics.OnlineCloudVMs++
			} else {
				metrics.OnlineDesktops++
			}
		}
	}

	gdb, ok := cp.GORMDatabase()
	if !ok {
		return metrics, topUsers
	}

	now := time.Now()
	nowMs := now.UnixMilli()
	todayKey := now.In(adminCSTZone).Format("2006-01-02")
	day7AgoKey := now.In(adminCSTZone).AddDate(0, 0, -6).Format("2006-01-02")

	gdb.WithContext(ctx).Model(&controldb.BotRecord{}).Count(&metrics.TotalBots)
	gdb.WithContext(ctx).Model(&controldb.AgentSessionRecord{}).Count(&metrics.TotalSessions)
	gdb.WithContext(ctx).Model(&controldb.AgentSessionRecord{}).
		Where("loop_owner <> '' AND lease_until_ms >= ?", nowMs).
		Count(&metrics.ActiveSessions)
	gdb.WithContext(ctx).Table("agent_actions a").
		Joins("JOIN agent_sessions s ON s.session_id = a.session_id").
		Where("a.status = ?", "pending").
		Count(&metrics.PendingActions)
	gdb.WithContext(ctx).Table("agent_tasks t").
		Joins("JOIN agent_sessions s ON s.session_id = t.session_id").
		Where("t.status = ?", "running").
		Count(&metrics.RunningTasks)
	gdb.WithContext(ctx).Model(&controldb.BotScheduleRecord{}).
		Where("enabled <> 0").
		Count(&metrics.EnabledSchedules)

	var todayAgg struct {
		Tokens int64
		Turns  int64
	}
	gdb.WithContext(ctx).Model(&controldb.BotUsageDailyRecord{}).
		Select("COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens, COALESCE(SUM(turns_count), 0) AS turns").
		Where("day_key = ?", todayKey).
		Scan(&todayAgg)
	metrics.TodayTokens = todayAgg.Tokens
	metrics.TodayTurns = todayAgg.Turns

	var tokens7d int64
	gdb.WithContext(ctx).Model(&controldb.BotUsageDailyRecord{}).
		Select("COALESCE(SUM(input_tokens + output_tokens), 0)").
		Where("day_key >= ?", day7AgoKey).
		Scan(&tokens7d)
	metrics.Tokens7d = tokens7d

	type userUsageRow struct {
		UserID      string
		TodayTokens int64
		Tokens7d    int64
		Turns7d     int64
	}
	var usageRows []userUsageRow
	if err := gdb.WithContext(ctx).Model(&controldb.BotUsageDailyRecord{}).
		Select(
			"user_id, "+
				"COALESCE(SUM(CASE WHEN day_key = ? THEN input_tokens + output_tokens ELSE 0 END), 0) AS today_tokens, "+
				"COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens_7d, "+
				"COALESCE(SUM(turns_count), 0) AS turns_7d",
			todayKey,
		).
		Where("day_key >= ?", day7AgoKey).
		Group("user_id").
		Order("tokens_7d DESC").
		Limit(20).
		Scan(&usageRows).Error; err != nil {
		slog.WarnContext(ctx, "admin system status: query top users failed", "error", err)
	}

	botCounts := make(map[string]int64)
	type botCountRow struct {
		UserID string
		Cnt    int64
	}
	var bcRows []botCountRow
	gdb.WithContext(ctx).Model(&controldb.BotRecord{}).
		Select("user_id, COUNT(*) AS cnt").
		Group("user_id").
		Scan(&bcRows)
	for _, r := range bcRows {
		botCounts[r.UserID] = r.Cnt
	}

	for _, r := range usageRows {
		topUsers = append(topUsers, AdminTopUserItem{
			UserID:      r.UserID,
			TodayTokens: r.TodayTokens,
			Tokens7d:    r.Tokens7d,
			Turns7d:     r.Turns7d,
			BotCount:    botCounts[r.UserID],
		})
	}
	return metrics, topUsers
}

// QueryAdminOperations returns active schedules, recent tasks, and pending actions for the admin console.
func (cp *ControlPlane) QueryAdminOperations(ctx context.Context) ([]AdminOperationSchedule, []AdminOperationTask, []AdminOperationPendingAction) {
	schedules := make([]AdminOperationSchedule, 0)
	tasks := make([]AdminOperationTask, 0)
	pendingActions := make([]AdminOperationPendingAction, 0)

	gdb, ok := cp.GORMDatabase()
	if !ok {
		return schedules, tasks, pendingActions
	}

	type schedRow struct {
		ScheduleID      string
		BotID           string
		BotName         string
		UserID          string
		Name            string
		CronExpr        string
		IntervalMinutes int
		OnceAtMs        int64
		Enabled         int
		NextRunMs       int64
		LastRunMs       int64
		LastStatus      string
	}
	var sRows []schedRow
	if err := gdb.WithContext(ctx).Table("bot_schedules sc").
		Select("sc.schedule_id, sc.bot_id, COALESCE(b.name, '') AS bot_name, sc.user_id, sc.name, sc.cron_expr, sc.interval_minutes, sc.once_at_ms, sc.enabled, sc.next_run_ms, sc.last_run_ms, sc.last_status").
		Joins("LEFT JOIN bots b ON b.bot_id = sc.bot_id").
		Order("sc.enabled DESC, sc.next_run_ms ASC").
		Limit(adminOperationsMaxLimit).
		Scan(&sRows).Error; err != nil {
		slog.WarnContext(ctx, "admin operations: query schedules failed", "error", err)
	}
	for _, r := range sRows {
		item := AdminOperationSchedule{
			ScheduleID: r.ScheduleID,
			BotID:      r.BotID,
			BotName:    r.BotName,
			UserID:     r.UserID,
			Name:       r.Name,
			Enabled:    r.Enabled != 0,
			NextRunMs:  r.NextRunMs,
			LastRunMs:  r.LastRunMs,
			LastStatus: r.LastStatus,
		}
		switch {
		case strings.TrimSpace(r.CronExpr) != "":
			item.CronExpr = r.CronExpr
		case r.IntervalMinutes > 0:
			item.IntervalMinutes = r.IntervalMinutes
		case r.OnceAtMs > 0:
			item.OnceAtMs = r.OnceAtMs
		}
		schedules = append(schedules, item)
	}

	type taskRow struct {
		Handle      string
		SessionID   string
		BotName     string
		UserID      string
		Kind        string
		Title       string
		Status      string
		StartedAtMs int64
		EndedAtMs   int64
	}
	var tRows []taskRow
	if err := gdb.WithContext(ctx).Table("agent_tasks t").
		Select("t.handle, t.session_id, COALESCE(b.name, '') AS bot_name, s.user_id, t.kind, t.title, t.status, t.started_at_ms, t.ended_at_ms").
		Joins("JOIN agent_sessions s ON s.session_id = t.session_id").
		Joins("LEFT JOIN bots b ON b.bot_id = s.bot_id").
		Order("CASE WHEN t.status = 'running' THEN 0 ELSE 1 END, t.started_at_ms DESC").
		Limit(adminOperationsMaxLimit).
		Scan(&tRows).Error; err != nil {
		slog.WarnContext(ctx, "admin operations: query tasks failed", "error", err)
	}
	for _, r := range tRows {
		tasks = append(tasks, AdminOperationTask{
			Handle:      r.Handle,
			SessionID:   r.SessionID,
			BotName:     r.BotName,
			UserID:      r.UserID,
			Kind:        r.Kind,
			Title:       r.Title,
			Status:      r.Status,
			StartedAtMs: r.StartedAtMs,
			EndedAtMs:   r.EndedAtMs,
		})
	}

	type actionRow struct {
		ActionID    string
		SessionID   string
		BotName     string
		UserID      string
		Kind        string
		ToolName    string
		Reason      string
		CreatedAtMs int64
	}
	var aRows []actionRow
	if err := gdb.WithContext(ctx).Table("agent_actions a").
		Select("a.id AS action_id, a.session_id, COALESCE(b.name, '') AS bot_name, s.user_id, a.kind, a.tool_name, a.reason, a.created_at_ms").
		Joins("JOIN agent_sessions s ON s.session_id = a.session_id").
		Joins("LEFT JOIN bots b ON b.bot_id = s.bot_id").
		Where("a.status = ?", "pending").
		Order("a.created_at_ms DESC").
		Limit(adminOperationsMaxLimit).
		Scan(&aRows).Error; err != nil {
		slog.WarnContext(ctx, "admin operations: query pending actions failed", "error", err)
	}
	for _, r := range aRows {
		pendingActions = append(pendingActions, AdminOperationPendingAction{
			ActionID:    r.ActionID,
			SessionID:   r.SessionID,
			BotName:     r.BotName,
			UserID:      r.UserID,
			Kind:        r.Kind,
			ToolName:    r.ToolName,
			Reason:      r.Reason,
			CreatedAtMs: r.CreatedAtMs,
		})
	}

	return schedules, tasks, pendingActions
}
