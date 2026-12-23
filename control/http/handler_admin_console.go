package controlhttp

import (
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

type adminMetricsInfo struct {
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

type adminTopUserItem struct {
	UserID      string `json:"user_id"`
	TodayTokens int64  `json:"today_tokens"`
	Tokens7d    int64  `json:"tokens_7d"`
	Turns7d     int64  `json:"turns_7d"`
	BotCount    int64  `json:"bot_count"`
}

type adminSystemStatusResponse struct {
	Runtime  service.AdminRuntimeInfo `json:"runtime"`
	Quotas   service.AdminQuotasInfo  `json:"quotas"`
	Metrics  adminMetricsInfo         `json:"metrics"`
	TopUsers []adminTopUserItem       `json:"top_users"`
}

type adminMachineItem struct {
	SandboxID     string `json:"sandbox_id"`
	OrgID         string `json:"org_id"`
	OwnerUserID   string `json:"owner_user_id"`
	Driver        string `json:"driver"`
	Image         string `json:"image,omitempty"`
	ImageOutdated bool   `json:"image_outdated"`
	Status        string `json:"status"`
	Persistent    bool   `json:"persistent"`
	WorkspaceDir  string `json:"workspace_dir"`
	CreatedAtMs   int64  `json:"created_at_ms"`
	LastActiveMs  int64  `json:"last_active_ms"`
	ExpiresAtMs   int64  `json:"expires_at_ms"`
	Online        bool   `json:"online"`
}

type adminMachinesResponse struct {
	Driver       string                      `json:"driver"`
	DesiredImage string                      `json:"desired_image,omitempty"`
	Machines     []adminMachineItem          `json:"machines"`
	Runners      []runner.AdminRunnerSummary `json:"runners"`
}

type adminSettingsResponse struct {
	Quotas  service.AdminQuotasInfo  `json:"quotas"`
	Runtime service.AdminRuntimeInfo `json:"runtime"`
}

type adminOperationSchedule struct {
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

type adminOperationTask struct {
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

type adminOperationPendingAction struct {
	ActionID    string `json:"action_id"`
	SessionID   string `json:"session_id"`
	BotName     string `json:"bot_name"`
	UserID      string `json:"user_id"`
	Kind        string `json:"kind"`
	ToolName    string `json:"tool_name"`
	Reason      string `json:"reason"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

type adminOperationsResponse struct {
	Schedules      []adminOperationSchedule      `json:"schedules"`
	Tasks          []adminOperationTask          `json:"tasks"`
	PendingActions []adminOperationPendingAction `json:"pending_actions"`
}

type adminAuditLogsResponse struct {
	Logs []service.AdminAuditLogItem `json:"logs"`
}

var cstZone = time.FixedZone("CST", 8*3600)

func (cp *Server) handleAdminSystemStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	orgID := caller.OrgID

	var metrics adminMetricsInfo
	topUsers := make([]adminTopUserItem, 0)

	if cp.LocalAuth != nil {
		users, err := cp.LocalAuth.ListUsersForOrgAdmin(ctx, orgID)
		if err != nil {
			slog.WarnContext(ctx, "admin system status: list users failed", "org_id", orgID, "error", err)
		} else {
			metrics.TotalUsers = int64(len(users))
			for _, u := range users {
				if u.Disabled {
					metrics.DisabledUsers++
				}
				p := tenant.Principal{OrgID: u.OrgID, UserID: u.UserID, Username: u.Username}
				if u.IsAdmin || cp.IsAdminPrincipal(ctx, p) {
					metrics.AdminUsers++
				}
			}
		}
	}

	if cp.Runners != nil {
		runners := cp.Runners.ListRunnersForOrg(orgID)
		metrics.OnlineRunners = int64(len(runners))
		for _, r := range runners {
			if r.Mode == protocol.RunnerModeCloudVM {
				metrics.OnlineCloudVMs++
			} else {
				metrics.OnlineDesktops++
			}
		}
	}

	if gdb, ok := cp.GORMDatabase(); ok {
		now := time.Now()
		nowMs := now.UnixMilli()
		todayKey := now.In(cstZone).Format("2006-01-02")
		day7AgoKey := now.In(cstZone).AddDate(0, 0, -6).Format("2006-01-02")

		gdb.WithContext(ctx).Model(&controldb.BotRecord{}).Where("org_id = ?", orgID).Count(&metrics.TotalBots)
		gdb.WithContext(ctx).Model(&controldb.AgentSessionRecord{}).Where("org_id = ?", orgID).Count(&metrics.TotalSessions)
		gdb.WithContext(ctx).Model(&controldb.AgentSessionRecord{}).
			Where("org_id = ? AND loop_owner <> '' AND lease_until_ms >= ?", orgID, nowMs).
			Count(&metrics.ActiveSessions)
		gdb.WithContext(ctx).Table("agent_actions a").
			Joins("JOIN agent_sessions s ON s.session_id = a.session_id").
			Where("s.org_id = ? AND a.status = ?", orgID, "pending").
			Count(&metrics.PendingActions)
		gdb.WithContext(ctx).Table("agent_tasks t").
			Joins("JOIN agent_sessions s ON s.session_id = t.session_id").
			Where("s.org_id = ? AND t.status = ?", orgID, "running").
			Count(&metrics.RunningTasks)
		gdb.WithContext(ctx).Model(&controldb.BotScheduleRecord{}).
			Where("org_id = ? AND enabled <> 0", orgID).
			Count(&metrics.EnabledSchedules)

		var todayAgg struct {
			Tokens int64
			Turns  int64
		}
		gdb.WithContext(ctx).Model(&controldb.BotUsageDailyRecord{}).
			Select("COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens, COALESCE(SUM(turns_count), 0) AS turns").
			Where("org_id = ? AND day_key = ?", orgID, todayKey).
			Scan(&todayAgg)
		metrics.TodayTokens = todayAgg.Tokens
		metrics.TodayTurns = todayAgg.Turns

		var tokens7d int64
		gdb.WithContext(ctx).Model(&controldb.BotUsageDailyRecord{}).
			Select("COALESCE(SUM(input_tokens + output_tokens), 0)").
			Where("org_id = ? AND day_key >= ?", orgID, day7AgoKey).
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
			Where("org_id = ? AND day_key >= ?", orgID, day7AgoKey).
			Group("user_id").
			Order("tokens_7d DESC").
			Limit(20).
			Scan(&usageRows).Error; err != nil {
			slog.WarnContext(ctx, "admin system status: query top users failed", "org_id", orgID, "error", err)
		}

		botCounts := make(map[string]int64)
		type botCountRow struct {
			UserID string
			Cnt    int64
		}
		var bcRows []botCountRow
		gdb.WithContext(ctx).Model(&controldb.BotRecord{}).
			Select("user_id, COUNT(*) AS cnt").
			Where("org_id = ?", orgID).
			Group("user_id").
			Scan(&bcRows)
		for _, r := range bcRows {
			botCounts[r.UserID] = r.Cnt
		}

		for _, r := range usageRows {
			topUsers = append(topUsers, adminTopUserItem{
				UserID:      r.UserID,
				TodayTokens: r.TodayTokens,
				Tokens7d:    r.Tokens7d,
				Turns7d:     r.Turns7d,
				BotCount:    botCounts[r.UserID],
			})
		}
	}

	c.JSON(http.StatusOK, adminSystemStatusResponse{
		Runtime:  cp.GetAdminRuntimeInfo(),
		Quotas:   cp.GetAdminQuotas(ctx, orgID),
		Metrics:  metrics,
		TopUsers: topUsers,
	})
}

func (cp *Server) handleAdminMachinesList(c *gin.Context) {
	ctx, caller := requestContext(c)
	orgID := caller.OrgID

	driverName := ""
	desiredImage := ""
	machines := make([]adminMachineItem, 0)
	if cp.Sandboxes != nil {
		driverName = cp.Sandboxes.DriverName()
		desiredImage = cp.Sandboxes.DefaultRunnerImage()
		for _, inst := range cp.Sandboxes.ListForOrg(orgID) {
			online := false
			if cp.Runners != nil {
				_, online = cp.Runners.RunnerInfo(ctx, inst.SandboxID)
			}
			machines = append(machines, adminMachineItem{
				SandboxID:     inst.SandboxID,
				OrgID:         inst.OrgID,
				OwnerUserID:   inst.OwnerUserID,
				Driver:        inst.Driver,
				Image:         inst.Image,
				ImageOutdated: cp.Sandboxes.IsImageOutdated(inst),
				Status:        string(inst.Status),
				Persistent:    inst.Persistent,
				WorkspaceDir:  inst.WorkspaceDir,
				CreatedAtMs:   inst.CreatedAtMs,
				LastActiveMs:  inst.LastActiveMs,
				ExpiresAtMs:   inst.ExpiresAtMs,
				Online:        online,
			})
		}
	}

	runners := make([]runner.AdminRunnerSummary, 0)
	if cp.Runners != nil {
		runners = cp.Runners.ListRunnersForOrg(orgID)
		sort.Slice(runners, func(i, j int) bool {
			return runners[i].LastSeenMs > runners[j].LastSeenMs
		})
	}

	c.JSON(http.StatusOK, adminMachinesResponse{
		Driver:       driverName,
		DesiredImage: desiredImage,
		Machines:     machines,
		Runners:      runners,
	})
}

func (cp *Server) handleAdminSettingsGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	c.JSON(http.StatusOK, adminSettingsResponse{
		Quotas:  cp.GetAdminQuotas(ctx, caller.OrgID),
		Runtime: cp.GetAdminRuntimeInfo(),
	})
}

func (cp *Server) handleAdminSettingsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	var in service.SaveAdminSettingsInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	quotas, err := cp.SaveAdminSettings(ctx, caller.OrgID, caller.UserID, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "settings.save", "settings", caller.OrgID, map[string]any{
		"max_tpm_per_org":    quotas.MaxTPMPerOrg,
		"max_tpm_per_user":   quotas.MaxTPMPerUser,
		"max_turns_per_user": quotas.MaxTurnsPerUser,
		"allow_private_mcp":  quotas.AllowPrivateMCP,
	})
	c.JSON(http.StatusOK, adminSettingsResponse{
		Quotas:  quotas,
		Runtime: cp.GetAdminRuntimeInfo(),
	})
}

const adminOperationsMaxLimit = 200

func (cp *Server) handleAdminOperationsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	orgID := caller.OrgID

	schedules := make([]adminOperationSchedule, 0)
	tasks := make([]adminOperationTask, 0)
	pendingActions := make([]adminOperationPendingAction, 0)

	if gdb, ok := cp.GORMDatabase(); ok {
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
			Where("sc.org_id = ?", orgID).
			Order("sc.enabled DESC, sc.next_run_ms ASC").
			Limit(adminOperationsMaxLimit).
			Scan(&sRows).Error; err != nil {
			slog.WarnContext(ctx, "admin operations: query schedules failed", "org_id", orgID, "error", err)
		}
		for _, r := range sRows {
			item := adminOperationSchedule{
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
			Where("s.org_id = ?", orgID).
			Order("CASE WHEN t.status = 'running' THEN 0 ELSE 1 END, t.started_at_ms DESC").
			Limit(adminOperationsMaxLimit).
			Scan(&tRows).Error; err != nil {
			slog.WarnContext(ctx, "admin operations: query tasks failed", "org_id", orgID, "error", err)
		}
		for _, r := range tRows {
			tasks = append(tasks, adminOperationTask{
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
			Where("s.org_id = ? AND a.status = ?", orgID, "pending").
			Order("a.created_at_ms DESC").
			Limit(adminOperationsMaxLimit).
			Scan(&aRows).Error; err != nil {
			slog.WarnContext(ctx, "admin operations: query pending actions failed", "org_id", orgID, "error", err)
		}
		for _, r := range aRows {
			pendingActions = append(pendingActions, adminOperationPendingAction{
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
	}

	c.JSON(http.StatusOK, adminOperationsResponse{
		Schedules:      schedules,
		Tasks:          tasks,
		PendingActions: pendingActions,
	})
}

func (cp *Server) handleAdminAuditLogsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	logs, err := cp.ListAdminAuditLogs(ctx, caller.OrgID, limit)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if logs == nil {
		logs = make([]service.AdminAuditLogItem, 0)
	}
	c.JSON(http.StatusOK, adminAuditLogsResponse{Logs: logs})
}
