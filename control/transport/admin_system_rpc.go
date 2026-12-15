package transport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

func rebindAdminSQL(isPostgres bool, query string) string {
	if !isPostgres {
		return query
	}
	var sb strings.Builder
	sb.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			sb.WriteByte('$')
			sb.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			sb.WriteByte(query[i])
		}
	}
	return sb.String()
}

func (cp *ControlPlane) effectiveTokenLimits() quota.Limits {
	cp.settingsMu.RLock()
	defer cp.settingsMu.RUnlock()
	return cp.TokenLimits
}

func (cp *ControlPlane) effectiveAllowPrivate() bool {
	cp.settingsMu.RLock()
	defer cp.settingsMu.RUnlock()
	return cp.AllowPrivateEndpoints
}

type persistedPlatformSettings struct {
	MaxTPMPerOrg    int
	MaxTPMPerUser   int
	MaxTurnsPerUser int
	AllowPrivateMCP int // -1 = inherit default, 0 = false, 1 = true
	UpdatedBy       string
	UpdatedAtMs     int64
	Found           bool
}

func (cp *ControlPlane) readPersistedSettings(ctx context.Context, orgID string) (persistedPlatformSettings, error) {
	db, pg, ok := cp.sqlDatabase()
	if !ok || db == nil {
		return persistedPlatformSettings{AllowPrivateMCP: -1}, nil
	}
	var row persistedPlatformSettings
	err := db.QueryRowContext(
		ctx,
		rebindAdminSQL(pg, `SELECT max_tpm_per_org, max_tpm_per_user, max_turns_per_user, allow_private_mcp, updated_by, updated_at_ms
			FROM platform_settings WHERE org_id = ?`),
		orgID,
	).Scan(&row.MaxTPMPerOrg, &row.MaxTPMPerUser, &row.MaxTurnsPerUser, &row.AllowPrivateMCP, &row.UpdatedBy, &row.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return persistedPlatformSettings{AllowPrivateMCP: -1}, nil
	}
	if err != nil {
		return persistedPlatformSettings{AllowPrivateMCP: -1}, err
	}
	row.Found = true
	return row, nil
}

// LoadPlatformSettings hydrates persisted admin quota/policy overrides from SQL on startup.
func (cp *ControlPlane) LoadPlatformSettings(ctx context.Context) {
	org := strings.TrimSpace(cp.SingleOrgID)
	if org == "" {
		org = strings.TrimSpace(cp.DefaultLocalOrg)
	}
	if org == "" {
		org = "default"
	}
	row, err := cp.readPersistedSettings(ctx, org)
	if err != nil || !row.Found {
		return
	}
	cp.applyPlatformSettingsRow(row)
}

func (cp *ControlPlane) applyPlatformSettingsRow(row persistedPlatformSettings) {
	cp.settingsMu.Lock()
	if row.MaxTPMPerOrg > 0 {
		cp.TokenLimits.PerOrg = row.MaxTPMPerOrg
	}
	if row.MaxTPMPerUser > 0 {
		cp.TokenLimits.PerUser = row.MaxTPMPerUser
	}
	if row.AllowPrivateMCP == 0 {
		cp.AllowPrivateEndpoints = false
	} else if row.AllowPrivateMCP == 1 {
		cp.AllowPrivateEndpoints = true
	}
	cp.settingsMu.Unlock()

	if row.MaxTurnsPerUser > 0 && cp.Agent != nil {
		cp.Agent.SetMaxTurnsPerUser(row.MaxTurnsPerUser)
	}
	// Reset lazily created network clients so AllowPrivateEndpoints takes effect immediately.
	if row.AllowPrivateMCP == 0 || row.AllowPrivateMCP == 1 {
		cp.subsysMu.Lock()
		cp.Forge = nil
		cp.Models = nil
		cp.subsysMu.Unlock()
	}
}

func (cp *ControlPlane) recordAdminAudit(ctx context.Context, caller tenant.Principal, action, targetType, targetID string, detail any) {
	db, pg, ok := cp.sqlDatabase()
	if !ok || db == nil {
		return
	}
	org := caller.OrgID
	if org == "" {
		org = cp.defaultLocalOrg()
	}
	raw := "{}"
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil {
			raw = string(b)
		}
	}
	id := "aud_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	_, _ = db.ExecContext(
		ctx,
		rebindAdminSQL(pg, `INSERT INTO admin_audit_logs (id, org_id, actor_user_id, action, target_type, target_id, detail_json, created_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		id, org, caller.UserID, action, targetType, targetID, raw, time.Now().UnixMilli(),
	)
}

func (cp *ControlPlane) adminRuntimeView() map[string]any {
	_, pg, _ := cp.sqlDatabase()
	dbDriver := "sqlite"
	if pg {
		dbDriver = "postgres"
	}
	oidcEnabled := cp.OIDC != nil && cp.OIDC.Enabled()
	oidcName := ""
	if cp.OIDC != nil {
		oidcName = cp.OIDC.ProviderName()
	}
	webSearchEnabled := cp.WebSearch != nil && cp.WebSearch.Enabled()
	cat, defModel := cp.effectiveCatalog()
	var modelIDs []string
	if cat != nil {
		for _, m := range cat.Models() {
			modelIDs = append(modelIDs, m.ID)
		}
	}
	if modelIDs == nil {
		modelIDs = []string{}
	}
	startedAt := cp.StartedAtMs
	var uptimeSec int64
	if startedAt > 0 {
		uptimeSec = max(0, (time.Now().UnixMilli()-startedAt)/1000)
	}
	sandboxDriver := strings.TrimSpace(cp.SandboxDriver)
	if sandboxDriver == "" {
		if cp.Sandboxes != nil {
			sandboxDriver = "enabled"
		} else {
			sandboxDriver = "none"
		}
	}
	return map[string]any{
		"started_at_ms":          startedAt,
		"uptime_sec":             uptimeSec,
		"db_driver":              dbDriver,
		"redis_enabled":          cp.RedisEnabled,
		"sandbox_driver":         sandboxDriver,
		"sandbox_idle_ttl_sec":   int64(cp.SandboxIdleTTL / time.Second),
		"max_sandboxes_per_user": cp.MaxSandboxesPerUser,
		"provider_kind":          cp.ProviderKind,
		"llm_base_url":           cp.LLMBaseURL,
		"default_model":          defModel,
		"compact_model":          cp.CompactModel,
		"memory_model":           cp.MemoryModel,
		"catalog_models":         modelIDs,
		"oidc_enabled":           oidcEnabled,
		"oidc_provider_name":     oidcName,
		"dev_sso":                cp.devLoginEnabled(),
		"single_org_id":          cp.SingleOrgID,
		"websearch_enabled":      webSearchEnabled,
		"allow_private_mcp":      cp.effectiveAllowPrivate(),
		"web_hosted":             strings.TrimSpace(cp.WebDistDir) != "",
		"hub_dir":                cp.HubDir,
		"hub_status":             cp.GetHubSyncStatus(),
	}
}

func (cp *ControlPlane) adminQuotasView(ctx context.Context, orgID string) map[string]any {
	row, _ := cp.readPersistedSettings(ctx, orgID)
	limits := cp.effectiveTokenLimits()
	maxTurns := 5
	if cp.Agent != nil && cp.Agent.MaxTurnsPerUser() > 0 {
		maxTurns = cp.Agent.MaxTurnsPerUser()
	}
	return map[string]any{
		"max_tpm_per_org":    limits.PerOrg,
		"max_tpm_per_user":   limits.PerUser,
		"max_turns_per_user": maxTurns,
		"allow_private_mcp":  cp.effectiveAllowPrivate(),
		"updated_by":         row.UpdatedBy,
		"updated_at_ms":      row.UpdatedAtMs,
	}
}

func (cp *ControlPlane) handleAdminSystemRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	db, pg, ok := cp.sqlDatabase()

	switch method {
	case "admin.system.status":
		org := caller.OrgID
		var (
			totalUsers, disabledUsers, adminUsers int
			totalBots, totalSessions, activeSess  int
			pendingActions, runningTasks          int
			enabledSchedules                      int
			todayTokens, tokens7d, todayTurns     int64
		)
		if local := cp.ensureLocalAuthStore(); local != nil {
			if users, err := local.ListUsersForOrgAdmin(ctx, org); err == nil {
				totalUsers = len(users)
				for _, u := range users {
					if u.Disabled {
						disabledUsers++
					}
					if u.IsAdmin || cp.isAdminPrincipal(ctx, tenant.Principal{OrgID: u.OrgID, UserID: u.UserID}) {
						adminUsers++
					}
				}
			}
		}

		type topUserUsage struct {
			UserID      string `json:"user_id"`
			TodayTokens int64  `json:"today_tokens"`
			Tokens7d    int64  `json:"tokens_7d"`
			Turns7d     int64  `json:"turns_7d"`
			BotCount    int    `json:"bot_count"`
		}
		topUsers := []topUserUsage{}

		if ok && db != nil {
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM bots WHERE org_id = ?`), org).Scan(&totalBots)
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM agent_sessions WHERE org_id = ?`), org).Scan(&totalSessions)
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM agent_sessions WHERE org_id = ? AND status IN ('running','waiting')`), org).Scan(&activeSess)
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM agent_actions a JOIN agent_sessions s ON s.session_id = a.session_id WHERE s.org_id = ? AND a.status = 'pending'`), org).Scan(&pendingActions)
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM agent_tasks t JOIN agent_sessions s ON s.session_id = t.session_id WHERE s.org_id = ? AND t.status = 'running'`), org).Scan(&runningTasks)
			_ = db.QueryRowContext(ctx, rebindAdminSQL(pg, `SELECT COUNT(*) FROM bot_schedules WHERE org_id = ? AND enabled = 1`), org).Scan(&enabledSchedules)

			now := time.Now().UTC()
			todayKey := now.Format("2006-01-02")
			cutoff7d := now.AddDate(0, 0, -6).Format("2006-01-02")
			_ = db.QueryRowContext(
				ctx,
				rebindAdminSQL(pg, `SELECT COALESCE(SUM(input_tokens + output_tokens), 0), COALESCE(SUM(turns_count), 0)
					FROM bot_usage_daily WHERE org_id = ? AND day_key = ?`),
				org, todayKey,
			).Scan(&todayTokens, &todayTurns)
			_ = db.QueryRowContext(
				ctx,
				rebindAdminSQL(pg, `SELECT COALESCE(SUM(input_tokens + output_tokens), 0)
					FROM bot_usage_daily WHERE org_id = ? AND day_key >= ?`),
				org, cutoff7d,
			).Scan(&tokens7d)

			rows, err := db.QueryContext(
				ctx,
				rebindAdminSQL(pg, `SELECT u.user_id,
					COALESCE(SUM(CASE WHEN u.day_key = ? THEN u.input_tokens + u.output_tokens ELSE 0 END), 0) AS today_tok,
					COALESCE(SUM(u.input_tokens + u.output_tokens), 0) AS tok_7d,
					COALESCE(SUM(u.turns_count), 0) AS turns_7d,
					(SELECT COUNT(*) FROM bots b WHERE b.org_id = ? AND b.user_id = u.user_id) AS bot_cnt
					FROM bot_usage_daily u
					WHERE u.org_id = ? AND u.day_key >= ?
					GROUP BY u.user_id
					ORDER BY tok_7d DESC
					LIMIT 10`),
				todayKey, org, org, cutoff7d,
			)
			if err == nil {
				for rows.Next() {
					var item topUserUsage
					if serr := rows.Scan(&item.UserID, &item.TodayTokens, &item.Tokens7d, &item.Turns7d, &item.BotCount); serr == nil {
						topUsers = append(topUsers, item)
					}
				}
				rows.Close()
			}
		}

		onlineRunners := cp.Runners.ListAllRunnersForOrg(org)
		onlineVMs, onlineDesktops := 0, 0
		for _, r := range onlineRunners {
			if r.Mode == "vm" || r.Mode == "cloud" || r.Sandboxed {
				onlineVMs++
			} else {
				onlineDesktops++
			}
		}

		return map[string]any{
			"runtime": cp.adminRuntimeView(),
			"quotas":  cp.adminQuotasView(ctx, org),
			"metrics": map[string]any{
				"total_users":       totalUsers,
				"disabled_users":    disabledUsers,
				"admin_users":       adminUsers,
				"total_bots":        totalBots,
				"total_sessions":    totalSessions,
				"active_sessions":   activeSess,
				"online_runners":    len(onlineRunners),
				"online_cloud_vms":  onlineVMs,
				"online_desktops":   onlineDesktops,
				"pending_actions":   pendingActions,
				"running_tasks":     runningTasks,
				"enabled_schedules": enabledSchedules,
				"today_tokens":      todayTokens,
				"tokens_7d":         tokens7d,
				"today_turns":       todayTurns,
			},
			"top_users": topUsers,
		}, nil, true

	case "admin.machines.list":
		org := caller.OrgID
		liveRunners := cp.Runners.ListAllRunnersForOrg(org)
		if liveRunners == nil {
			liveRunners = []runner.AdminRunnerSummary{}
		}
		onlineSet := make(map[string]bool, len(liveRunners))
		for _, r := range liveRunners {
			onlineSet[r.RunnerID] = true
		}

		type adminMachineItem struct {
			SandboxID    string `json:"sandbox_id"`
			OrgID        string `json:"org_id"`
			OwnerUserID  string `json:"owner_user_id"`
			Driver       string `json:"driver"`
			Status       string `json:"status"`
			Persistent   bool   `json:"persistent"`
			WorkspaceDir string `json:"workspace_dir"`
			CreatedAtMs  int64  `json:"created_at_ms"`
			LastActiveMs int64  `json:"last_active_ms"`
			ExpiresAtMs  int64  `json:"expires_at_ms"`
			Online       bool   `json:"online"`
		}
		machines := []adminMachineItem{}
		if ok && db != nil {
			rows, err := db.QueryContext(
				ctx,
				rebindAdminSQL(pg, `SELECT sandbox_id, org_id, owner_user_id, driver, status, persistent, workspace_dir, created_at_ms, last_active_ms, expires_at_ms
					FROM cloud_sandboxes
					WHERE org_id = ?
					ORDER BY last_active_ms DESC, created_at_ms DESC`),
				org,
			)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			defer rows.Close()
			for rows.Next() {
				var m adminMachineItem
				var persInt int
				if serr := rows.Scan(&m.SandboxID, &m.OrgID, &m.OwnerUserID, &m.Driver, &m.Status, &persInt, &m.WorkspaceDir, &m.CreatedAtMs, &m.LastActiveMs, &m.ExpiresAtMs); serr == nil {
					m.Persistent = persInt != 0
					m.Online = onlineSet[m.SandboxID]
					machines = append(machines, m)
				}
			}
		}

		driver := strings.TrimSpace(cp.SandboxDriver)
		if driver == "" && cp.Sandboxes != nil {
			driver = "enabled"
		}
		return map[string]any{
			"driver":   driver,
			"machines": machines,
			"runners":  liveRunners,
		}, nil, true

	case "admin.settings.get":
		return map[string]any{
			"quotas":  cp.adminQuotasView(ctx, caller.OrgID),
			"runtime": cp.adminRuntimeView(),
		}, nil, true

	case "admin.settings.save":
		if !ok || db == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "database unavailable"}, true
		}
		var p struct {
			MaxTPMPerOrg    *int  `json:"max_tpm_per_org"`
			MaxTPMPerUser   *int  `json:"max_tpm_per_user"`
			MaxTurnsPerUser *int  `json:"max_turns_per_user"`
			AllowPrivateMCP *bool `json:"allow_private_mcp"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		cur, err := cp.readPersistedSettings(ctx, caller.OrgID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		limits := cp.effectiveTokenLimits()
		nextOrgTPM := cur.MaxTPMPerOrg
		if nextOrgTPM <= 0 {
			nextOrgTPM = limits.PerOrg
		}
		nextUserTPM := cur.MaxTPMPerUser
		if nextUserTPM <= 0 {
			nextUserTPM = limits.PerUser
		}
		nextTurns := cur.MaxTurnsPerUser
		if nextTurns <= 0 && cp.Agent != nil {
			nextTurns = cp.Agent.MaxTurnsPerUser()
		}
		if nextTurns <= 0 {
			nextTurns = 5
		}
		nextAllowPriv := cur.AllowPrivateMCP

		if p.MaxTPMPerOrg != nil {
			if *p.MaxTPMPerOrg < 1000 || *p.MaxTPMPerOrg > 1_000_000_000 {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "max_tpm_per_org must be between 1000 and 1000000000"}, true
			}
			nextOrgTPM = *p.MaxTPMPerOrg
		}
		if p.MaxTPMPerUser != nil {
			if *p.MaxTPMPerUser < 1000 || *p.MaxTPMPerUser > 1_000_000_000 {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "max_tpm_per_user must be between 1000 and 1000000000"}, true
			}
			nextUserTPM = *p.MaxTPMPerUser
		}
		if p.MaxTurnsPerUser != nil {
			if *p.MaxTurnsPerUser < 1 || *p.MaxTurnsPerUser > 100 {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "max_turns_per_user must be between 1 and 100"}, true
			}
			nextTurns = *p.MaxTurnsPerUser
		}
		if p.AllowPrivateMCP != nil {
			if *p.AllowPrivateMCP {
				nextAllowPriv = 1
			} else {
				nextAllowPriv = 0
			}
		}

		nowMs := time.Now().UnixMilli()
		_, err = db.ExecContext(
			ctx,
			rebindAdminSQL(pg, `INSERT INTO platform_settings (org_id, max_tpm_per_org, max_tpm_per_user, max_turns_per_user, allow_private_mcp, updated_by, updated_at_ms)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (org_id) DO UPDATE SET
					max_tpm_per_org = EXCLUDED.max_tpm_per_org,
					max_tpm_per_user = EXCLUDED.max_tpm_per_user,
					max_turns_per_user = EXCLUDED.max_turns_per_user,
					allow_private_mcp = EXCLUDED.allow_private_mcp,
					updated_by = EXCLUDED.updated_by,
					updated_at_ms = EXCLUDED.updated_at_ms`),
			caller.OrgID, nextOrgTPM, nextUserTPM, nextTurns, nextAllowPriv, caller.UserID, nowMs,
		)
		if err != nil {
			return nil, mapDomainError(err), true
		}

		cp.applyPlatformSettingsRow(persistedPlatformSettings{
			MaxTPMPerOrg:    nextOrgTPM,
			MaxTPMPerUser:   nextUserTPM,
			MaxTurnsPerUser: nextTurns,
			AllowPrivateMCP: nextAllowPriv,
			UpdatedBy:       caller.UserID,
			UpdatedAtMs:     nowMs,
			Found:           true,
		})
		cp.recordAdminAudit(ctx, caller, "settings.save", "org", caller.OrgID, map[string]any{
			"max_tpm_per_org":    nextOrgTPM,
			"max_tpm_per_user":   nextUserTPM,
			"max_turns_per_user": nextTurns,
			"allow_private_mcp":  cp.effectiveAllowPrivate(),
		})
		return map[string]any{
			"quotas":  cp.adminQuotasView(ctx, caller.OrgID),
			"runtime": cp.adminRuntimeView(),
		}, nil, true

	case "admin.operations.list":
		org := caller.OrgID
		type adminScheduleItem struct {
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
		type adminTaskItem struct {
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
		type adminPendingActionItem struct {
			ActionID    string `json:"action_id"`
			SessionID   string `json:"session_id"`
			BotName     string `json:"bot_name"`
			UserID      string `json:"user_id"`
			Kind        string `json:"kind"`
			ToolName    string `json:"tool_name"`
			Reason      string `json:"reason"`
			CreatedAtMs int64  `json:"created_at_ms"`
		}

		schedules := []adminScheduleItem{}
		tasks := []adminTaskItem{}
		pending := []adminPendingActionItem{}

		if ok && db != nil {
			if rows, err := db.QueryContext(
				ctx,
				rebindAdminSQL(pg, `SELECT s.schedule_id, s.bot_id, COALESCE(b.name, ''), s.user_id, s.name, s.cron_expr, s.interval_minutes, s.once_at_ms, s.enabled, s.next_run_ms, s.last_run_ms, s.last_status
					FROM bot_schedules s LEFT JOIN bots b ON b.bot_id = s.bot_id
					WHERE s.org_id = ?
					ORDER BY s.enabled DESC, s.next_run_ms ASC
					LIMIT 100`),
				org,
			); err == nil {
				for rows.Next() {
					var it adminScheduleItem
					var en int
					if serr := rows.Scan(&it.ScheduleID, &it.BotID, &it.BotName, &it.UserID, &it.Name, &it.CronExpr, &it.IntervalMinutes, &it.OnceAtMs, &en, &it.NextRunMs, &it.LastRunMs, &it.LastStatus); serr == nil {
						it.Enabled = en != 0
						schedules = append(schedules, it)
					}
				}
				rows.Close()
			}

			if rows, err := db.QueryContext(
				ctx,
				rebindAdminSQL(pg, `SELECT t.handle, t.session_id, COALESCE(b.name, ''), s.user_id, t.kind, t.title, t.status, t.started_at_ms, t.ended_at_ms
					FROM agent_tasks t
					JOIN agent_sessions s ON s.session_id = t.session_id
					LEFT JOIN bots b ON b.bot_id = s.bot_id
					WHERE s.org_id = ?
					ORDER BY CASE WHEN t.status = 'running' THEN 0 ELSE 1 END, t.started_at_ms DESC
					LIMIT 50`),
				org,
			); err == nil {
				for rows.Next() {
					var it adminTaskItem
					if serr := rows.Scan(&it.Handle, &it.SessionID, &it.BotName, &it.UserID, &it.Kind, &it.Title, &it.Status, &it.StartedAtMs, &it.EndedAtMs); serr == nil {
						tasks = append(tasks, it)
					}
				}
				rows.Close()
			}

			if rows, err := db.QueryContext(
				ctx,
				rebindAdminSQL(pg, `SELECT a.id, a.session_id, COALESCE(b.name, ''), s.user_id, a.kind, a.tool_name, a.reason, a.created_at_ms
					FROM agent_actions a
					JOIN agent_sessions s ON s.session_id = a.session_id
					LEFT JOIN bots b ON b.bot_id = s.bot_id
					WHERE s.org_id = ? AND a.status = 'pending'
					ORDER BY a.created_at_ms DESC
					LIMIT 50`),
				org,
			); err == nil {
				for rows.Next() {
					var it adminPendingActionItem
					if serr := rows.Scan(&it.ActionID, &it.SessionID, &it.BotName, &it.UserID, &it.Kind, &it.ToolName, &it.Reason, &it.CreatedAtMs); serr == nil {
						pending = append(pending, it)
					}
				}
				rows.Close()
			}
		}

		return map[string]any{
			"schedules":       schedules,
			"tasks":           tasks,
			"pending_actions": pending,
		}, nil, true

	case "admin.audit.list":
		var p struct {
			Action string `json:"action"`
			Actor  string `json:"actor"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(params, &p)
		limit := p.Limit
		if limit <= 0 {
			limit = 100
		}
		if limit > 500 {
			limit = 500
		}
		type auditLogItem struct {
			ID          string          `json:"id"`
			OrgID       string          `json:"org_id"`
			ActorUserID string          `json:"actor_user_id"`
			Action      string          `json:"action"`
			TargetType  string          `json:"target_type"`
			TargetID    string          `json:"target_id"`
			Detail      json.RawMessage `json:"detail"`
			CreatedAtMs int64           `json:"created_at_ms"`
		}
		logs := []auditLogItem{}
		if ok && db != nil {
			q := `SELECT id, org_id, actor_user_id, action, target_type, target_id, detail_json, created_at_ms
				FROM admin_audit_logs WHERE org_id = ?`
			args := []any{caller.OrgID}
			if act := strings.TrimSpace(p.Action); act != "" {
				q += ` AND action LIKE ?`
				args = append(args, act+"%")
			}
			if actor := strings.TrimSpace(p.Actor); actor != "" {
				q += ` AND actor_user_id = ?`
				args = append(args, actor)
			}
			q += fmt.Sprintf(` ORDER BY created_at_ms DESC LIMIT %d`, limit)
			rows, err := db.QueryContext(ctx, rebindAdminSQL(pg, q), args...)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			defer rows.Close()
			for rows.Next() {
				var it auditLogItem
				var raw string
				if serr := rows.Scan(&it.ID, &it.OrgID, &it.ActorUserID, &it.Action, &it.TargetType, &it.TargetID, &raw, &it.CreatedAtMs); serr == nil {
					if raw == "" {
						raw = "{}"
					}
					it.Detail = json.RawMessage(raw)
					logs = append(logs, it)
				}
			}
		}
		return map[string]any{"logs": logs}, nil, true
	}

	return nil, nil, false
}
