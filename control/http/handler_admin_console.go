package controlhttp

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

type adminSystemStatusResponse struct {
	Runtime  service.AdminRuntimeInfo   `json:"runtime"`
	Quotas   service.AdminQuotasInfo    `json:"quotas"`
	Metrics  service.AdminMetricsInfo   `json:"metrics"`
	TopUsers []service.AdminTopUserItem `json:"top_users"`
}

type adminMachineItem struct {
	SandboxID     string `json:"sandbox_id"`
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

type adminOperationsResponse struct {
	Schedules      []service.AdminOperationSchedule      `json:"schedules"`
	Tasks          []service.AdminOperationTask          `json:"tasks"`
	PendingActions []service.AdminOperationPendingAction `json:"pending_actions"`
}

type adminAuditLogsResponse struct {
	Logs []service.AdminAuditLogItem `json:"logs"`
}

func (cp *Server) handleAdminSystemStatus(c *gin.Context) {
	ctx, _ := requestContext(c)
	metrics, topUsers := cp.QueryAdminSystemMetrics(ctx)
	c.JSON(http.StatusOK, adminSystemStatusResponse{
		Runtime:  cp.GetAdminRuntimeInfo(),
		Quotas:   cp.GetAdminQuotas(ctx),
		Metrics:  metrics,
		TopUsers: topUsers,
	})
}

func (cp *Server) handleAdminMachinesList(c *gin.Context) {
	ctx, _ := requestContext(c)

	driverName := ""
	desiredImage := ""
	machines := make([]adminMachineItem, 0)
	if cp.Sandboxes != nil {
		driverName = cp.Sandboxes.DriverName()
		desiredImage = cp.Sandboxes.DefaultRunnerImage()
		for _, inst := range cp.Sandboxes.ListAll() {
			online := false
			if cp.Runners != nil {
				_, online = cp.Runners.RunnerInfo(ctx, inst.SandboxID)
			}
			machines = append(machines, adminMachineItem{
				SandboxID:     inst.SandboxID,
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
		runners = cp.Runners.ListAllRunners()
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
	ctx, _ := requestContext(c)
	c.JSON(http.StatusOK, adminSettingsResponse{
		Quotas:  cp.GetAdminQuotas(ctx),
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
	quotas, err := cp.SaveAdminSettings(ctx, caller.UserID, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "settings.save", "settings", "platform", map[string]any{
		"max_tpm_global":     quotas.MaxTPMGlobal,
		"max_tpm_per_user":   quotas.MaxTPMPerUser,
		"max_turns_per_user": quotas.MaxTurnsPerUser,
		"allow_private_mcp":  quotas.AllowPrivateMCP,
	})
	c.JSON(http.StatusOK, adminSettingsResponse{
		Quotas:  quotas,
		Runtime: cp.GetAdminRuntimeInfo(),
	})
}

func (cp *Server) handleAdminOperationsList(c *gin.Context) {
	ctx, _ := requestContext(c)
	schedules, tasks, pendingActions := cp.QueryAdminOperations(ctx)
	c.JSON(http.StatusOK, adminOperationsResponse{
		Schedules:      schedules,
		Tasks:          tasks,
		PendingActions: pendingActions,
	})
}

func (cp *Server) handleAdminAuditLogsList(c *gin.Context) {
	ctx, _ := requestContext(c)
	limit := 100
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	logs, err := cp.ListAdminAuditLogs(ctx, limit)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if logs == nil {
		logs = make([]service.AdminAuditLogItem, 0)
	}
	c.JSON(http.StatusOK, adminAuditLogsResponse{Logs: logs})
}
