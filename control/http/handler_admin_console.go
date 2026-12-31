package controlhttp

import (
	"context"
	"net/http"
	"sort"

	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

type AdminSystemStatusResponse struct {
	Runtime  service.AdminRuntimeInfo   `json:"runtime"`
	Quotas   service.AdminQuotasInfo    `json:"quotas"`
	Metrics  service.AdminMetricsInfo   `json:"metrics"`
	TopUsers []service.AdminTopUserItem `json:"top_users"`
}

type AdminMachineItem struct {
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

type AdminMachinesResponse struct {
	Driver       string                      `json:"driver"`
	DesiredImage string                      `json:"desired_image,omitempty"`
	Machines     []AdminMachineItem          `json:"machines"`
	Runners      []runner.AdminRunnerSummary `json:"runners"`
}

type AdminSettingsResponse struct {
	Quotas  service.AdminQuotasInfo  `json:"quotas"`
	Runtime service.AdminRuntimeInfo `json:"runtime"`
}

type AdminSettingsSaveRequest struct {
	MaxTPMGlobal    int  `json:"max_tpm_global"`
	MaxTPMPerUser   int  `json:"max_tpm_per_user"`
	MaxTurnsPerUser int  `json:"max_turns_per_user"`
	AllowPrivateMCP bool `json:"allow_private_mcp,omitempty"`
}

type AdminOperationsResponse struct {
	Schedules      []service.AdminOperationSchedule      `json:"schedules"`
	Tasks          []service.AdminOperationTask          `json:"tasks"`
	PendingActions []service.AdminOperationPendingAction `json:"pending_actions"`
}

type AdminAuditLogsResponse struct {
	Logs []service.AdminAuditLogItem `json:"logs"`
}

// Type aliases preserved for existing in-package tests (`admin_console_test.go`).
type (
	adminSystemStatusResponse = AdminSystemStatusResponse
	adminMachineItem          = AdminMachineItem
	adminMachinesResponse     = AdminMachinesResponse
	adminSettingsResponse     = AdminSettingsResponse
	adminOperationsResponse   = AdminOperationsResponse
	adminAuditLogsResponse    = AdminAuditLogsResponse
)

// --- Huma Typed Request / Response Contracts for Admin Console ---

type adminSystemStatusOutput struct {
	Body AdminSystemStatusResponse
}

type adminMachinesOutput struct {
	Body AdminMachinesResponse
}

type adminSettingsOutput struct {
	Body AdminSettingsResponse
}

type adminSettingsSaveInput struct {
	Body AdminSettingsSaveRequest
}

type adminOperationsOutput struct {
	Body AdminOperationsResponse
}

type adminAuditLogsInput struct {
	Limit int `query:"limit" minimum:"1" maximum:"500" default:"100" doc:"返回条数上限（默认 100，最大 500）"`
}

type adminAuditLogsOutput struct {
	Body AdminAuditLogsResponse
}

func (cp *Server) registerAdminConsoleHumaRoutes(admin huma.API) {
	huma.Register(admin, huma.Operation{
		OperationID: "getAdminSystemStatus",
		Method:      http.MethodGet,
		Path:        "/system/status",
		Summary:     "获取系统运行状态、配额、汇总指标与用量排行",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSystemStatus)

	huma.Register(admin, huma.Operation{
		OperationID: "listAdminMachines",
		Method:      http.MethodGet,
		Path:        "/machines",
		Summary:     "获取全平台云电脑与在线 Runner 列表",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMachinesList)

	huma.Register(admin, huma.Operation{
		OperationID: "getAdminSettings",
		Method:      http.MethodGet,
		Path:        "/settings",
		Summary:     "读取平台配额与运行时配置",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSettingsGet)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminSettings",
		Method:      http.MethodPut,
		Path:        "/settings",
		Summary:     "保存平台配额配置并立即生效",
		Tags:        []string{"Admin"},
	}, cp.humaAdminSettingsSave)

	huma.Register(admin, huma.Operation{
		OperationID: "listAdminOperations",
		Method:      http.MethodGet,
		Path:        "/operations",
		Summary:     "获取全平台定时任务、后台任务与待处理动作列表",
		Tags:        []string{"Admin"},
	}, cp.humaAdminOperationsList)

	huma.Register(admin, huma.Operation{
		OperationID: "listAdminAuditLogs",
		Method:      http.MethodGet,
		Path:        "/audit-logs",
		Summary:     "查询管理后台审计日志",
		Tags:        []string{"Admin"},
	}, cp.humaAdminAuditLogsList)
}

func (cp *Server) humaAdminSystemStatus(ctx context.Context, _ *struct{}) (*adminSystemStatusOutput, error) {
	metrics, topUsers := cp.QueryAdminSystemMetrics(ctx)
	if topUsers == nil {
		topUsers = []service.AdminTopUserItem{}
	}
	return &adminSystemStatusOutput{
		Body: AdminSystemStatusResponse{
			Runtime:  cp.GetAdminRuntimeInfo(),
			Quotas:   cp.GetAdminQuotas(ctx),
			Metrics:  metrics,
			TopUsers: topUsers,
		},
	}, nil
}

func (cp *Server) humaAdminMachinesList(ctx context.Context, _ *struct{}) (*adminMachinesOutput, error) {
	driverName := ""
	desiredImage := ""
	machines := make([]AdminMachineItem, 0)
	if cp.Sandboxes != nil {
		driverName = cp.Sandboxes.DriverName()
		desiredImage = cp.Sandboxes.DefaultRunnerImage()
		for _, inst := range cp.Sandboxes.ListAll() {
			online := false
			if cp.Runners != nil {
				_, online = cp.Runners.RunnerInfo(ctx, inst.SandboxID)
			}
			machines = append(machines, AdminMachineItem{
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
		if list := cp.Runners.ListAllRunners(); list != nil {
			runners = list
		}
		sort.Slice(runners, func(i, j int) bool {
			return runners[i].LastSeenMs > runners[j].LastSeenMs
		})
	}

	return &adminMachinesOutput{
		Body: AdminMachinesResponse{
			Driver:       driverName,
			DesiredImage: desiredImage,
			Machines:     machines,
			Runners:      runners,
		},
	}, nil
}

func (cp *Server) humaAdminSettingsGet(ctx context.Context, _ *struct{}) (*adminSettingsOutput, error) {
	return &adminSettingsOutput{
		Body: AdminSettingsResponse{
			Quotas:  cp.GetAdminQuotas(ctx),
			Runtime: cp.GetAdminRuntimeInfo(),
		},
	}, nil
}

func (cp *Server) humaAdminSettingsSave(ctx context.Context, in *adminSettingsSaveInput) (*adminSettingsOutput, error) {
	caller := humaCaller(ctx)
	quotas, err := cp.SaveAdminSettings(ctx, caller.UserID, service.SaveAdminSettingsInput{
		MaxTPMGlobal:    in.Body.MaxTPMGlobal,
		MaxTPMPerUser:   in.Body.MaxTPMPerUser,
		MaxTurnsPerUser: in.Body.MaxTurnsPerUser,
		AllowPrivateMCP: in.Body.AllowPrivateMCP,
	})
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "settings.save", "settings", "platform", map[string]any{
		"max_tpm_global":     quotas.MaxTPMGlobal,
		"max_tpm_per_user":   quotas.MaxTPMPerUser,
		"max_turns_per_user": quotas.MaxTurnsPerUser,
		"allow_private_mcp":  quotas.AllowPrivateMCP,
	})
	return &adminSettingsOutput{
		Body: AdminSettingsResponse{
			Quotas:  quotas,
			Runtime: cp.GetAdminRuntimeInfo(),
		},
	}, nil
}

func (cp *Server) humaAdminOperationsList(ctx context.Context, _ *struct{}) (*adminOperationsOutput, error) {
	schedules, tasks, pendingActions := cp.QueryAdminOperations(ctx)
	if schedules == nil {
		schedules = []service.AdminOperationSchedule{}
	}
	if tasks == nil {
		tasks = []service.AdminOperationTask{}
	}
	if pendingActions == nil {
		pendingActions = []service.AdminOperationPendingAction{}
	}
	return &adminOperationsOutput{
		Body: AdminOperationsResponse{
			Schedules:      schedules,
			Tasks:          tasks,
			PendingActions: pendingActions,
		},
	}, nil
}

func (cp *Server) humaAdminAuditLogsList(ctx context.Context, in *adminAuditLogsInput) (*adminAuditLogsOutput, error) {
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	logs, err := cp.ListAdminAuditLogs(ctx, limit)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if logs == nil {
		logs = make([]service.AdminAuditLogItem, 0)
	}
	return &adminAuditLogsOutput{Body: AdminAuditLogsResponse{Logs: logs}}, nil
}
