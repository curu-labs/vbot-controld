package controlhttp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/runner"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Machine, Sandboxes & Runners ---

// NullableSandboxInstance encodes as SandboxInstance or JSON null and emits an
// OpenAPI 3.1 `oneOf: [$ref SandboxInstance, {type: null}]` schema.
type NullableSandboxInstance struct {
	Instance *providermodel.SandboxInstance
}

func (n NullableSandboxInstance) MarshalJSON() ([]byte, error) {
	if n.Instance == nil {
		return []byte("null"), nil
	}
	return json.Marshal(n.Instance)
}

func (n *NullableSandboxInstance) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" || trimmed == "null" {
		n.Instance = nil
		return nil
	}
	var inst providermodel.SandboxInstance
	if err := json.Unmarshal(b, &inst); err != nil {
		return err
	}
	n.Instance = &inst
	return nil
}

func (NullableSandboxInstance) Schema(r huma.Registry) *huma.Schema {
	ref := r.Schema(reflect.TypeFor[providermodel.SandboxInstance](), true, "")
	return &huma.Schema{
		OneOf: []*huma.Schema{
			ref,
			{Type: huma.TypeNull},
		},
	}
}

type MachineStatusResponse struct {
	MachineID    string                  `json:"machine_id"`
	PoolEnabled  bool                    `json:"pool_enabled"`
	Machine      NullableSandboxInstance `json:"machine"`
	LocalRunners []runner.RunnerSummary  `json:"local_runners"`
}

type machineStatusOutput struct {
	Body MachineStatusResponse
}

type sandboxInstanceOutput struct {
	Body providermodel.SandboxInstance
}

type MachineDesktopSessionBody struct {
	VncURL string `json:"vnc_url" doc:"相对路径形式的 noVNC 启动地址（含短时效 ticket）"`
}

type machineDesktopSessionOutput struct {
	Body MachineDesktopSessionBody
}

type ProvisionSandboxRequest struct {
	RepoURL    string `json:"repo_url,omitempty"`
	GitBranch  string `json:"git_branch,omitempty"`
	ForceNew   bool   `json:"force_new,omitempty"`
	Persistent bool   `json:"persistent,omitempty"`
}

type provisionSandboxInput struct {
	Body *ProvisionSandboxRequest
}

type SandboxListBody struct {
	Sandboxes []providermodel.SandboxInstance `json:"sandboxes"`
}

type listSandboxesOutput struct {
	Body SandboxListBody
}

type releaseSandboxInput struct {
	SandboxID string `path:"sandboxID"`
}

type ReleaseSandboxBody struct {
	Released bool `json:"released"`
}

type releaseSandboxOutput struct {
	Body ReleaseSandboxBody
}

type RunnerListBody struct {
	Runners []runner.RunnerSummary `json:"runners"`
}

type listRunnersOutput struct {
	Body RunnerListBody
}

func (cp *Server) registerInfraHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "getMachineStatus",
		Method:      http.MethodGet,
		Path:        "/machine",
		Summary:     "查询云端办公电脑状态",
		Tags:        []string{"Infrastructure"},
	}, cp.humaMachineStatus)

	huma.Register(authed, huma.Operation{
		OperationID: "wakeMachine",
		Method:      http.MethodPost,
		Path:        "/machine/wake",
		Summary:     "唤醒云端办公电脑",
		Tags:        []string{"Infrastructure"},
	}, cp.humaMachineWake)

	huma.Register(authed, huma.Operation{
		OperationID: "createMachineDesktopSession",
		Method:      http.MethodPost,
		Path:        "/machine/desktop/session",
		Summary:     "签发云电脑 noVNC 远程桌面启动会话",
		Tags:        []string{"Infrastructure"},
		Errors:      []int{http.StatusConflict},
	}, cp.humaMachineDesktopSession)

	huma.Register(authed, huma.Operation{
		OperationID: "provisionSandbox",
		Method:      http.MethodPost,
		Path:        "/sandboxes",
		Summary:     "申请分配云端沙箱实例",
		Tags:        []string{"Infrastructure"},
	}, cp.humaSandboxProvision)

	huma.Register(authed, huma.Operation{
		OperationID: "listSandboxes",
		Method:      http.MethodGet,
		Path:        "/sandboxes",
		Summary:     "列出当前用户的沙箱实例",
		Tags:        []string{"Infrastructure"},
	}, cp.humaSandboxList)

	huma.Register(authed, huma.Operation{
		OperationID: "releaseSandbox",
		Method:      http.MethodDelete,
		Path:        "/sandboxes/{sandboxID}",
		Summary:     "释放沙箱实例",
		Tags:        []string{"Infrastructure"},
	}, cp.humaSandboxRelease)

	huma.Register(authed, huma.Operation{
		OperationID: "listRunners",
		Method:      http.MethodGet,
		Path:        "/runners",
		Summary:     "列出当前用户可见的在线 Runner",
		Tags:        []string{"Infrastructure"},
	}, cp.humaRunnerList)
}

func (cp *Server) humaMachineStatus(ctx context.Context, _ *struct{}) (*machineStatusOutput, error) {
	caller := humaCaller(ctx)
	machineID := providersvc.UserMachineID(caller)
	var machine *providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		for _, inst := range cp.Sandboxes.ListForUser(caller) {
			if inst.SandboxID == machineID || inst.Persistent {
				copyInst := inst
				machine = &copyInst
				break
			}
		}
	}
	localRunners := []runner.RunnerSummary{}
	if cp.Runners != nil {
		if listed := cp.Runners.ListRunners(ctx, caller); listed != nil {
			localRunners = listed
		}
	}
	return &machineStatusOutput{
		Body: MachineStatusResponse{
			MachineID:    machineID,
			PoolEnabled:  cp.Sandboxes != nil,
			Machine:      NullableSandboxInstance{Instance: machine},
			LocalRunners: localRunners,
		},
	}, nil
}

func (cp *Server) humaMachineWake(ctx context.Context, _ *struct{}) (*sandboxInstanceOutput, error) {
	caller := humaCaller(ctx)
	if cp.Sandboxes == nil {
		return nil, humaHTTPError(ctx, internalErr("cloud machine pool is not enabled on this server"))
	}
	inst, err := cp.Sandboxes.EnsureUserMachine(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &sandboxInstanceOutput{Body: inst}, nil
}

func (cp *Server) humaMachineDesktopSession(ctx context.Context, _ *struct{}) (*machineDesktopSessionOutput, error) {
	caller := humaCaller(ctx)
	if cp.Sandboxes == nil {
		return nil, humaHTTPError(ctx, internalErr("cloud machine pool is not enabled on this server"))
	}
	if cp.Authn == nil || !cp.Authn.Enabled() {
		return nil, humaHTTPError(ctx, internalErr("authenticator is not configured"))
	}

	machineID := providersvc.UserMachineID(caller)
	var readyInst *providermodel.SandboxInstance
	for _, inst := range cp.Sandboxes.ListForUser(caller) {
		if inst.SandboxID == machineID || inst.Persistent {
			copyInst := inst
			readyInst = &copyInst
			break
		}
	}
	if readyInst == nil || readyInst.Status != providermodel.StatusReady {
		status := ""
		if readyInst != nil {
			status = string(readyInst.Status)
		}
		slog.WarnContext(ctx, "desktop session rejected: machine not ready",
			"sandbox_id", machineID,
			"machine_status", status,
		)
		return nil, humaHTTPError(ctx, &httpError{
			Status:  http.StatusConflict,
			Code:    codeMachineNotReady,
			Message: "云电脑尚未就绪，请先唤醒云电脑",
		})
	}

	ctx = telemetry.WithAttrs(ctx, telemetry.SandboxID(readyInst.SandboxID))
	if cp.Runners == nil || !cp.Runners.WaitDesktopTunnelOnline(ctx, readyInst.SandboxID, desktopTunnelWaitTimeout) {
		slog.WarnContext(ctx, "desktop session rejected: desktop tunnel offline")
		return nil, humaHTTPError(ctx, &httpError{
			Status:  http.StatusConflict,
			Code:    codeMachineNotReady,
			Message: "云电脑桌面通道尚未就绪，请稍后重试",
		})
	}

	ticket, err := cp.Authn.SignScopedToken(desktopTokenClaims{
		Aud:       desktopTicketAud,
		UserID:    caller.UserID,
		SandboxID: readyInst.SandboxID,
		ExpUnix:   time.Now().Add(desktopTicketTTL).Unix(),
	})
	if err != nil {
		slog.ErrorContext(ctx, "desktop session ticket sign failed", "error", err)
		return nil, humaHTTPError(ctx, internalErr("failed to sign desktop ticket: "+err.Error()))
	}

	slog.InfoContext(ctx, "desktop session issued",
		"ticket_ttl_s", int(desktopTicketTTL.Seconds()),
	)
	return &machineDesktopSessionOutput{
		Body: MachineDesktopSessionBody{
			VncURL: desktopLaunchPath + "?ticket=" + url.QueryEscape(ticket),
		},
	}, nil
}

func (cp *Server) humaSandboxProvision(ctx context.Context, in *provisionSandboxInput) (*sandboxInstanceOutput, error) {
	if cp.Sandboxes == nil {
		return nil, humaHTTPError(ctx, internalErr("cloud sandbox pool is not enabled"))
	}
	var req providermodel.ProvisionRequest
	if in.Body != nil {
		req = providermodel.ProvisionRequest{
			RepoURL:    in.Body.RepoURL,
			GitBranch:  in.Body.GitBranch,
			ForceNew:   in.Body.ForceNew,
			Persistent: in.Body.Persistent,
		}
	}
	inst, err := cp.Sandboxes.Provision(ctx, humaCaller(ctx), req)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &sandboxInstanceOutput{Body: inst}, nil
}

func (cp *Server) humaSandboxList(ctx context.Context, _ *struct{}) (*listSandboxesOutput, error) {
	caller := humaCaller(ctx)
	var list []providermodel.SandboxInstance
	if cp.Sandboxes != nil {
		list = cp.Sandboxes.ListForUser(caller)
	}
	if list == nil {
		list = []providermodel.SandboxInstance{}
	}
	return &listSandboxesOutput{Body: SandboxListBody{Sandboxes: list}}, nil
}

func (cp *Server) humaSandboxRelease(ctx context.Context, in *releaseSandboxInput) (*releaseSandboxOutput, error) {
	if cp.Sandboxes == nil {
		return nil, humaHTTPError(ctx, internalErr("cloud sandbox pool is not enabled"))
	}
	sandboxID := strings.TrimSpace(in.SandboxID)
	if sandboxID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing sandbox_id"))
	}
	if err := cp.Sandboxes.Release(ctx, humaCaller(ctx), sandboxID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &releaseSandboxOutput{Body: ReleaseSandboxBody{Released: true}}, nil
}

func (cp *Server) humaRunnerList(ctx context.Context, _ *struct{}) (*listRunnersOutput, error) {
	runners := []runner.RunnerSummary{}
	if cp.Runners != nil {
		if listed := cp.Runners.ListRunners(ctx, humaCaller(ctx)); listed != nil {
			runners = listed
		}
	}
	return &listRunnersOutput{Body: RunnerListBody{Runners: runners}}, nil
}
