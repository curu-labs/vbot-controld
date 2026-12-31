package controlhttp

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/danielgtaylor/huma/v2"
)

type DeviceListBody struct {
	Devices []api.DeviceView `json:"devices"`
}

type listDevicesOutput struct {
	Body DeviceListBody
}

type DeviceSetGrantRequest struct {
	Grant api.DeviceGrant `json:"grant"`
	Name  string          `json:"name,omitempty"`
}

type setDeviceGrantInput struct {
	RunnerID string `path:"runnerID" doc:"Runner / 设备 ID"`
	Body     DeviceSetGrantRequest
}

type setDeviceGrantOutput struct {
	Body api.DeviceSetGrantResult
}

type devicePathInput struct {
	RunnerID string `path:"runnerID" doc:"Runner / 设备 ID"`
}

type deleteDeviceRuleInput struct {
	RunnerID string `path:"runnerID" doc:"Runner / 设备 ID"`
	Rule     string `query:"rule" required:"true"`
}

type DeviceRuleDeleteBody struct {
	RunnerID   string   `json:"runner_id"`
	AllowRules []string `json:"allow_rules"`
}

type deleteDeviceRuleOutput struct {
	Body DeviceRuleDeleteBody
}

func (cp *Server) registerDeviceHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listDevices",
		Method:      http.MethodGet,
		Path:        "/devices",
		Summary:     "列出用户名下的桌面端 `desktop_local` 设备及授权档位",
		Tags:        []string{"Infrastructure"},
	}, cp.humaDeviceList)

	huma.Register(authed, huma.Operation{
		OperationID: "setDeviceGrant",
		Method:      http.MethodPut,
		Path:        "/devices/{runnerID}/grant",
		Summary:     "修改本机设备 4 档授权档位或显示名",
		Tags:        []string{"Infrastructure"},
	}, cp.humaDeviceSetGrant)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteDevice",
		Method:      http.MethodDelete,
		Path:        "/devices/{runnerID}",
		Summary:     "解绑离线旧设备记录",
		Tags:        []string{"Infrastructure"},
	}, cp.humaDeviceDelete)

	huma.Register(authed, huma.Operation{
		OperationID: "deleteDeviceRule",
		Method:      http.MethodDelete,
		Path:        "/devices/{runnerID}/rules",
		Summary:     "删除设备级单条“始终允许”放行规则",
		Tags:        []string{"Infrastructure"},
	}, cp.humaDeviceRulesDelete)
}

func (cp *Server) humaDeviceList(ctx context.Context, _ *struct{}) (*listDevicesOutput, error) {
	caller := humaCaller(ctx)
	records, err := cp.DesktopRecords(ctx, caller)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	out := make([]api.DeviceView, 0, len(records))
	for _, d := range records {
		out = append(out, d.DeviceView)
	}
	return &listDevicesOutput{Body: DeviceListBody{Devices: out}}, nil
}

func (cp *Server) humaDeviceSetGrant(ctx context.Context, in *setDeviceGrantInput) (*setDeviceGrantOutput, error) {
	caller := humaCaller(ctx)
	runnerID := strings.TrimSpace(in.RunnerID)
	if runnerID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing runner_id"))
	}
	switch in.Body.Grant {
	case api.GrantNever, api.GrantAsk, api.GrantEdit, api.GrantAll:
	default:
		return nil, humaHTTPError(ctx, badRequestErr("invalid device grant"))
	}
	dev, err := cp.UpdateDeviceGrant(ctx, caller, runnerID, in.Body.Grant, in.Body.Name)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &setDeviceGrantOutput{Body: api.DeviceSetGrantResult{Device: dev}}, nil
}

func (cp *Server) humaDeviceDelete(ctx context.Context, in *devicePathInput) (*deletedOutput, error) {
	caller := humaCaller(ctx)
	runnerID := strings.TrimSpace(in.RunnerID)
	if runnerID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing runner_id"))
	}
	if err := cp.DeleteDevice(ctx, caller, runnerID); err != nil {
		if errors.Is(err, service.ErrDeviceOnline) {
			return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
		}
		return nil, humaDomainError(ctx, err)
	}
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaDeviceRulesDelete(ctx context.Context, in *deleteDeviceRuleInput) (*deleteDeviceRuleOutput, error) {
	caller := humaCaller(ctx)
	runnerID := strings.TrimSpace(in.RunnerID)
	rule := strings.TrimSpace(in.Rule)
	if runnerID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing runner_id"))
	}
	if rule == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing rule"))
	}
	rules, err := cp.DeleteDeviceRule(ctx, caller, runnerID, rule)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if rules == nil {
		rules = []string{}
	}
	return &deleteDeviceRuleOutput{Body: DeviceRuleDeleteBody{RunnerID: runnerID, AllowRules: rules}}, nil
}
