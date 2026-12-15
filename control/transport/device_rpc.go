package transport

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) desktopRecords(ctx context.Context, caller tenant.Principal) ([]devices.Record, error) {
	gdb, ok := cp.gormDatabase()
	if !ok {
		return nil, tenant.ErrForbidden
	}
	records, err := (devices.Registry{GDB: gdb}).List(ctx, caller)
	if err != nil {
		return nil, err
	}
	for i := range records {
		d := &records[i]
		d.Online = cp.Runners != nil && cp.Runners.DesktopOnline(ctx, caller, d.RunnerID, d.WorkspaceKey)
	}
	return records, nil
}

func (cp *ControlPlane) handleDeviceRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	switch method {
	case "device.list", "device.set_grant", "device.delete", "device.rules.delete":
	default:
		return nil, nil, false
	}
	var p struct {
		api.DeviceSetGrantParams
		Rule string `json:"rule"`
	}
	if len(params) > 0 && json.Unmarshal(params, &p) != nil {
		return nil, invalidParams("invalid device parameters"), true
	}
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		return nil, mapDomainError(err), true
	}
	if method == "device.list" {
		out := make([]api.DeviceView, 0, len(records))
		for _, d := range records {
			out = append(out, d.DeviceView)
		}
		return map[string]any{"devices": out}, nil, true
	}
	if p.RunnerID == "" {
		return nil, invalidParams("missing runner_id"), true
	}
	if method == "device.set_grant" {
		switch p.Grant {
		case api.GrantNever, api.GrantAsk, api.GrantEdit, api.GrantAll:
		default:
			return nil, invalidParams("invalid device grant"), true
		}
	}
	if method == "device.rules.delete" && p.Rule == "" {
		return nil, invalidParams("missing rule"), true
	}
	for _, d := range records {
		if d.RunnerID != p.RunnerID {
			continue
		}
		if method == "device.delete" && d.Online {
			return nil, invalidParams("请先断开这台电脑"), true
		}
		gdb, ok := cp.gormDatabase()
		if !ok {
			return nil, mapDomainError(tenant.ErrForbidden), true
		}
		err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, method, p.Grant, strings.TrimSpace(p.Name), p.Rule)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if method == "device.delete" {
			return map[string]bool{"deleted": true}, nil, true
		}
		fresh, err := cp.desktopRecords(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		for _, v := range fresh {
			if v.RunnerID == p.RunnerID {
				if method == "device.rules.delete" {
					return map[string]any{"runner_id": p.RunnerID, "allow_rules": v.AllowRules}, nil, true
				}
				return api.DeviceSetGrantResult{Device: v.DeviceView}, nil, true
			}
		}
		break
	}
	return nil, mapDomainError(tenant.ErrForbidden), true
}
