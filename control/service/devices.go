package service

import (
	"context"
	"errors"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
)

// ErrDeviceOnline is returned when deleting a desktop device that is still connected.
var ErrDeviceOnline = errors.New("请先断开这台电脑")

func (cp *ControlPlane) findOwnedDesktopRecord(ctx context.Context, caller auth.Principal, runnerID string) (devices.Record, error) {
	records, err := cp.DesktopRecords(ctx, caller)
	if err != nil {
		return devices.Record{}, err
	}
	for _, d := range records {
		if d.RunnerID == runnerID {
			return d, nil
		}
	}
	return devices.Record{}, auth.ErrForbidden
}

// UpdateDeviceGrant updates a user's desktop device grant/name and returns the refreshed view.
func (cp *ControlPlane) UpdateDeviceGrant(ctx context.Context, caller auth.Principal, runnerID string, grant api.DeviceGrant, name string) (api.DeviceView, error) {
	d, err := cp.findOwnedDesktopRecord(ctx, caller, runnerID)
	if err != nil {
		return api.DeviceView{}, err
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return api.DeviceView{}, auth.ErrForbidden
	}
	if err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.set_grant", grant, strings.TrimSpace(name), ""); err != nil {
		return api.DeviceView{}, err
	}
	fresh, err := cp.findOwnedDesktopRecord(ctx, caller, runnerID)
	if err != nil {
		return api.DeviceView{}, err
	}
	return fresh.DeviceView, nil
}

// DeleteDevice removes an offline desktop device owned by caller.
func (cp *ControlPlane) DeleteDevice(ctx context.Context, caller auth.Principal, runnerID string) error {
	d, err := cp.findOwnedDesktopRecord(ctx, caller, runnerID)
	if err != nil {
		return err
	}
	if d.Online {
		return ErrDeviceOnline
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return auth.ErrForbidden
	}
	return (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.delete", "", "", "")
}

// DeleteDeviceRule removes one remembered desktop allow rule and returns the remaining rules.
func (cp *ControlPlane) DeleteDeviceRule(ctx context.Context, caller auth.Principal, runnerID, rule string) ([]string, error) {
	d, err := cp.findOwnedDesktopRecord(ctx, caller, runnerID)
	if err != nil {
		return nil, err
	}
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return nil, auth.ErrForbidden
	}
	if err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.rules.delete", "", "", rule); err != nil {
		return nil, err
	}
	fresh, err := cp.findOwnedDesktopRecord(ctx, caller, runnerID)
	if err != nil {
		return nil, err
	}
	return fresh.AllowRules, nil
}
