package transport

import (
	"context"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/devices"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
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

func (cp *ControlPlane) handleDeviceList(c *gin.Context) {
	ctx, caller := requestContext(c)
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	out := make([]api.DeviceView, 0, len(records))
	for _, d := range records {
		out = append(out, d.DeviceView)
	}
	c.JSON(http.StatusOK, gin.H{"devices": out})
}

func (cp *ControlPlane) handleDeviceSetGrant(c *gin.Context) {
	ctx, caller := requestContext(c)
	runnerID := strings.TrimSpace(c.Param("runnerID"))
	var p api.DeviceSetGrantParams
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("invalid device parameters"))
		return
	}
	if runnerID != "" {
		p.RunnerID = runnerID
	}
	if p.RunnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	switch p.Grant {
	case api.GrantNever, api.GrantAsk, api.GrantEdit, api.GrantAll:
	default:
		abortHTTPError(c, badRequestErr("invalid device grant"))
		return
	}
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	for _, d := range records {
		if d.RunnerID != p.RunnerID {
			continue
		}
		gdb, ok := cp.gormDatabase()
		if !ok {
			abortDomainError(c, tenant.ErrForbidden)
			return
		}
		if err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.set_grant", p.Grant, strings.TrimSpace(p.Name), ""); err != nil {
			abortDomainError(c, err)
			return
		}
		fresh, err := cp.desktopRecords(ctx, caller)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		for _, v := range fresh {
			if v.RunnerID == p.RunnerID {
				c.JSON(http.StatusOK, api.DeviceSetGrantResult{Device: v.DeviceView})
				return
			}
		}
		break
	}
	abortDomainError(c, tenant.ErrForbidden)
}

func (cp *ControlPlane) handleDeviceDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	runnerID := strings.TrimSpace(c.Param("runnerID"))
	if runnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	for _, d := range records {
		if d.RunnerID != runnerID {
			continue
		}
		if d.Online {
			abortHTTPError(c, badRequestErr("请先断开这台电脑"))
			return
		}
		gdb, ok := cp.gormDatabase()
		if !ok {
			abortDomainError(c, tenant.ErrForbidden)
			return
		}
		if err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.delete", "", "", ""); err != nil {
			abortDomainError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"deleted": true})
		return
	}
	abortDomainError(c, tenant.ErrForbidden)
}

func (cp *ControlPlane) handleDeviceRulesDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	runnerID := strings.TrimSpace(c.Param("runnerID"))
	rule := strings.TrimSpace(c.Query("rule"))
	if runnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	if rule == "" {
		abortHTTPError(c, badRequestErr("missing rule"))
		return
	}
	records, err := cp.desktopRecords(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	for _, d := range records {
		if d.RunnerID != runnerID {
			continue
		}
		gdb, ok := cp.gormDatabase()
		if !ok {
			abortDomainError(c, tenant.ErrForbidden)
			return
		}
		if err := (devices.Registry{GDB: gdb}).Update(ctx, caller, d, "device.rules.delete", "", "", rule); err != nil {
			abortDomainError(c, err)
			return
		}
		fresh, err := cp.desktopRecords(ctx, caller)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		for _, v := range fresh {
			if v.RunnerID == runnerID {
				c.JSON(http.StatusOK, gin.H{"runner_id": runnerID, "allow_rules": v.AllowRules})
				return
			}
		}
		break
	}
	abortDomainError(c, tenant.ErrForbidden)
}
