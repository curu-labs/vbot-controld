package controlhttp

import (
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleDeviceList(c *gin.Context) {
	ctx, caller := requestContext(c)
	records, err := cp.DesktopRecords(ctx, caller)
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

func (cp *Server) handleDeviceSetGrant(c *gin.Context) {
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
	dev, err := cp.UpdateDeviceGrant(ctx, caller, p.RunnerID, p.Grant, p.Name)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, api.DeviceSetGrantResult{Device: dev})
}

func (cp *Server) handleDeviceDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	runnerID := strings.TrimSpace(c.Param("runnerID"))
	if runnerID == "" {
		abortHTTPError(c, badRequestErr("missing runner_id"))
		return
	}
	if err := cp.DeleteDevice(ctx, caller, runnerID); err != nil {
		if errors.Is(err, service.ErrDeviceOnline) {
			abortHTTPError(c, badRequestErr(err.Error()))
			return
		}
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleDeviceRulesDelete(c *gin.Context) {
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
	rules, err := cp.DeleteDeviceRule(ctx, caller, runnerID, rule)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"runner_id": runnerID, "allow_rules": rules})
}
