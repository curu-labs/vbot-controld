package handler

import (
	nethttp "net/http"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/gin-gonic/gin"
)

// HealthHandler serves Kubernetes liveness and readiness probe endpoints.
type HealthHandler struct {
	driver model.Driver
}

func NewHealthHandler(driver model.Driver) *HealthHandler {
	return &HealthHandler{driver: driver}
}

// Healthz handles `GET /healthz`.
func (h *HealthHandler) Healthz(c *gin.Context) {
	response.OK(c, response.HealthStatus{
		Status: "ok",
		Driver: h.driver.Name(),
	})
}

// Readyz handles `GET /readyz`.
func (h *HealthHandler) Readyz(c *gin.Context) {
	if rc, ok := h.driver.(model.ReadinessChecker); ok {
		if err := rc.CheckReady(c.Request.Context()); err != nil {
			response.Fail(c, nethttp.StatusServiceUnavailable, response.CodeInternalError, "driver not ready: "+err.Error())
			return
		}
	}
	response.OK(c, response.HealthStatus{
		Status: "ready",
		Driver: h.driver.Name(),
	})
}
