package handler

import (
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
	response.OK(c, response.HealthStatus{
		Status: "ready",
		Driver: h.driver.Name(),
	})
}
