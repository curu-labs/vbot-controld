package http

import (
	nethttp "net/http"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/handler"
	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/middleware"
	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

func (s *Server) registerRoutes(engine *gin.Engine, bodyLimit int64, accessLog bool) {
	engine.Use(
		ginmw.Trace("provisionerd"),
		middleware.RequestID(),
	)
	if accessLog {
		engine.Use(middleware.AccessLogger())
	}
	engine.Use(
		middleware.Recovery(),
		middleware.MaxBodyBytes(bodyLimit),
	)

	engine.NoRoute(func(c *gin.Context) {
		response.Fail(c, nethttp.StatusNotFound, response.CodeNotFound, "route not found")
	})
	engine.NoMethod(func(c *gin.Context) {
		response.Fail(c, nethttp.StatusMethodNotAllowed, response.CodeMethodNotAllowed, "method not allowed")
	})

	health := handler.NewHealthHandler(s.driver)
	engine.GET("/healthz", health.Healthz)
	engine.GET("/readyz", health.Readyz)

	machines := handler.NewMachineHandler(s.driver)
	v1 := engine.Group("/api/v1", middleware.BearerAuth(s.token))
	{
		machineGroup := v1.Group("/machines/:id", middleware.ValidateSandboxID())
		machineGroup.PUT("", machines.Create)
		machineGroup.GET("", machines.Get)
		machineGroup.POST("/start", machines.Start)
		machineGroup.POST("/stop", machines.Stop)
		machineGroup.DELETE("", machines.Delete)
	}
}
