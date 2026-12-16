package middleware

import (
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

// AccessLogger logs requests via unified structured slog middleware.
func AccessLogger() gin.HandlerFunc {
	return ginmw.AccessLog()
}
