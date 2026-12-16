package middleware

import (
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

// RequestID propagates an incoming `X-Request-ID` header or generates a new UUIDv4 for tracing.
func RequestID() gin.HandlerFunc {
	return ginmw.RequestID()
}
