// Package middleware provides Gin HTTP middleware (request ID, panic recovery,
// CORS preflight, and bearer/admin authentication) for `control/http`.
package middleware

import (
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

// RequestID propagates an incoming `X-Request-ID` header or generates a UUIDv4 for tracing.
func RequestID() gin.HandlerFunc {
	return ginmw.RequestID()
}
