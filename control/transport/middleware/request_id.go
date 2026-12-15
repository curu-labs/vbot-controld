// Package middleware provides Gin HTTP middleware (request ID, panic recovery,
// CORS preflight, and bearer/admin authentication) for `control/transport`.
package middleware

import (
	"strings"

	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// RequestID propagates an incoming `X-Request-ID` header or generates a UUIDv4 for tracing.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := strings.TrimSpace(c.GetHeader(response.HeaderRequestID))
		if reqID == "" || len(reqID) > 128 {
			reqID = uuid.NewString()
		}
		c.Set(response.ContextRequestID, reqID)
		c.Header(response.HeaderRequestID, reqID)
		c.Next()
	}
}
