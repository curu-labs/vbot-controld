package middleware

import (
	"log"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/gin-gonic/gin"
)

// AccessLogger logs non-probe requests with method, path, HTTP status, latency, and request ID.
func AccessLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if path == "/healthz" || path == "/readyz" {
			c.Next()
			return
		}
		start := time.Now()
		c.Next()
		log.Printf("[provisionerd] %s %s -> %d (%s, req_id=%s)",
			c.Request.Method,
			path,
			c.Writer.Status(),
			time.Since(start).Round(100*time.Microsecond),
			response.RequestID(c),
		)
	}
}
