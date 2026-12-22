package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// OriginChecker reports whether a browser `Origin` header is allowlisted for the request.
type OriginChecker func(r *http.Request, origin string) bool

// CORS attaches allowlisted CORS headers and answers browser `OPTIONS` preflight
// requests with `204 No Content` (skipping internal runner endpoints).
func CORS(allowed OriginChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if path == "/ws/runner" || path == "/ws/desktop-tunnel" || path == "/internal/runner-rpc" || strings.HasPrefix(path, "/internal/desktop-proxy/") {
			c.Next()
			return
		}
		origin := c.GetHeader("Origin")
		if origin != "" && allowed != nil && allowed(c.Request, origin) {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Writer.Header().Add("Vary", "Origin")
			c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, Last-Event-ID")
			c.Header("Access-Control-Expose-Headers", "X-Request-ID, X-Trace-ID")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}
