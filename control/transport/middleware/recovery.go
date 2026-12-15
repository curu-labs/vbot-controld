package middleware

import (
	"log"
	"net/http"
	"runtime/debug"

	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/gin-gonic/gin"
)

// Recovery catches panics in request handlers so a bug in one endpoint returns
// HTTP 500 `{"error":"internal server error"}` instead of tearing down the connection.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[controld] http panic on %s %s (request_id=%s): %v\n%s",
					c.Request.Method, c.Request.URL.Path, response.RequestID(c), rec, debug.Stack())
				if !c.Writer.Written() {
					response.AbortErrorJSON(c, http.StatusInternalServerError, "internal server error")
				} else {
					c.Abort()
				}
			}
		}()
		c.Next()
	}
}
