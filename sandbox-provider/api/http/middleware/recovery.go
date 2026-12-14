package middleware

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/gin-gonic/gin"
)

// Recovery catches panics in downstream handlers and returns a uniform 500 JSON envelope.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[provisionerd] panic recovered (request_id=%s path=%s): %v\n%s",
					response.RequestID(c), c.Request.URL.Path, rec, debug.Stack())
				if !c.Writer.Written() {
					response.Fail(c, http.StatusInternalServerError, response.CodeInternalError, fmt.Sprintf("internal server panic: %v", rec))
				} else {
					c.Abort()
				}
			}
		}()
		c.Next()
	}
}
