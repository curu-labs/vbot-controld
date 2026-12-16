package middleware

import (
	"net/http"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

// Recovery catches panics in request handlers so a bug in one endpoint returns
// HTTP 500 `{"error":"internal server error"}` instead of tearing down the connection.
func Recovery() gin.HandlerFunc {
	return ginmw.Recovery(func(c *gin.Context, _ any) {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "internal server error")
	})
}
