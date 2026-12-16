package middleware

import (
	"fmt"
	"net/http"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

// Recovery catches panics in downstream handlers and returns a uniform 500 JSON envelope.
func Recovery() gin.HandlerFunc {
	return ginmw.Recovery(func(c *gin.Context, rec any) {
		response.Fail(c, http.StatusInternalServerError, response.CodeInternalError, fmt.Sprintf("internal server panic: %v", rec))
	})
}
