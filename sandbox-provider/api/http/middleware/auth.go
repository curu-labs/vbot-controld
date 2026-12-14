package middleware

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/sandbox-provider/api/http/response"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/gin-gonic/gin"
)

// BearerAuth enforces constant-time Bearer token verification against `PROVISIONER_TOKEN`.
func BearerAuth(expectedToken string) gin.HandlerFunc {
	expectedBytes := []byte(expectedToken)
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		got, hasPrefix := strings.CutPrefix(authHeader, "Bearer ")
		got = strings.TrimSpace(got)
		if !hasPrefix || len(expectedBytes) == 0 || subtle.ConstantTimeCompare([]byte(got), expectedBytes) != 1 {
			response.Fail(c, http.StatusUnauthorized, response.CodeUnauthorized, "invalid or missing bearer token")
			return
		}
		c.Next()
	}
}

// ValidateSandboxID validates `:id` path parameters before entering machine handlers.
func ValidateSandboxID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		if err := model.ValidateSandboxID(id); err != nil {
			response.Fail(c, http.StatusBadRequest, response.CodeInvalidArgument, err.Error())
			return
		}
		c.Next()
	}
}
