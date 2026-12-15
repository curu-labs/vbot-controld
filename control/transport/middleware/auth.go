package middleware

import (
	"net/http"

	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

const contextPrincipalKey = "vbot_caller_principal"

// RequestAuthenticator authenticates an HTTP request into a `tenant.Principal`.
type RequestAuthenticator func(r *http.Request) (tenant.Principal, error)

// AdminVerifier checks whether an authenticated `tenant.Principal` is an active admin.
// Returns `(status, errMsg)` when denied, or `(0, "")` when permitted.
type AdminVerifier func(r *http.Request, caller tenant.Principal) (int, string)

// Principal extracts the authenticated `tenant.Principal` stored by `RequireAuth*`.
func Principal(c *gin.Context) (tenant.Principal, bool) {
	if v, ok := c.Get(contextPrincipalKey); ok {
		if p, ok := v.(tenant.Principal); ok {
			return p, true
		}
	}
	return tenant.Principal{}, false
}

// RequireAuth authenticates a bearer token and returns a plain HTTP 401 on failure.
func RequireAuth(authn RequestAuthenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := authn(c.Request)
		if err != nil {
			response.AbortPlainError(c, http.StatusUnauthorized, err.Error())
			return
		}
		c.Set(contextPrincipalKey, caller)
		c.Next()
	}
}

// RequireAuthJSON authenticates a bearer token and returns a JSON HTTP 401 on failure.
func RequireAuthJSON(authn RequestAuthenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := authn(c.Request)
		if err != nil {
			response.AbortErrorJSON(c, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		c.Set(contextPrincipalKey, caller)
		c.Next()
	}
}

// RequireAdminJSON authenticates a bearer token and verifies an active admin principal.
func RequireAdminJSON(authn RequestAuthenticator, checkAdmin AdminVerifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := authn(c.Request)
		if err != nil {
			response.AbortErrorJSON(c, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		if status, msg := checkAdmin(c.Request, caller); status != 0 {
			response.AbortErrorJSON(c, status, msg)
			return
		}
		c.Set(contextPrincipalKey, caller)
		c.Next()
	}
}
