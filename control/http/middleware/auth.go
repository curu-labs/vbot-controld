package middleware

import (
	"log/slog"
	"net/http"

	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/telemetry"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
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

func attachCallerTelemetry(c *gin.Context, caller tenant.Principal) {
	ctx := telemetry.WithAttrs(c.Request.Context(),
		telemetry.OrgID(caller.OrgID),
		telemetry.UserID(caller.UserID),
	)
	c.Request = c.Request.WithContext(ctx)
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.SetAttributes(
			attribute.String("org_id", caller.OrgID),
			attribute.String("user_id", caller.UserID),
		)
	}
}

// RequireAuthJSON authenticates a bearer token and returns a JSON HTTP 401 on failure.
func RequireAuthJSON(authn RequestAuthenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := authn(c.Request)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "http auth rejected", "path", c.Request.URL.Path, "error", err)
			response.AbortErrorJSON(c, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		c.Set(contextPrincipalKey, caller)
		attachCallerTelemetry(c, caller)
		c.Next()
	}
}

// RequireAdminJSON authenticates a bearer token and verifies an active admin principal.
func RequireAdminJSON(authn RequestAuthenticator, checkAdmin AdminVerifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := authn(c.Request)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "http admin auth rejected", "path", c.Request.URL.Path, "error", err)
			response.AbortErrorJSON(c, http.StatusUnauthorized, "未登录或登录已过期")
			return
		}
		if status, msg := checkAdmin(c.Request, caller); status != 0 {
			slog.WarnContext(c.Request.Context(), "http admin permission denied",
				"path", c.Request.URL.Path,
				"org_id", caller.OrgID,
				"user_id", caller.UserID,
				"status", status,
			)
			response.AbortErrorJSON(c, status, msg)
			return
		}
		c.Set(contextPrincipalKey, caller)
		attachCallerTelemetry(c, caller)
		c.Next()
	}
}
