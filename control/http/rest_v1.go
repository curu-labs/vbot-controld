package controlhttp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
)

// requireActiveUser ensures authenticated requests come from non-disabled accounts
// (used by remaining non-JSON / SSE plain-Gin routes under /api/v1).
func (cp *Server) requireActiveUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortCodeJSON(c, http.StatusUnauthorized, response.CodeUnauthorized, "未登录或登录已过期")
			return
		}
		ctx := auth.WithPrincipal(c.Request.Context(), caller)
		cp.BindSandboxStore()
		if local := cp.LocalAuth; local != nil && local.IsUserDisabled(ctx, caller) {
			response.AbortCodeJSON(c, http.StatusForbidden, response.CodeForbidden, "账号已被管理员禁用")
			return
		}
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

func queryBool(c *gin.Context, key string) bool {
	v := strings.ToLower(strings.TrimSpace(c.Query(key)))
	return v == "1" || v == "true" || v == "yes"
}

// --- Session Export, Upload & Deliverable Content (supports both JSON and binary/markdown) ---

func (cp *Server) restSessionExport(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	wantsJSON := format == "json" || (format == "" && strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/markdown"))
	if wantsJSON {
		caller, _ := middleware.Principal(c)
		sid, _ := url.PathUnescape(strings.TrimSpace(c.Param("id")))
		filename, md, err := cp.BuildSessionMarkdownExport(c.Request.Context(), caller, sid, time.Now())
		if err != nil {
			if errors.Is(err, ErrSessionExportNotFound) {
				abortHTTPError(c, notFoundErr(err.Error()))
				return
			}
			abortHTTPError(c, internalErr(err.Error()))
			return
		}
		c.JSON(http.StatusOK, gin.H{"filename": filename, "markdown": md})
		return
	}
	cp.serveSessionExportHTTP(c)
}

func (cp *Server) restBotUpload(c *gin.Context) {
	ct := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Type")))
	if strings.HasPrefix(ct, "application/json") && c.Query("name") == "" {
		cp.handleBotUploadJSON(c)
		return
	}
	cp.serveBotUploadHTTP(c)
}

func (cp *Server) restDeliverableContent(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	accept := strings.ToLower(c.GetHeader("Accept"))
	if format == "json" || (format == "" && strings.Contains(accept, "application/json")) {
		cp.handleDeliverableContentJSON(c)
		return
	}
	cp.serveDeliverableContentHTTP(c)
}

// registerV1Routes mounts all C2 v3 `/api/v1/...` typed Huma v2 JSON endpoints
// and remaining streaming/binary/redirect plain-Gin endpoints on the Gin engine.
func (cp *Server) registerV1Routes(engine *gin.Engine, reqAuthJSON gin.HandlerFunc) huma.API {
	humaAPI := cp.newHumaAPI(engine)

	authedHuma := huma.NewGroup(humaAPI, "/api/v1")
	authedHuma.UseMiddleware(cp.humaRequireActiveUser(humaAPI))
	authedHuma.UseSimpleModifier(humaBearerSecurityModifier)

	adminHuma := huma.NewGroup(humaAPI, "/api/v1/admin")
	adminHuma.UseMiddleware(cp.humaRequireAdmin(humaAPI))
	adminHuma.UseSimpleModifier(humaBearerSecurityModifier)

	// Public / auth-only JSON routes (`/healthz`, `/auth/*`, `/api/v1/auth/me`)
	cp.registerHealthAndAuthHumaRoutes(humaAPI)
	cp.registerLocalAuthHumaRoutes(humaAPI, authedHuma)

	// Authenticated active-user typed Huma v2 domains (`/api/v1/*`)
	cp.registerUserLLMHumaRoutes(authedHuma)
	cp.registerUserUsageAndFactsHumaRoutes(authedHuma)
	cp.registerSessionHumaRoutes(authedHuma)
	cp.registerTakeoverHumaRoutes(authedHuma)
	cp.registerInfraHumaRoutes(authedHuma)
	cp.registerWorkspaceFilesHumaRoutes(authedHuma)
	cp.registerBotHumaRoutes(authedHuma)
	cp.registerBotOpsHumaRoutes(authedHuma)
	cp.registerAuthorizationHumaRoutes(authedHuma)
	cp.registerMarketShareHumaRoutes(authedHuma)
	cp.registerMemoryHumaRoutes(authedHuma)
	cp.registerDeviceHumaRoutes(authedHuma)
	cp.registerEcosystemHumaRoutes(authedHuma)
	cp.registerAppOAuthHumaRoutes(authedHuma)
	cp.registerSkillsHumaRoutes(authedHuma)
	cp.registerChannelHumaRoutes(authedHuma, adminHuma)
	cp.registerRemoteTaskHumaRoutes(authedHuma, adminHuma)

	// Platform Admin typed Huma v2 domains (`/api/v1/admin/*`)
	cp.registerAdminCatalogHumaRoutes(adminHuma)
	cp.registerAdminConsoleHumaRoutes(adminHuma)
	cp.registerAdminHubHumaRoutes(adminHuma)
	cp.registerAdminUsersHumaRoutes(adminHuma)

	// Non-JSON / SSE / binary / iframe-proxy plain-Gin routes under `/api/v1`
	v1 := engine.Group("/api/v1")
	v1.GET("/machine/desktop/launch", cp.handleMachineDesktopLaunch)
	v1.GET("/machine/desktop/proxy/*filepath", cp.handleMachineDesktopProxy)
	v1.HEAD("/machine/desktop/proxy/*filepath", cp.handleMachineDesktopProxy)

	authed := v1.Group("", reqAuthJSON, cp.requireActiveUser())
	{
		authed.GET("/sessions/:id/events", cp.serveSessionEventsSSE)
		authed.GET("/sessions/:id/export", cp.restSessionExport)
		authed.GET("/deliverables/:id/content", cp.restDeliverableContent)
		authed.POST("/bots/:botID/upload", cp.restBotUpload)
	}

	return humaAPI
}
