package transport

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

type authedHTTPHandler func(w http.ResponseWriter, r *http.Request, caller tenant.Principal)

// Engine builds a configured Gin HTTP router with layered middleware (RequestID,
// Recovery, CORS, and Bearer/Admin authentication) for the ControlPlane.
func (cp *ControlPlane) Engine() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.HandleMethodNotAllowed = true
	_ = engine.SetTrustedProxies(nil)

	engine.Use(
		middleware.RequestID(),
		middleware.Recovery(),
		middleware.CORS(cp.originAllowed),
	)

	reqAuth := middleware.RequireAuth(cp.authenticateRequest)
	reqAuthJSON := middleware.RequireAuthJSON(cp.authenticateRequest)
	reqAdminJSON := middleware.RequireAdminJSON(cp.authenticateRequest, cp.verifyHTTPAdmin)

	engine.GET("/healthz", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/json", []byte(`{"status":"ok"}`))
	})

	if cp.Runners != nil {
		engine.Any("/ws/runner", wrapStdHandler(cp.Runners.ServeWS))
		engine.Any("/internal/runner-rpc", wrapStdHandler(cp.Runners.ServeInternalForward))
	}

	// Authentication & Enterprise Identity endpoints
	engine.GET("/auth/config", wrapStdHandler(cp.serveAuthConfig))
	engine.GET("/auth/login", wrapStdHandler(cp.serveAuthLogin))
	engine.GET("/auth/oidc/login", wrapStdHandler(cp.serveAuthLogin))
	engine.GET("/api/auth/oidc/login", wrapStdHandler(cp.serveAuthLogin))
	engine.POST("/auth/local/login", wrapStdHandler(cp.serveLocalLoginHTTP))
	engine.POST("/api/auth/login", wrapStdHandler(cp.serveLocalLoginHTTP))
	engine.POST("/auth/refresh", wrapStdHandler(cp.serveAuthRefresh))
	engine.POST("/api/auth/refresh", wrapStdHandler(cp.serveAuthRefresh))
	engine.POST("/auth/logout", wrapStdHandler(cp.serveAuthLogout))
	engine.POST("/api/auth/logout", wrapStdHandler(cp.serveAuthLogout))
	engine.POST("/auth/logout-all", reqAuthJSON, wrapAuthedHandler(cp.serveAuthLogoutAll))
	engine.POST("/api/auth/logout-all", reqAuthJSON, wrapAuthedHandler(cp.serveAuthLogoutAll))
	engine.POST("/api/auth/password", reqAuthJSON, wrapAuthedHandler(cp.serveLocalPasswordHTTP))
	engine.POST("/api/admin/users", reqAdminJSON, wrapAuthedHandler(cp.serveAdminUsersHTTP))

	callbackPaths := map[string]bool{
		"/auth/callback":          true,
		"/auth/oidc/callback":     true,
		"/api/auth/callback":      true,
		"/api/auth/oidc/callback": true,
	}
	for _, p := range []string{"/auth/callback", "/auth/oidc/callback", "/api/auth/callback", "/api/auth/oidc/callback"} {
		engine.GET(p, wrapStdHandler(cp.serveAuthCallback))
	}
	if cp.OIDC != nil {
		if customCb := strings.TrimSpace(cp.OIDC.RedirectCallbackPath()); customCb != "" && !callbackPaths[customCb] && isSafeCustomCallbackPath(customCb) {
			engine.GET(customCb, wrapStdHandler(cp.serveAuthCallback))
		}
	}

	engine.POST("/auth/token/exchange", wrapStdHandler(cp.serveAuthTokenExchange))
	engine.GET("/auth/mcp/oauth/callback", wrapStdHandler(cp.serveMcpOAuthCallbackHTTP))

	// Authenticated REST APIs
	apiGroup := engine.Group("/api")
	{
		apiGroup.GET("/usage", reqAuth, wrapAuthedHandler(cp.serveUserUsageHTTP))

		teamMems := apiGroup.Group("/team-memories", reqAuthJSON)
		teamMems.GET("", wrapAuthedHandler(cp.serveTeamMemoriesHTTP))
		teamMems.POST("", wrapAuthedHandler(cp.serveTeamMemoriesHTTP))
		teamMems.GET("/journal", wrapAuthedRestHandler("journal", cp.serveTeamMemoriesHTTP))
		teamMems.PATCH("/:memoryID", wrapAuthedParamHandler("memoryID", cp.serveTeamMemoriesHTTP))
		teamMems.DELETE("/:memoryID", wrapAuthedParamHandler("memoryID", cp.serveTeamMemoriesHTTP))

		apiGroup.POST("/memory-journal/:id/undo", reqAuthJSON, wrapAuthedHandler(cp.serveMemoryJournalHTTP))

		botUpload := apiGroup.Group("/bots/:botID/upload", reqAuth)
		botUpload.PUT("", wrapAuthedHandler(cp.serveBotUploadHTTP))
		botUpload.POST("", wrapAuthedHandler(cp.serveBotUploadHTTP))

		botMems := apiGroup.Group("/bots/:botID/memories", reqAuthJSON)
		botMems.GET("", wrapAuthedHandler(cp.serveBotMemoriesHTTP))
		botMems.POST("", wrapAuthedHandler(cp.serveBotMemoriesHTTP))
		botMems.GET("/journal", wrapAuthedRestHandler("journal", cp.serveBotMemoriesHTTP))
		botMems.POST("/tidy", wrapAuthedRestHandler("tidy", cp.serveBotMemoriesHTTP))
		botMems.PATCH("/:memoryID", wrapAuthedParamHandler("memoryID", cp.serveBotMemoriesHTTP))
		botMems.DELETE("/:memoryID", wrapAuthedParamHandler("memoryID", cp.serveBotMemoriesHTTP))

		apiGroup.GET("/sessions/:id/export.md", reqAuth, wrapAuthedHandler(cp.serveSessionExportHTTP))
		apiGroup.GET("/sessions/:id/export", reqAuth, wrapAuthedHandler(cp.serveSessionExportHTTP))
		apiGroup.GET("/deliverables/:id/content", reqAuth, wrapAuthedHandler(cp.serveDeliverableContentHTTP))
	}

	// Webhooks
	webhooks := engine.Group("/webhooks")
	{
		webhooks.POST("/vcoder", wrapStdHandler(cp.serveVCoderWebhook))
		webhooks.POST("/feishu/events", wrapStdHandler(cp.serveFeishuEvents))
		webhooks.POST("/feishu/card", wrapStdHandler(cp.serveFeishuCardAction))
	}

	// Client WebSocket & JSON-RPC
	engine.Any("/ws/client", wrapStdHandler(cp.serveClientWS))
	engine.POST("/rpc", wrapStdHandler(cp.serveHTTPRPC))

	engine.NoMethod(func(c *gin.Context) {
		response.AbortPlainError(c, http.StatusMethodNotAllowed, http.StatusText(http.StatusMethodNotAllowed))
	})

	engine.NoRoute(func(c *gin.Context) {
		distDir := strings.TrimSpace(cp.WebDistDir)
		if distDir != "" && (c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead) {
			cp.serveWebBotSPA(distDir).ServeHTTP(c.Writer, c.Request)
			return
		}
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
	})

	return engine
}

// Handler returns the Gin HTTP engine as a standard `http.Handler`.
func (cp *ControlPlane) Handler() http.Handler {
	return cp.Engine()
}

func (cp *ControlPlane) verifyHTTPAdmin(r *http.Request, caller tenant.Principal) (int, string) {
	local := cp.ensureLocalAuthStore()
	if local == nil {
		return http.StatusInternalServerError, "认证存储不可用"
	}
	if local.IsUserDisabled(r.Context(), caller) || !cp.isAdminPrincipal(r.Context(), caller) {
		return http.StatusForbidden, "需要管理员权限"
	}
	return 0, ""
}

func syncPathValues(c *gin.Context) {
	for _, p := range c.Params {
		val := p.Value
		if p.Key == "rest" {
			val = strings.TrimPrefix(val, "/")
		}
		c.Request.SetPathValue(p.Key, val)
	}
}

func wrapStdHandler(fn http.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		syncPathValues(c)
		fn(c.Writer, c.Request)
	}
}

func wrapAuthedHandler(fn authedHTTPHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortPlainError(c, http.StatusUnauthorized, tenant.ErrUnauthorized.Error())
			return
		}
		syncPathValues(c)
		fn(c.Writer, c.Request, caller)
	}
}

func wrapAuthedRestHandler(fixedRest string, fn authedHTTPHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortPlainError(c, http.StatusUnauthorized, tenant.ErrUnauthorized.Error())
			return
		}
		syncPathValues(c)
		c.Request.SetPathValue("rest", fixedRest)
		fn(c.Writer, c.Request, caller)
	}
}

func wrapAuthedParamHandler(paramKey string, fn authedHTTPHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, ok := middleware.Principal(c)
		if !ok {
			response.AbortPlainError(c, http.StatusUnauthorized, tenant.ErrUnauthorized.Error())
			return
		}
		syncPathValues(c)
		c.Request.SetPathValue("rest", c.Param(paramKey))
		fn(c.Writer, c.Request, caller)
	}
}

func isSafeCustomCallbackPath(customCb string) bool {
	if !strings.HasPrefix(customCb, "/") || strings.ContainsAny(customCb, ":*") {
		return false
	}
	reserved := map[string]bool{
		"/": true, "/healthz": true, "/ws/runner": true, "/internal/runner-rpc": true,
		"/auth/config": true, "/auth/login": true, "/auth/oidc/login": true, "/api/auth/oidc/login": true,
		"/auth/local/login": true, "/api/auth/login": true,
		"/auth/refresh": true, "/api/auth/refresh": true,
		"/auth/logout": true, "/api/auth/logout": true,
		"/auth/logout-all": true, "/api/auth/logout-all": true,
		"/api/auth/password": true, "/api/admin/users": true,
		"/auth/token/exchange": true, "/auth/mcp/oauth/callback": true, "/ws/client": true, "/rpc": true,
		"/api/usage": true, "/api/team-memories": true,
	}
	if reserved[customCb] {
		return false
	}
	for _, prefix := range []string{
		"/api/team-memories/",
		"/api/memory-journal/",
		"/api/bots/",
		"/api/sessions/",
		"/api/deliverables/",
		"/webhooks/",
	} {
		if strings.HasPrefix(customCb, prefix) {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	response.WriteJSON(w, v)
}

func writeHTTPErrorJSON(w http.ResponseWriter, status int, msg string) {
	response.WriteErrorJSON(w, status, msg)
}
