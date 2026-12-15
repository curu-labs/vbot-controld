package transport

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.ReleaseMode)
}

// Engine builds a configured Gin HTTP router with layered middleware (RequestID,
// Recovery, CORS, and Bearer/Admin authentication) for the ControlPlane.
func (cp *ControlPlane) Engine() *gin.Engine {
	cp.bindSandboxStore()
	cp.bindOIDCStore()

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
		engine.Any("/ws/runner", gin.WrapF(cp.Runners.ServeWS))
		engine.Any("/internal/runner-rpc", gin.WrapF(cp.Runners.ServeInternalForward))
	}

	// Authentication & Enterprise Identity endpoints
	engine.GET("/auth/config", cp.serveAuthConfig)
	engine.GET("/auth/login", cp.serveAuthLogin)
	engine.GET("/auth/oidc/login", cp.serveAuthLogin)
	engine.GET("/api/auth/oidc/login", cp.serveAuthLogin)
	engine.POST("/auth/local/login", cp.serveLocalLoginHTTP)
	engine.POST("/api/auth/login", cp.serveLocalLoginHTTP)
	engine.POST("/auth/refresh", cp.serveAuthRefresh)
	engine.POST("/api/auth/refresh", cp.serveAuthRefresh)
	engine.POST("/auth/logout", cp.serveAuthLogout)
	engine.POST("/api/auth/logout", cp.serveAuthLogout)
	engine.POST("/auth/logout-all", reqAuthJSON, cp.serveAuthLogoutAll)
	engine.POST("/api/auth/logout-all", reqAuthJSON, cp.serveAuthLogoutAll)
	engine.POST("/api/auth/password", reqAuthJSON, cp.serveLocalPasswordHTTP)
	engine.POST("/api/admin/users", reqAdminJSON, cp.serveAdminUsersHTTP)

	callbackPaths := map[string]bool{
		"/auth/callback":          true,
		"/auth/oidc/callback":     true,
		"/api/auth/callback":      true,
		"/api/auth/oidc/callback": true,
	}
	for _, p := range []string{"/auth/callback", "/auth/oidc/callback", "/api/auth/callback", "/api/auth/oidc/callback"} {
		engine.GET(p, cp.serveAuthCallback)
	}
	if cp.OIDC != nil {
		if customCb := strings.TrimSpace(cp.OIDC.RedirectCallbackPath()); customCb != "" && !callbackPaths[customCb] && isSafeCustomCallbackPath(customCb) {
			engine.GET(customCb, cp.serveAuthCallback)
		}
	}

	engine.POST("/auth/token/exchange", cp.serveAuthTokenExchange)
	engine.GET("/auth/mcp/oauth/callback", cp.serveMcpOAuthCallbackHTTP)

	// Authenticated REST APIs
	apiGroup := engine.Group("/api")
	{
		apiGroup.GET("/usage", reqAuth, cp.serveUserUsageHTTP)

		teamMems := apiGroup.Group("/team-memories", reqAuthJSON)
		teamMems.GET("", cp.serveListTeamMemoriesHTTP)
		teamMems.POST("", cp.serveCreateTeamMemoryHTTP)
		teamMems.GET("/journal", cp.serveListTeamMemoryJournalHTTP)
		teamMems.PATCH("/:memoryID", cp.servePatchTeamMemoryHTTP)
		teamMems.DELETE("/:memoryID", cp.serveDeleteTeamMemoryHTTP)

		apiGroup.POST("/memory-journal/:id/undo", reqAuthJSON, cp.serveMemoryJournalHTTP)

		botUpload := apiGroup.Group("/bots/:botID/upload", reqAuth)
		botUpload.PUT("", cp.serveBotUploadHTTP)
		botUpload.POST("", cp.serveBotUploadHTTP)

		botMems := apiGroup.Group("/bots/:botID/memories", reqAuthJSON)
		botMems.GET("", cp.serveListBotMemoriesHTTP)
		botMems.POST("", cp.serveCreateBotMemoryHTTP)
		botMems.GET("/journal", cp.serveListBotMemoryJournalHTTP)
		botMems.POST("/tidy", cp.serveTidyBotMemoriesHTTP)
		botMems.PATCH("/:memoryID", cp.servePatchBotMemoryHTTP)
		botMems.DELETE("/:memoryID", cp.serveDeleteBotMemoryHTTP)

		apiGroup.GET("/sessions/:id/export.md", reqAuth, cp.serveSessionExportHTTP)
		apiGroup.GET("/sessions/:id/export", reqAuth, cp.serveSessionExportHTTP)
		apiGroup.GET("/deliverables/:id/content", reqAuth, cp.serveDeliverableContentHTTP)
	}

	// Webhooks
	webhooks := engine.Group("/webhooks")
	{
		webhooks.POST("/vcoder", cp.serveVCoderWebhook)
		webhooks.POST("/feishu/events", cp.serveFeishuEvents)
		webhooks.POST("/feishu/card", cp.serveFeishuCardAction)
	}

	// Client WebSocket & JSON-RPC
	engine.Any("/ws/client", cp.serveClientWS)
	engine.POST("/rpc", cp.serveHTTPRPC)

	engine.NoMethod(func(c *gin.Context) {
		response.AbortPlainError(c, http.StatusMethodNotAllowed, http.StatusText(http.StatusMethodNotAllowed))
	})

	engine.NoRoute(func(c *gin.Context) {
		response.AbortPlainError(c, http.StatusNotFound, "404 page not found")
	})

	return engine
}

// Handler returns the Gin HTTP engine as a standard `http.Handler`.
func (cp *ControlPlane) Handler() http.Handler {
	return cp.Engine()
}

func (cp *ControlPlane) verifyHTTPAdmin(r *http.Request, caller tenant.Principal) (int, string) {
	local := cp.LocalAuth
	if local == nil {
		return http.StatusInternalServerError, "认证存储不可用"
	}
	if local.IsUserDisabled(r.Context(), caller) || !cp.isAdminPrincipal(r.Context(), caller) {
		return http.StatusForbidden, "需要管理员权限"
	}
	return 0, ""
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
