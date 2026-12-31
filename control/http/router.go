package controlhttp

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/telemetry/ginmw"
	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.ReleaseMode)
}

// Engine builds a configured Gin HTTP router with layered middleware (RequestID,
// Recovery, CORS, and Bearer/Admin authentication) for the ControlPlane.
func (cp *Server) Engine() *gin.Engine {
	cp.BindSandboxStore()
	cp.BindOIDCStore()

	engine := gin.New()
	engine.HandleMethodNotAllowed = true
	_ = engine.SetTrustedProxies(nil)

	engine.Use(
		ginmw.Trace("controld"),
		middleware.RequestID(),
		ginmw.AccessLog(),
		middleware.Recovery(),
		middleware.CORS(cp.originAllowed),
	)

	reqAuthJSON := middleware.RequireAuthJSON(cp.AuthenticateRequest)
	reqAdminJSON := middleware.RequireAdminJSON(cp.AuthenticateRequest, cp.verifyHTTPAdmin)

	engine.GET("/healthz", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/json", []byte(`{"status":"ok"}`))
	})
	engine.GET("/readyz", func(c *gin.Context) {
		pctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		if ready, reason := cp.ReadyStatus(pctx); !ready {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": reason})
			return
		}
		c.Data(http.StatusOK, "application/json", []byte(`{"status":"ok"}`))
	})

	// 管理后台 Web：前端构建产物内嵌在二进制中，与 /api/v1 同源同端口。
	engine.GET("/admin", serveAdminWeb(adminWebFS))
	engine.GET("/admin/*filepath", serveAdminWeb(adminWebFS))

	if cp.Runners != nil {
		engine.Any("/ws/runner", gin.WrapF(cp.Runners.ServeWS))
		engine.Any("/ws/desktop-tunnel", gin.WrapF(cp.Runners.ServeDesktopTunnelWS))
		engine.Any("/internal/runner-rpc", gin.WrapF(cp.Runners.ServeInternalForward))
		engine.GET("/internal/desktop-proxy/:sandbox_id/*filepath", cp.handleInternalDesktopProxy)
		engine.HEAD("/internal/desktop-proxy/:sandbox_id/*filepath", cp.handleInternalDesktopProxy)
	}

	// Internal S2S Channel Gateway inbound endpoints (HMAC-SHA256 authenticated per adapter)
	internalCh := engine.Group("/internal/channel-gateway/:channel/inbound")
	{
		internalCh.POST("/message", cp.handleChannelGatewayInboundMessage)
		internalCh.POST("/approval", cp.handleChannelGatewayInboundApproval)
		internalCh.POST("/question", cp.handleChannelGatewayInboundQuestion)
		internalCh.POST("/redeem-bind-code", cp.handleChannelGatewayInboundRedeemBindCode)
		internalCh.POST("/onboarding-connected", cp.handleChannelGatewayInboundOnboardingConnected)
	}

	// Authentication & Enterprise Identity endpoints (consolidated under /auth/*)
	engine.GET("/auth/config", cp.serveAuthConfig)
	engine.GET("/auth/login", cp.serveAuthLogin)
	engine.GET("/auth/oidc/login", cp.serveAuthLogin)
	engine.POST("/auth/local/login", cp.serveLocalLoginHTTP)
	engine.POST("/auth/refresh", cp.serveAuthRefresh)
	engine.POST("/auth/logout", cp.serveAuthLogout)
	engine.POST("/auth/logout-all", reqAuthJSON, cp.serveAuthLogoutAll)

	callbackPaths := map[string]bool{
		"/auth/callback":      true,
		"/auth/oidc/callback": true,
	}
	for _, p := range []string{"/auth/callback", "/auth/oidc/callback"} {
		engine.GET(p, cp.serveAuthCallback)
	}
	if cp.OIDC != nil {
		if customCb := strings.TrimSpace(cp.OIDC.RedirectCallbackPath()); customCb != "" && !callbackPaths[customCb] && isSafeCustomCallbackPath(customCb) {
			engine.GET(customCb, cp.serveAuthCallback)
		}
	}

	engine.POST("/auth/token/exchange", cp.serveAuthTokenExchange)
	engine.GET("/auth/mcp/oauth/callback", cp.serveMcpOAuthCallbackHTTP)

	// C2 v3 Client HTTP REST + SSE API (`/api/v1/...`)
	cp.registerV1Routes(engine, reqAuthJSON, reqAdminJSON)

	// Webhooks (signed remote task engine status callbacks)
	engine.POST("/webhooks/remote-task/:engine", cp.serveRemoteTaskWebhook)

	engine.NoMethod(func(c *gin.Context) {
		response.AbortCodeJSON(c, http.StatusMethodNotAllowed, response.CodeNotFound, http.StatusText(http.StatusMethodNotAllowed))
	})

	engine.NoRoute(func(c *gin.Context) {
		response.AbortCodeJSON(c, http.StatusNotFound, response.CodeNotFound, "not found")
	})

	return engine
}

func (cp *Server) verifyHTTPAdmin(r *http.Request, caller auth.Principal) (int, string) {
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(r.Context(), caller) {
		return http.StatusForbidden, "账号已被管理员禁用"
	}
	if !cp.IsAdminPrincipal(r.Context(), caller) {
		return http.StatusForbidden, "admin privilege required"
	}
	return 0, ""
}

func isSafeCustomCallbackPath(customCb string) bool {
	if !strings.HasPrefix(customCb, "/") || strings.ContainsAny(customCb, ":*") {
		return false
	}
	reserved := map[string]bool{
		"/": true, "/healthz": true, "/readyz": true, "/ws/runner": true, "/ws/desktop-tunnel": true,
		"/internal/runner-rpc": true, "/internal/desktop-proxy": true,
		"/auth/config": true, "/auth/login": true, "/auth/oidc/login": true,
		"/auth/local/login": true, "/auth/refresh": true,
		"/auth/logout": true, "/auth/logout-all": true,
		"/auth/token/exchange": true, "/auth/mcp/oauth/callback": true,
		"/admin": true,
	}
	if reserved[customCb] {
		return false
	}
	for _, prefix := range []string{
		"/api/v1/",
		"/internal/",
		"/webhooks/",
		"/admin",
	} {
		if strings.HasPrefix(customCb, prefix) {
			return false
		}
	}
	return true
}
