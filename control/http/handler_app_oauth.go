package controlhttp

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/gin-gonic/gin"
)

func (cp *Server) serveMcpOAuthCallbackHTTP(c *gin.Context) {
	apps := cp.Apps
	if apps == nil {
		response.AbortPlainError(c, http.StatusServiceUnavailable, "ecosystem store unavailable")
		return
	}
	state := c.Query("state")
	code := c.Query("code")
	conn, returnOrigin, err := apps.CompleteOAuthCallback(c.Request.Context(), state, code)
	if err != nil {
		response.AbortPlainError(c, http.StatusBadRequest, "OAuth 授权失败: "+err.Error())
		return
	}
	if strings.TrimSpace(returnOrigin) != "" {
		if safeOrigin, oerr := sso.SanitizeAllowedReturnOrigin(returnOrigin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0); oerr == nil && safeOrigin != "" {
			c.Redirect(http.StatusFound, safeOrigin)
			return
		}
	}
	body := fmt.Sprintf("<!doctype html><html><body><h3>✅ 已成功连接外部应用：%s</h3><p>可以关闭此窗口返回 VBot 工作台。</p></body></html>", conn.Name)
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(body))
}

func (cp *Server) handleAppsCatalogList(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"apps": []ecosystem.CatalogApp{}})
		return
	}
	list, err := apps.ListCatalogForUser(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"apps": list})
}

func (cp *Server) handleAppsCatalogConnect(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		Slug           string  `json:"slug"`
		Token          string  `json:"token"`
		EndpointURL    *string `json:"endpoint_url"`
		ToolServiceURL *string `json:"tool_service_url"`
		BotID          string  `json:"bot_id"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("请指定要连接的应用标识（slug）"))
		return
	}
	if appID := strings.TrimSpace(c.Param("appID")); appID != "" {
		p.Slug = appID
	}
	if strings.TrimSpace(p.Slug) == "" {
		abortHTTPError(c, badRequestErr("请指定要连接的应用标识（slug）"))
		return
	}
	endpointOverride := ""
	if p.EndpointURL != nil {
		endpointOverride = strings.TrimSpace(*p.EndpointURL)
		if endpointOverride == "" {
			abortHTTPError(c, badRequestErr("请填写连接服务地址"))
			return
		}
	}
	toolServiceURL := ""
	if p.ToolServiceURL != nil {
		toolServiceURL = strings.TrimSpace(*p.ToolServiceURL)
	}
	conn, err := apps.ConnectCatalogApp(ctx, caller, p.Slug, p.Token, endpointOverride, toolServiceURL)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if strings.TrimSpace(p.BotID) != "" {
		botID := strings.TrimSpace(p.BotID)
		if err := apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
			BotID:        botID,
			ConnectionID: conn.ConnectionID,
			Enabled:      true,
		}); err == nil {
			cp.AutoResolvePendingGrantGate(ctx, caller, botID, conn)
		}
	}
	c.JSON(http.StatusOK, conn)
}

func (cp *Server) handleAppsOAuthStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		Slug         string `json:"slug"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RedirectURI  string `json:"redirect_uri"`
		ReturnOrigin string `json:"return_origin"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Slug) == "" {
		abortHTTPError(c, badRequestErr("slug is required"))
		return
	}
	authURL, err := apps.BeginOAuthFlow(ctx, caller, p.Slug, p.ClientID, p.ClientSecret, p.RedirectURI, p.ReturnOrigin)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"authorize_url": authURL})
}

func (cp *Server) handleAppsDeviceStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		// Slug 指定用哪个应用做设备码登录；不传时取目录里唯一声明了设备码登录的应用。
		Slug     string `json:"slug"`
		ClientID string `json:"client_id"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	st, err := apps.StartDeviceFlow(ctx, caller, p.Slug, p.ClientID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

func (cp *Server) handleAppsDeviceStatus(c *gin.Context) {
	_, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, ecosystem.DeviceFlowStatus{State: "none"})
		return
	}
	c.JSON(http.StatusOK, apps.GetDeviceFlowStatus(caller, strings.TrimSpace(c.Param("flowID"))))
}

func (cp *Server) handleAppsDeviceCancel(c *gin.Context) {
	_, caller := requestContext(c)
	if apps := cp.Apps; apps != nil {
		apps.CancelDeviceFlow(caller, strings.TrimSpace(c.Param("flowID")))
	}
	c.JSON(http.StatusOK, gin.H{"cancelled": true})
}
