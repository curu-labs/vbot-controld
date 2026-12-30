package controlhttp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/gin-gonic/gin"
)

func renderOAuthCallbackSuccessHTML(conn ecosystem.AppConnection) []byte {
	escapedName := html.EscapeString(conn.Name)
	payload, _ := json.Marshal(map[string]string{
		"type":          "vbot:oauth_connected",
		"slug":          conn.Slug,
		"connection_id": conn.ConnectionID,
		"name":          conn.Name,
	})
	body := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权成功 - VBot</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; background: #f8fafc; color: #0f172a; }
  .card { max-width: 420px; width: 90%%; background: #fff; border: 1px solid #e2e8f0; border-radius: 16px; padding: 28px 24px; text-align: center; box-shadow: 0 10px 25px rgba(15,23,42,.06); }
  .icon { width: 44px; height: 44px; border-radius: 9999px; background: #dcfce7; color: #16a34a; display: inline-flex; align-items: center; justify-content: center; font-size: 22px; margin-bottom: 12px; }
  h3 { margin: 0 0 8px; font-size: 18px; }
  p { margin: 0; color: #475569; font-size: 14px; line-height: 1.6; }
</style>
</head>
<body>
<div class="card">
  <div class="icon">&#10003;</div>
  <h3>已成功连接：%s</h3>
  <p>授权已完成，此窗口将自动关闭；如未自动关闭，可直接返回 VBot 工作台。</p>
</div>
<script>
(function () {
  var msg = %s;
  try {
    if (typeof BroadcastChannel !== "undefined") {
      var ch = new BroadcastChannel("vbot-oauth");
      ch.postMessage(msg);
      ch.close();
    }
  } catch (e) {}
  try {
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage(msg, "*");
    }
  } catch (e) {}
  setTimeout(function () {
    try { window.close(); } catch (e) {}
  }, 800);
})();
</script>
</body>
</html>`, escapedName, string(payload))
	return []byte(body)
}

func (cp *Server) serveMcpOAuthCallbackHTTP(c *gin.Context) {
	apps := cp.Apps
	if apps == nil {
		response.AbortPlainError(c, http.StatusServiceUnavailable, "ecosystem store unavailable")
		return
	}
	if oauthErr := strings.TrimSpace(c.Query("error")); oauthErr != "" {
		desc := strings.TrimSpace(c.Query("error_description"))
		if desc == "" {
			desc = oauthErr
		}
		response.AbortPlainError(c, http.StatusBadRequest, "OAuth 授权未完成: "+desc)
		return
	}
	state := c.Query("state")
	code := c.Query("code")
	res, err := apps.CompleteOAuthCallbackResult(c.Request.Context(), state, code)
	if err != nil {
		response.AbortPlainError(c, http.StatusBadRequest, "OAuth 授权失败: "+err.Error())
		return
	}
	if strings.TrimSpace(res.BotID) != "" {
		botID := strings.TrimSpace(res.BotID)
		if err := apps.SaveBotGrant(c.Request.Context(), res.Caller, ecosystem.BotConnectionGrant{
			BotID:        botID,
			ConnectionID: res.Connection.ConnectionID,
			Enabled:      true,
		}); err == nil {
			cp.AutoResolvePendingGrantGate(c.Request.Context(), res.Caller, botID, res.Connection)
		}
	}
	if strings.TrimSpace(res.ReturnOrigin) != "" {
		if safeOrigin, oerr := sso.SanitizeAllowedReturnOrigin(res.ReturnOrigin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0); oerr == nil && safeOrigin != "" {
			c.Redirect(http.StatusFound, safeOrigin)
			return
		}
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", renderOAuthCallbackSuccessHTML(res.Connection))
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
		Slug        string  `json:"slug"`
		Token       string  `json:"token"`
		EndpointURL *string `json:"endpoint_url"`
		BotID       string  `json:"bot_id"`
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
	conn, err := apps.ConnectCatalogApp(ctx, caller, p.Slug, p.Token, endpointOverride)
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
		EndpointURL  string `json:"endpoint_url"`
		BotID        string `json:"bot_id"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Slug) == "" {
		abortHTTPError(c, badRequestErr("slug is required"))
		return
	}
	redirectURI := strings.TrimSpace(p.RedirectURI)
	if redirectURI == "" {
		if origin := inferRequestOrigin(c.Request); origin != "" {
			redirectURI = origin + "/auth/mcp/oauth/callback"
		}
	}
	authURL, err := apps.BeginOAuthFlowWithOptions(ctx, caller, ecosystem.BeginOAuthOptions{
		Slug:             p.Slug,
		UserClientID:     p.ClientID,
		UserClientSecret: p.ClientSecret,
		RedirectURI:      redirectURI,
		ReturnOrigin:     p.ReturnOrigin,
		EndpointURL:      p.EndpointURL,
		BotID:            p.BotID,
	})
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
		Slug     string `json:"slug"`
		ClientID string `json:"client_id"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	st, err := apps.StartGitHubDeviceFlowForApp(ctx, caller, p.Slug, p.ClientID)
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
