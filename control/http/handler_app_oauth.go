package controlhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"
)

// --- Huma Typed Request / Response Contracts for Apps & OAuth/Device Flows ---

type AppsCatalogListBody struct {
	Apps []ecosystem.CatalogApp `json:"apps"`
}

type appCatalogListOutput struct {
	Body AppsCatalogListBody
}

type ConnectCatalogAppRequest struct {
	Slug        string  `json:"slug,omitempty"`
	Token       string  `json:"token,omitempty"`
	EndpointURL *string `json:"endpoint_url,omitempty"`
	BotID       string  `json:"bot_id,omitempty"`
}

type appCatalogConnectInput struct {
	AppID string `path:"appID"`
	Body  *ConnectCatalogAppRequest
}

type appCatalogConnectOutput struct {
	Body ecosystem.AppConnection
}

type StartAppOAuthRequest struct {
	Slug         string `json:"slug"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	ReturnOrigin string `json:"return_origin,omitempty"`
	EndpointURL  string `json:"endpoint_url,omitempty"`
	BotID        string `json:"bot_id,omitempty"`
}

type appOAuthStartInput struct {
	Body          StartAppOAuthRequest
	requestOrigin string
}

func (in *appOAuthStartInput) Resolve(ctx huma.Context) []error {
	if c := humagin.Unwrap(ctx); c != nil && c.Request != nil {
		in.requestOrigin = inferRequestOrigin(c.Request)
	}
	return nil
}

type StartAppOAuthResponse struct {
	AuthorizeURL string `json:"authorize_url"`
}

type appOAuthStartOutput struct {
	Body StartAppOAuthResponse
}

type StartAppDeviceFlowRequest struct {
	Slug     string `json:"slug,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

type appDeviceStartInput struct {
	Body *StartAppDeviceFlowRequest
}

type appDeviceFlowPathInput struct {
	FlowID string `path:"flowID"`
}

type appDeviceStatusOutput struct {
	Body ecosystem.DeviceFlowStatus
}

func (cp *Server) registerAppOAuthHumaRoutes(authed huma.API) {
	huma.Register(authed, huma.Operation{
		OperationID: "listAppsCatalog",
		Method:      http.MethodGet,
		Path:        "/apps/catalog",
		Summary:     "列出应用市场目录",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsCatalogList)

	huma.Register(authed, huma.Operation{
		OperationID: "connectCatalogApp",
		Method:      http.MethodPost,
		Path:        "/apps/catalog/{appID}/connect",
		Summary:     "连接应用目录中的指定应用",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsCatalogConnect)

	huma.Register(authed, huma.Operation{
		OperationID: "startAppOAuth",
		Method:      http.MethodPost,
		Path:        "/apps/oauth/start",
		Summary:     "发起应用 OAuth 授权流程",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsOAuthStart)

	huma.Register(authed, huma.Operation{
		OperationID: "startAppDeviceFlow",
		Method:      http.MethodPost,
		Path:        "/apps/device/start",
		Summary:     "发起应用 Device Code 授权流程",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsDeviceStart)

	huma.Register(authed, huma.Operation{
		OperationID: "getAppDeviceFlowStatus",
		Method:      http.MethodGet,
		Path:        "/apps/device/{flowID}",
		Summary:     "轮询应用 Device Code 授权状态",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsDeviceStatus)

	huma.Register(authed, huma.Operation{
		OperationID: "cancelAppDeviceFlow",
		Method:      http.MethodPost,
		Path:        "/apps/device/{flowID}/cancel",
		Summary:     "取消应用 Device Code 授权流程",
		Tags:        []string{"Ecosystem"},
	}, cp.humaAppsDeviceCancel)
}

func (cp *Server) humaAppsCatalogList(ctx context.Context, _ *struct{}) (*appCatalogListOutput, error) {
	if cp.Apps == nil {
		return &appCatalogListOutput{Body: AppsCatalogListBody{Apps: []ecosystem.CatalogApp{}}}, nil
	}
	list, err := cp.Apps.ListCatalogForUser(ctx, humaCaller(ctx))
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []ecosystem.CatalogApp{}
	}
	return &appCatalogListOutput{Body: AppsCatalogListBody{Apps: list}}, nil
}

func (cp *Server) humaAppsCatalogConnect(ctx context.Context, in *appCatalogConnectInput) (*appCatalogConnectOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	var p ConnectCatalogAppRequest
	if in.Body != nil {
		p = *in.Body
	}
	if appID := strings.TrimSpace(in.AppID); appID != "" {
		p.Slug = appID
	}
	if strings.TrimSpace(p.Slug) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("请指定要连接的应用标识（slug）"))
	}
	endpointOverride := ""
	if p.EndpointURL != nil {
		endpointOverride = strings.TrimSpace(*p.EndpointURL)
		if endpointOverride == "" {
			return nil, humaHTTPError(ctx, badRequestErr("请填写连接服务地址"))
		}
	}
	caller := humaCaller(ctx)
	conn, err := cp.Apps.ConnectCatalogApp(ctx, caller, p.Slug, p.Token, endpointOverride)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if botID := strings.TrimSpace(p.BotID); botID != "" {
		if err := cp.Apps.SaveBotGrant(ctx, caller, ecosystem.BotConnectionGrant{
			BotID:        botID,
			ConnectionID: conn.ConnectionID,
			Enabled:      true,
		}); err == nil {
			cp.AutoResolvePendingGrantGate(ctx, caller, botID, conn)
		}
	}
	return &appCatalogConnectOutput{Body: conn}, nil
}

func (cp *Server) humaAppsOAuthStart(ctx context.Context, in *appOAuthStartInput) (*appOAuthStartOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	p := in.Body
	if strings.TrimSpace(p.Slug) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("slug is required"))
	}
	redirectURI := strings.TrimSpace(p.RedirectURI)
	if redirectURI == "" && in.requestOrigin != "" {
		redirectURI = in.requestOrigin + "/auth/mcp/oauth/callback"
	}
	authURL, err := cp.Apps.BeginOAuthFlowWithOptions(ctx, humaCaller(ctx), ecosystem.BeginOAuthOptions{
		Slug:             p.Slug,
		UserClientID:     p.ClientID,
		UserClientSecret: p.ClientSecret,
		RedirectURI:      redirectURI,
		ReturnOrigin:     p.ReturnOrigin,
		EndpointURL:      p.EndpointURL,
		BotID:            p.BotID,
	})
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &appOAuthStartOutput{Body: StartAppOAuthResponse{AuthorizeURL: authURL}}, nil
}

func (cp *Server) humaAppsDeviceStart(ctx context.Context, in *appDeviceStartInput) (*appDeviceStatusOutput, error) {
	if cp.Apps == nil {
		return nil, humaHTTPError(ctx, internalErr("ecosystem store unavailable"))
	}
	var slug, clientID string
	if in.Body != nil {
		slug = in.Body.Slug
		clientID = in.Body.ClientID
	}
	st, err := cp.Apps.StartDeviceFlow(ctx, humaCaller(ctx), slug, clientID)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return &appDeviceStatusOutput{Body: st}, nil
}

func (cp *Server) humaAppsDeviceStatus(ctx context.Context, in *appDeviceFlowPathInput) (*appDeviceStatusOutput, error) {
	if cp.Apps == nil {
		return &appDeviceStatusOutput{Body: ecosystem.DeviceFlowStatus{State: "none"}}, nil
	}
	return &appDeviceStatusOutput{Body: cp.Apps.GetDeviceFlowStatus(humaCaller(ctx), strings.TrimSpace(in.FlowID))}, nil
}

func (cp *Server) humaAppsDeviceCancel(ctx context.Context, in *appDeviceFlowPathInput) (*cancelledOutput, error) {
	if cp.Apps != nil {
		cp.Apps.CancelDeviceFlow(humaCaller(ctx), strings.TrimSpace(in.FlowID))
	}
	return &cancelledOutput{Body: CancelledResponse{Cancelled: true}}, nil
}

// --- OAuth Browser Redirect Callback (plain Gin, non-JSON) ---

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
