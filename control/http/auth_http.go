package controlhttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/response"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
)

// DefaultAllowedOrigins are the browser origins of the Tauri desktop app,
// always allowed (C2 §1.1).
var DefaultAllowedOrigins = []string{
	"tauri://localhost", "http://tauri.localhost", "https://tauri.localhost",
	// The packaged WebView loads its assets from the Rust loopback host.
	"http://127.0.0.1:18787", "http://127.0.0.1:18788", "http://127.0.0.1:18789",
}

// originAllowed reports whether a browser origin may call the client API: the
// desktop app, an origin listed in AllowedOrigins (VBOT_ALLOWED_ORIGINS), or
// the server's own origin (the web app it serves). Requests without an Origin
// header come from non-browser clients and are not subject to it.
func (cp *Server) originAllowed(r *http.Request, origin string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return true
	}
	for _, list := range [][]string{DefaultAllowedOrigins, cp.AllowedOrigins} {
		for _, o := range list {
			if strings.EqualFold(strings.TrimRight(strings.TrimSpace(o), "/"), origin) {
				return true
			}
		}
	}
	if u, err := url.Parse(origin); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	return false
}

func inferRequestOrigin(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" || strings.ContainsAny(host, " /\r\n\t\\@") {
		return ""
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	if proto != "http" && proto != "https" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	return proto + "://" + host
}

// --- Huma Typed Auth & Health Endpoints ---

type AuthConfigResponse struct {
	SSOEnabled        bool   `json:"sso_enabled"`
	LocalLoginEnabled bool   `json:"local_login_enabled"`
	RefreshEnabled    bool   `json:"refresh_enabled"`
	ProviderName      string `json:"provider_name"`
	AuthRequired      bool   `json:"auth_required"`
	SandboxPoolReady  bool   `json:"sandbox_pool_ready"`
	MinClientContract string `json:"min_client_contract,omitempty" doc:"服务端接受的最低客户端契约版本；客户端内置契约版本低于它时必须升级；未设置时不返回该字段，客户端跳过版本检查。" example:"3.0.0"`
	MaxClientContract string `json:"max_client_contract,omitempty" doc:"仅在服务端回滚等应急场景下设置的最高客户端契约版本；未设置表示不设上限。客户端高于它时需等待服务端恢复，升级客户端无效。" example:"3.1.0"`
}

type authConfigOutput struct {
	Body AuthConfigResponse
}

type AuthRefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type authRefreshInput struct {
	Body AuthRefreshRequest
}

type AuthRefreshResponse struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	UserID       string `json:"user_id"`
	Username     string `json:"username,omitempty"`
	IsAdmin      bool   `json:"is_admin"`
}

type authRefreshOutput struct {
	Body AuthRefreshResponse
}

type AuthLogoutRequest struct {
	RefreshToken string `json:"refresh_token,omitempty"`
}

type authLogoutInput struct {
	Body *AuthLogoutRequest
}

type TokenExchangeRequest struct {
	IDToken string `json:"id_token"`
}

type tokenExchangeInput struct {
	Body TokenExchangeRequest
}

type TokenExchangeResponse struct {
	Token        string         `json:"token"`
	RefreshToken string         `json:"refresh_token,omitempty"`
	ExpiresAt    int64          `json:"expires_at,omitempty"`
	Principal    auth.Principal `json:"principal"`
}

type tokenExchangeOutput struct {
	Body TokenExchangeResponse
}

func (cp *Server) registerHealthAndAuthHumaRoutes(root huma.API) {
	huma.Register(root, huma.Operation{
		OperationID: "getHealthz",
		Method:      http.MethodGet,
		Path:        "/healthz",
		Summary:     "服务健康检查",
		Tags:        []string{"Health"},
		Security:    []map[string][]string{},
	}, func(_ context.Context, _ *struct{}) (*statusOkOutput, error) {
		return &statusOkOutput{Body: StatusOkResponse{Status: "ok"}}, nil
	})

	huma.Register(root, huma.Operation{
		OperationID: "getAuthConfig",
		Method:      http.MethodGet,
		Path:        "/auth/config",
		Summary:     "获取认证配置（OIDC / 本地登录开关）",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{},
	}, cp.humaAuthConfig)

	huma.Register(root, huma.Operation{
		OperationID: "refreshAuthToken",
		Method:      http.MethodPost,
		Path:        "/auth/refresh",
		Summary:     "刷新访问令牌",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{},
	}, cp.humaAuthRefresh)

	huma.Register(root, huma.Operation{
		OperationID: "logoutAuth",
		Method:      http.MethodPost,
		Path:        "/auth/logout",
		Summary:     "登出当前会话",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{},
	}, cp.humaAuthLogout)

	huma.Register(root, huma.Operation{
		OperationID: "logoutAllSessions",
		Method:      http.MethodPost,
		Path:        "/auth/logout-all",
		Summary:     "吊销当前用户全部登录会话",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{{"bearerAuth": {}}},
		Middlewares: huma.Middlewares{cp.humaRequireAuth(root)},
	}, cp.humaAuthLogoutAll)

	huma.Register(root, huma.Operation{
		OperationID: "exchangeAuthToken",
		Method:      http.MethodPost,
		Path:        "/auth/token/exchange",
		Summary:     "使用外部 OIDC id_token 换取平台 JWT 令牌",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{},
	}, cp.humaAuthTokenExchange)
}

func (cp *Server) humaAuthConfig(_ context.Context, _ *struct{}) (*authConfigOutput, error) {
	provider := cp.ActiveSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	}
	return &authConfigOutput{
		Body: AuthConfigResponse{
			SSOEnabled:        oidcOn,
			LocalLoginEnabled: true,
			RefreshEnabled:    true,
			ProviderName:      provName,
			AuthRequired:      cp.Authn != nil && cp.Authn.Enabled(),
			SandboxPoolReady:  cp.Sandboxes != nil,
			MinClientContract: strings.TrimSpace(cp.MinClientContract),
			MaxClientContract: strings.TrimSpace(cp.MaxClientContract),
		},
	}, nil
}

func (cp *Server) humaAuthTokenExchange(ctx context.Context, in *tokenExchangeInput) (*tokenExchangeOutput, error) {
	provider := cp.ActiveSSO()
	if provider == nil {
		return nil, humaHTTPError(ctx, notFoundErr("OIDC is not enabled"))
	}
	if strings.TrimSpace(in.Body.IDToken) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("missing id_token"))
	}
	extID, err := provider.AuthenticateExternalIDToken(ctx, in.Body.IDToken)
	if err != nil {
		return nil, humaHTTPError(ctx, unauthorizedErr(err.Error()))
	}
	prin, err := cp.resolveExternalUserPrincipal(ctx, extID)
	if err != nil {
		if errors.Is(err, localauth.ErrUserDisabled) {
			return nil, humaHTTPError(ctx, forbiddenErr(err.Error()))
		}
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	var userAgent, clientIP string
	if c := humaGinContext(ctx); c != nil {
		userAgent = c.Request.UserAgent()
		clientIP = c.ClientIP()
	}
	accessJWT, refreshTok, expiresAt, err := cp.MintSessionTokens(ctx, prin, "token_exchange", userAgent, clientIP)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr(err.Error()))
	}
	return &tokenExchangeOutput{
		Body: TokenExchangeResponse{
			Token:        accessJWT,
			RefreshToken: refreshTok,
			ExpiresAt:    expiresAt.Unix(),
			Principal:    prin,
		},
	}, nil
}

func (cp *Server) humaAuthRefresh(ctx context.Context, in *authRefreshInput) (*authRefreshOutput, error) {
	local := cp.LocalAuth
	if local == nil {
		return nil, humaHTTPError(ctx, internalErr("认证存储不可用"))
	}
	if strings.TrimSpace(in.Body.RefreshToken) == "" {
		return nil, humaHTTPError(ctx, badRequestErr("缺少 refresh_token"))
	}
	var clientIP string
	if c := humaGinContext(ctx); c != nil {
		clientIP = c.ClientIP()
	}
	sess, userRec, nextRefresh, err := local.RotateRefreshToken(ctx, in.Body.RefreshToken, clientIP, cp.RefreshTokenTTLOrDefault())
	if err != nil {
		if errors.Is(err, localauth.ErrUserDisabled) {
			return nil, humaHTTPError(ctx, forbiddenErr(err.Error()))
		}
		return nil, humaHTTPError(ctx, unauthorizedErr(err.Error()))
	}
	expiresAt := time.Now().Add(cp.AccessTokenTTLOrDefault())
	prin := auth.Principal{
		UserID:      userRec.UserID,
		Username:    userRec.Username,
		Email:       userRec.Email,
		DisplayName: userRec.DisplayName,
		SessionID:   sess.SessionID,
		ExpUnix:     expiresAt.Unix(),
	}
	accessJWT, err := cp.Authn.SignToken(prin)
	if err != nil {
		return nil, humaHTTPError(ctx, internalErr("签发访问凭证失败"))
	}
	return &authRefreshOutput{
		Body: AuthRefreshResponse{
			Token:        accessJWT,
			RefreshToken: nextRefresh,
			ExpiresAt:    expiresAt.Unix(),
			UserID:       prin.UserID,
			Username:     prin.Username,
			IsAdmin:      cp.IsAdminPrincipal(ctx, prin),
		},
	}, nil
}

func (cp *Server) humaAuthLogout(ctx context.Context, in *authLogoutInput) (*okOutput, error) {
	local := cp.LocalAuth
	if local != nil {
		if in.Body != nil && strings.TrimSpace(in.Body.RefreshToken) != "" {
			_ = local.RevokeSessionByRefreshToken(ctx, in.Body.RefreshToken)
		}
		if c := humaGinContext(ctx); c != nil {
			if prin, err := cp.AuthenticateRequest(c.Request); err == nil && prin.SessionID != "" {
				_ = local.RevokeSession(ctx, prin.SessionID, localauth.RevokeReasonLogout)
			}
		}
	}
	return &okOutput{Body: OkResponse{OK: true}}, nil
}

func (cp *Server) humaAuthLogoutAll(ctx context.Context, _ *struct{}) (*revokeSessionsOutput, error) {
	caller := humaCaller(ctx)
	var revoked int64
	if local := cp.LocalAuth; local != nil {
		revoked, _ = local.RevokeUserSessions(ctx, caller.UserID, localauth.RevokeReasonLogoutAll)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.UserID)
	}
	return &revokeSessionsOutput{Body: RevokeSessionsResponse{OK: true, RevokedSessions: revoked}}, nil
}

// --- Plain Gin Browser Redirect Auth Endpoints ---

func (cp *Server) serveAuthLogin(c *gin.Context) {
	r := c.Request
	origin := c.Query("origin")
	if origin == "" {
		origin = "/"
	}
	if provider := cp.ActiveSSO(); provider != nil {
		var (
			redirectURL string
			err         error
		)
		reqOrigin := inferRequestOrigin(r)
		fallbackRedirect := ""
		if reqOrigin != "" {
			fallbackRedirect = reqOrigin + "/auth/callback"
		}
		if reqAware, ok := provider.(interface {
			BeginAuthFlowForRequest(ctx context.Context, returnOrigin, fallbackRedirectURI, requestOrigin string) (string, string, error)
		}); ok {
			redirectURL, _, err = reqAware.BeginAuthFlowForRequest(r.Context(), origin, fallbackRedirect, reqOrigin)
		} else {
			redirectURL, _, err = provider.BeginAuthFlow(r.Context(), origin)
		}
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, auth.ErrForbidden) {
				status = http.StatusBadRequest
			}
			response.AbortPlainError(c, status, err.Error())
			return
		}
		c.Redirect(http.StatusFound, redirectURL)
		return
	}
	response.AbortPlainError(c, http.StatusNotFound, "SSO login is not enabled on this server")
}

func (cp *Server) serveAuthCallback(c *gin.Context) {
	r := c.Request
	provider := cp.ActiveSSO()
	if provider == nil {
		response.AbortPlainError(c, http.StatusNotFound, "OIDC is not enabled")
		return
	}
	if errParam := c.Query("error"); errParam != "" {
		response.AbortPlainError(c, http.StatusUnauthorized, "IdP returned error: "+errParam)
		return
	}
	state := c.Query("state")
	code := c.Query("code")

	extID, returnOrigin, err := provider.AuthenticateCallback(r.Context(), state, code)
	if err != nil {
		response.AbortPlainError(c, http.StatusUnauthorized, err.Error())
		return
	}
	prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		response.AbortPlainError(c, status, err.Error())
		return
	}
	accessJWT, refreshTok, _, err := cp.MintSessionTokens(r.Context(), prin, "sso", r.UserAgent(), c.ClientIP())
	if err != nil {
		response.AbortPlainError(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.Redirect(http.StatusFound, buildClientTokenFragmentRedirect(returnOrigin, accessJWT, refreshTok, prin))
}

// resolveExternalUserPrincipal binds the verified external identity to an internal user_id.
// Without a database there is no user directory, so the IdP subject is used as the id.
func (cp *Server) resolveExternalUserPrincipal(ctx context.Context, extID sso.ExternalIdentity) (auth.Principal, error) {
	local := cp.LocalAuth
	if local == nil {
		return auth.Principal{
			UserID:      extID.Subject,
			Username:    extID.Username,
			Email:       extID.Email,
			DisplayName: extID.DisplayName,
		}, nil
	}
	rec, err := local.ResolveOrProvisionExternalUser(ctx, localauth.ExternalIdentityInput{
		Issuer:       extID.Issuer,
		Subject:      extID.Subject,
		ProviderName: extID.ProviderName,
		Username:     extID.Username,
		DisplayName:  extID.DisplayName,
		Email:        extID.Email,
	})
	if err != nil {
		return auth.Principal{}, err
	}
	return auth.Principal{
		UserID:      rec.UserID,
		Username:    rec.Username,
		Email:       rec.Email,
		DisplayName: rec.DisplayName,
	}, nil
}

func buildClientTokenFragmentRedirect(origin, vcoderJWT, refreshToken string, prin auth.Principal) string {
	frag := url.Values{}
	frag.Set("vcoder_jwt", vcoderJWT)
	if strings.TrimSpace(refreshToken) != "" {
		frag.Set("vcoder_refresh", refreshToken)
	}
	frag.Set("vcoder_user", prin.UserID)
	if prin.DisplayName != "" {
		frag.Set("vcoder_name", prin.DisplayName)
	}
	base := strings.TrimSpace(origin)
	if base == "" {
		base = "/"
	}
	return fmt.Sprintf("%s#%s", base, frag.Encode())
}
