package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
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

func (cp *Server) serveAuthConfig(c *gin.Context) {
	provider := cp.ActiveSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	}
	cfg := gin.H{
		"sso_enabled":         oidcOn,
		"local_login_enabled": true,
		"refresh_enabled":     true,
		"provider_name":       provName,
		"auth_required":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready":  cp.Sandboxes != nil,
	}
	// Bounds are optional: absent means "unknown" to clients, which skip the version check.
	if minContract := strings.TrimSpace(cp.MinClientContract); minContract != "" {
		cfg["min_client_contract"] = minContract
	}
	if maxContract := strings.TrimSpace(cp.MaxClientContract); maxContract != "" {
		cfg["max_client_contract"] = maxContract
	}
	c.JSON(http.StatusOK, cfg)
}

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

func (cp *Server) serveAuthTokenExchange(c *gin.Context) {
	r := c.Request
	provider := cp.ActiveSSO()
	if provider == nil {
		response.AbortErrorJSON(c, http.StatusNotFound, "OIDC is not enabled")
		return
	}
	var req struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IDToken == "" {
		response.AbortErrorJSON(c, http.StatusBadRequest, "missing id_token")
		return
	}
	extID, err := provider.AuthenticateExternalIDToken(r.Context(), req.IDToken)
	if err != nil {
		response.AbortErrorJSON(c, http.StatusUnauthorized, err.Error())
		return
	}
	prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		response.AbortErrorJSON(c, status, err.Error())
		return
	}
	accessJWT, refreshTok, expiresAt, err := cp.MintSessionTokens(r.Context(), prin, "token_exchange", r.UserAgent(), c.ClientIP())
	if err != nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token":         accessJWT,
		"refresh_token": refreshTok,
		"expires_at":    expiresAt.Unix(),
		"principal":     prin,
	})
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

func (cp *Server) serveAuthRefresh(c *gin.Context) {
	r := c.Request
	local := cp.LocalAuth
	if local == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		response.AbortErrorJSON(c, http.StatusBadRequest, "缺少 refresh_token")
		return
	}
	sess, userRec, nextRefresh, err := local.RotateRefreshToken(r.Context(), req.RefreshToken, c.ClientIP(), cp.RefreshTokenTTLOrDefault())
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		response.AbortErrorJSON(c, status, err.Error())
		return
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
		response.AbortErrorJSON(c, http.StatusInternalServerError, "签发访问凭证失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token":         accessJWT,
		"refresh_token": nextRefresh,
		"expires_at":    expiresAt.Unix(),
		"user_id":       prin.UserID,
		"username":      prin.Username,
		"is_admin":      cp.IsAdminPrincipal(r.Context(), prin),
	})
}

func (cp *Server) serveAuthLogout(c *gin.Context) {
	r := c.Request
	local := cp.LocalAuth
	if local != nil {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.RefreshToken) != "" {
			_ = local.RevokeSessionByRefreshToken(r.Context(), req.RefreshToken)
		}
		if prin, err := cp.AuthenticateRequest(r); err == nil && prin.SessionID != "" {
			_ = local.RevokeSession(r.Context(), prin.SessionID, localauth.RevokeReasonLogout)
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *Server) serveAuthLogoutAll(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	var revoked int64
	if local := cp.LocalAuth; local != nil {
		revoked, _ = local.RevokeUserSessions(c.Request.Context(), caller.UserID, localauth.RevokeReasonLogoutAll)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.UserID)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "revoked_sessions": revoked})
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
