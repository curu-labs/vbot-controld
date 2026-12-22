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

	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/tenant"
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

// defaultMinClientContract is the contract major floor (openapi.yaml info.version is 3.x).
// Raise it only when a breaking change must lock out older clients.
const defaultMinClientContract = "3.0.0"

func (cp *Server) serveAuthConfig(c *gin.Context) {
	provider := cp.ActiveSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	}
	minContract := strings.TrimSpace(cp.MinClientContract)
	if minContract == "" {
		minContract = defaultMinClientContract
	}
	cfg := gin.H{
		"sso_enabled":         oidcOn,
		"local_login_enabled": true,
		"refresh_enabled":     true,
		"default_local_org":   cp.DefaultLocalOrgID(),
		"enterprise_org_id":   cp.DefaultLocalOrgID(),
		"single_org_mode":     strings.TrimSpace(cp.SingleOrgID) != "",
		"provider_name":       provName,
		"auth_required":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready":  cp.Sandboxes != nil,
		"min_client_contract": minContract,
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
			if errors.Is(err, tenant.ErrForbidden) {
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

	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, returnOrigin, err := extProv.AuthenticateCallback(r.Context(), state, code)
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
		accessJWT, refreshTok, _, err := cp.MintSessionTokens(r.Context(), prin, "sso", r.UserAgent())
		if err != nil {
			response.AbortPlainError(c, http.StatusInternalServerError, err.Error())
			return
		}
		c.Redirect(http.StatusFound, buildClientTokenFragmentRedirect(returnOrigin, accessJWT, refreshTok, prin))
		return
	}

	prin, vcoderJWT, returnOrigin, err := provider.HandleCallback(r.Context(), state, code)
	if err != nil {
		response.AbortPlainError(c, http.StatusUnauthorized, err.Error())
		return
	}
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(r.Context(), prin) {
		response.AbortPlainError(c, http.StatusForbidden, localauth.ErrUserDisabled.Error())
		return
	}
	c.Redirect(http.StatusFound, buildClientTokenFragmentRedirect(returnOrigin, vcoderJWT, "", prin))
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
	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, err := extProv.AuthenticateExternalIDToken(r.Context(), req.IDToken)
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
		accessJWT, refreshTok, expiresAt, err := cp.MintSessionTokens(r.Context(), prin, "token_exchange", r.UserAgent())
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
		return
	}
	prin, vcoderJWT, err := provider.VerifyExternalIDToken(r.Context(), req.IDToken)
	if err != nil {
		response.AbortErrorJSON(c, http.StatusUnauthorized, err.Error())
		return
	}
	if local := cp.LocalAuth; local != nil && local.IsUserDisabled(r.Context(), prin) {
		response.AbortErrorJSON(c, http.StatusForbidden, localauth.ErrUserDisabled.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token":     vcoderJWT,
		"principal": prin,
	})
}

func (cp *Server) resolveExternalUserPrincipal(ctx context.Context, extID sso.ExternalIdentity) (tenant.Principal, error) {
	if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
		extID.OrgID = fixed
	}
	if strings.TrimSpace(extID.OrgID) == "" {
		extID.OrgID = cp.DefaultLocalOrgID()
	}
	local := cp.LocalAuth
	if local == nil {
		return tenant.Principal{
			OrgID:       extID.OrgID,
			UserID:      extID.PreferredUserID,
			Username:    extID.Username,
			Email:       extID.Email,
			DisplayName: extID.DisplayName,
			Department:  extID.Department,
		}, nil
	}
	rec, err := local.ResolveOrProvisionExternalUser(ctx, localauth.ExternalIdentityInput{
		Provider:        extID.Provider,
		Subject:         extID.Subject,
		OrgID:           extID.OrgID,
		PreferredUserID: extID.PreferredUserID,
		Username:        extID.Username,
		DisplayName:     extID.DisplayName,
		Email:           extID.Email,
		Department:      extID.Department,
	})
	if err != nil {
		return tenant.Principal{}, err
	}
	return tenant.Principal{
		OrgID:       rec.OrgID,
		UserID:      rec.UserID,
		Username:    rec.Username,
		Email:       rec.Email,
		DisplayName: rec.DisplayName,
		Department:  rec.Department,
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
	sess, userRec, nextRefresh, err := local.RotateRefreshToken(r.Context(), req.RefreshToken, cp.RefreshTokenTTLOrDefault())
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		response.AbortErrorJSON(c, status, err.Error())
		return
	}
	expiresAt := time.Now().Add(cp.AccessTokenTTLOrDefault())
	prin := tenant.Principal{
		OrgID:       userRec.OrgID,
		UserID:      userRec.UserID,
		Username:    userRec.Username,
		Email:       userRec.Email,
		DisplayName: userRec.DisplayName,
		Department:  userRec.Department,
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
		"org_id":        prin.OrgID,
		"user_id":       prin.UserID,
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
			_ = local.RevokeSession(r.Context(), prin.SessionID)
		}
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *Server) serveAuthLogoutAll(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	var revoked int64
	if local := cp.LocalAuth; local != nil {
		revoked, _ = local.RevokeUserSessions(c.Request.Context(), caller.OrgID, caller.UserID)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.OrgID, caller.UserID)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "revoked_sessions": revoked})
}

func buildClientTokenFragmentRedirect(origin, vcoderJWT, refreshToken string, prin tenant.Principal) string {
	frag := url.Values{}
	frag.Set("vcoder_jwt", vcoderJWT)
	if strings.TrimSpace(refreshToken) != "" {
		frag.Set("vcoder_refresh", refreshToken)
	}
	frag.Set("vcoder_org", prin.OrgID)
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
