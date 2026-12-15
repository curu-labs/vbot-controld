package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/identity/sso"
	"github.com/curu-labs/vbot-controld/tenant"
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
func (cp *ControlPlane) originAllowed(r *http.Request, origin string) bool {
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

func (cp *ControlPlane) serveWebBotSPA(distDir string) http.Handler {
	fs := http.FileServer(http.Dir(distDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		if clean == "." || clean == "" || clean == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
			return
		}
		fullPath := filepath.Join(distDir, clean)
		if info, err := os.Stat(fullPath); err == nil && !info.IsDir() {
			if clean == "assets/index.js" || clean == "assets/index.css" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fs.ServeHTTP(w, r)
			return
		}
		// SPA fallback to index.html for client-side routes
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, filepath.Join(distDir, "index.html"))
	})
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

func (cp *ControlPlane) serveAuthConfig(w http.ResponseWriter, r *http.Request) {
	provider := cp.activeSSO()
	oidcOn := provider != nil
	provName := "Enterprise SSO"
	if oidcOn {
		provName = provider.ProviderName()
	} else if cp.DevSSO {
		provName = "Dev Enterprise SSO"
	}
	writeJSON(w, map[string]any{
		"sso_enabled":         oidcOn,
		"dev_login_enabled":   cp.DevSSO,
		"local_login_enabled": true,
		"refresh_enabled":     true,
		"default_local_org":   cp.defaultLocalOrg(),
		"enterprise_org_id":   cp.defaultLocalOrg(),
		"single_org_mode":     strings.TrimSpace(cp.SingleOrgID) != "",
		"provider_name":       provName,
		"auth_required":       cp.Authn != nil && cp.Authn.Enabled(),
		"sandbox_pool_ready":  cp.Sandboxes != nil,
	})
}

func (cp *ControlPlane) serveAuthLogin(w http.ResponseWriter, r *http.Request) {
	origin := r.URL.Query().Get("origin")
	if origin == "" {
		origin = "/"
	}
	if provider := cp.activeSSO(); provider != nil {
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
			http.Error(w, err.Error(), status)
			return
		}
		http.Redirect(w, r, redirectURL, http.StatusFound)
		return
	}
	if cp.DevSSO {
		safeOrigin, originErr := sso.SanitizeAllowedReturnOrigin(origin, cp.AllowedOrigins, len(cp.AllowedOrigins) > 0)
		if originErr != nil {
			http.Error(w, originErr.Error(), http.StatusBadRequest)
			return
		}
		org := r.URL.Query().Get("org")
		if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
			org = fixed
		} else if org == "" {
			org = cp.defaultLocalOrg()
		}
		user := r.URL.Query().Get("user")
		if user == "" {
			user = "dev@localhost"
		}
		prin := tenant.Principal{
			OrgID:       org,
			UserID:      user,
			Email:       user,
			DisplayName: strings.Split(user, "@")[0],
		}
		if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
			http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
			return
		}
		tok, refreshTok, _, err := cp.mintSessionTokens(r.Context(), prin, "dev_sso", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, buildClientTokenFragmentRedirect(safeOrigin, tok, refreshTok, prin), http.StatusFound)
		return
	}
	http.Error(w, "SSO login is not enabled on this server", http.StatusNotFound)
}

func (cp *ControlPlane) serveAuthCallback(w http.ResponseWriter, r *http.Request) {
	provider := cp.activeSSO()
	if provider == nil {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		http.Error(w, "IdP returned error: "+errParam, http.StatusUnauthorized)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, returnOrigin, err := extProv.AuthenticateCallback(r.Context(), state, code)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, localauth.ErrUserDisabled) {
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		accessJWT, refreshTok, _, err := cp.mintSessionTokens(r.Context(), prin, "sso", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, buildClientTokenFragmentRedirect(returnOrigin, accessJWT, refreshTok, prin), http.StatusFound)
		return
	}

	prin, vcoderJWT, returnOrigin, err := provider.HandleCallback(r.Context(), state, code)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
		http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
		return
	}
	http.Redirect(w, r, buildClientTokenFragmentRedirect(returnOrigin, vcoderJWT, "", prin), http.StatusFound)
}

func (cp *ControlPlane) serveAuthTokenExchange(w http.ResponseWriter, r *http.Request) {
	provider := cp.activeSSO()
	if provider == nil {
		http.Error(w, "OIDC is not enabled", http.StatusNotFound)
		return
	}
	var req struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IDToken == "" {
		http.Error(w, "missing id_token", http.StatusBadRequest)
		return
	}
	if extProv, ok := provider.(sso.ExternalIdentityProvider); ok {
		extID, err := extProv.AuthenticateExternalIDToken(r.Context(), req.IDToken)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		prin, err := cp.resolveExternalUserPrincipal(r.Context(), extID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, localauth.ErrUserDisabled) {
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		accessJWT, refreshTok, expiresAt, err := cp.mintSessionTokens(r.Context(), prin, "token_exchange", r.UserAgent())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"token":         accessJWT,
			"refresh_token": refreshTok,
			"expires_at":    expiresAt.Unix(),
			"principal":     prin,
		})
		return
	}
	prin, vcoderJWT, err := provider.VerifyExternalIDToken(r.Context(), req.IDToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserDisabled(r.Context(), prin) {
		http.Error(w, localauth.ErrUserDisabled.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]any{
		"token":     vcoderJWT,
		"principal": prin,
	})
}

func (cp *ControlPlane) resolveExternalUserPrincipal(ctx context.Context, extID sso.ExternalIdentity) (tenant.Principal, error) {
	if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
		extID.OrgID = fixed
	}
	if strings.TrimSpace(extID.OrgID) == "" {
		extID.OrgID = cp.defaultLocalOrg()
	}
	local := cp.ensureLocalAuthStore()
	if local == nil {
		return tenant.Principal{
			OrgID:       extID.OrgID,
			UserID:      extID.PreferredUserID,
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
		Email:       rec.Email,
		DisplayName: rec.DisplayName,
		Department:  rec.Department,
	}, nil
}

func (cp *ControlPlane) serveAuthRefresh(w http.ResponseWriter, r *http.Request) {
	local := cp.ensureLocalAuthStore()
	if local == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.RefreshToken) == "" {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "缺少 refresh_token")
		return
	}
	sess, userRec, nextRefresh, err := local.RotateRefreshToken(r.Context(), req.RefreshToken, cp.refreshTokenTTL())
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, localauth.ErrUserDisabled) {
			status = http.StatusForbidden
		}
		writeHTTPErrorJSON(w, status, err.Error())
		return
	}
	expiresAt := time.Now().Add(cp.accessTokenTTL())
	prin := tenant.Principal{
		OrgID:       userRec.OrgID,
		UserID:      userRec.UserID,
		Email:       userRec.Email,
		DisplayName: userRec.DisplayName,
		Department:  userRec.Department,
		SessionID:   sess.SessionID,
		ExpUnix:     expiresAt.Unix(),
	}
	accessJWT, err := cp.Authn.SignToken(prin)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "签发访问凭证失败")
		return
	}
	writeJSON(w, map[string]any{
		"token":         accessJWT,
		"refresh_token": nextRefresh,
		"expires_at":    expiresAt.Unix(),
		"org_id":        prin.OrgID,
		"user_id":       prin.UserID,
		"is_admin":      cp.isAdminPrincipal(r.Context(), prin),
	})
}

func (cp *ControlPlane) serveAuthLogout(w http.ResponseWriter, r *http.Request) {
	local := cp.ensureLocalAuthStore()
	if local != nil {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.RefreshToken) != "" {
			_ = local.RevokeSessionByRefreshToken(r.Context(), req.RefreshToken)
		}
		if prin, err := cp.authenticateRequest(r); err == nil && prin.SessionID != "" {
			_ = local.RevokeSession(r.Context(), prin.SessionID)
		}
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (cp *ControlPlane) serveAuthLogoutAll(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	var revoked int64
	if local := cp.ensureLocalAuthStore(); local != nil {
		revoked, _ = local.RevokeUserSessions(r.Context(), caller.OrgID, caller.UserID)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.OrgID, caller.UserID)
	}
	writeJSON(w, map[string]any{"ok": true, "revoked_sessions": revoked})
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
