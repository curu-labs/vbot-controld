package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/transport/middleware"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

func (cp *ControlPlane) defaultLocalOrg() string {
	if org := strings.TrimSpace(cp.SingleOrgID); org != "" {
		return org
	}
	if org := strings.TrimSpace(cp.DefaultLocalOrg); org != "" {
		return org
	}
	return "default"
}

// BootstrapAdminFromEnv ensures ADMIN_USERNAME + ADMIN_PASSWORD creates or updates the initial local admin.
func (cp *ControlPlane) BootstrapAdminFromEnv(ctx context.Context, username, password string) (bool, error) {
	local := cp.LocalAuth
	if local == nil {
		return false, nil
	}
	return local.BootstrapLocalAdmin(ctx, cp.defaultLocalOrg(), username, password)
}

// serveLocalLoginHTTP handles POST /auth/local/login.
func (cp *ControlPlane) serveLocalLoginHTTP(c *gin.Context) {
	r := c.Request
	local := cp.LocalAuth
	if local == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		OrgID    string `json:"org_id"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.AbortErrorJSON(c, http.StatusBadRequest, "请求格式不正确")
		return
	}
	org := strings.TrimSpace(req.OrgID)
	if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" {
		org = fixed
	} else if org == "" {
		org = cp.defaultLocalOrg()
	}
	acc, err := local.AuthenticateLocalAccount(r.Context(), org, req.Username, req.Password)
	if err != nil {
		response.AbortErrorJSON(c, http.StatusUnauthorized, localauth.ErrLocalAuthFailed.Error())
		return
	}
	_ = local.TouchLocalLogin(r.Context(), acc.OrgID, acc.Username, acc.IsAdmin)
	prin := tenant.Principal{
		OrgID:       acc.OrgID,
		UserID:      acc.Username,
		DisplayName: acc.Username,
	}
	isAdmin := acc.IsAdmin || cp.isAdminPrincipal(r.Context(), prin)
	token, refreshTok, expiresAt, serr := cp.mintSessionTokens(r.Context(), prin, "local", r.UserAgent())
	if serr != nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "签发登录凭证失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token":         token,
		"refresh_token": refreshTok,
		"expires_at":    expiresAt.Unix(),
		"org_id":        prin.OrgID,
		"user_id":       prin.UserID,
		"username":      acc.Username,
		"is_admin":      isAdmin,
	})
}

// serveAdminUsersHTTP handles POST /api/v1/admin/users.
func (cp *ControlPlane) serveAdminUsersHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	r := c.Request
	local := cp.LocalAuth
	var req struct {
		OrgID    string `json:"org_id"`
		Username string `json:"username"`
		Password string `json:"password"`
		IsAdmin  bool   `json:"is_admin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.AbortErrorJSON(c, http.StatusBadRequest, "请求格式不正确")
		return
	}
	org := strings.TrimSpace(req.OrgID)
	if org != "" && org != caller.OrgID {
		response.AbortErrorJSON(c, http.StatusForbidden, "不允许跨组织创建账号")
		return
	}
	org = caller.OrgID
	if org == "" {
		org = cp.defaultLocalOrg()
	}
	created, err := local.CreateLocalAccount(r.Context(), org, req.Username, req.Password, req.IsAdmin)
	if err != nil {
		switch {
		case errors.Is(err, localauth.ErrLocalUserExists):
			response.AbortErrorJSON(c, http.StatusConflict, localauth.ErrLocalUserExists.Error())
		case localauth.IsValidationError(err):
			response.AbortErrorJSON(c, http.StatusBadRequest, err.Error())
		default:
			response.AbortErrorJSON(c, http.StatusInternalServerError, err.Error())
		}
		return
	}
	c.JSON(http.StatusCreated, created)
}

func grokHTTPError(err error) *httpError {
	switch {
	case errors.Is(err, ecosystem.ErrGrokBadLink),
		errors.Is(err, ecosystem.ErrGrokCardMissing),
		errors.Is(err, ecosystem.ErrGrokNotShared),
		errors.Is(err, ecosystem.ErrCursorNotConnected),
		errors.Is(err, ecosystem.ErrCursorUnauthorized),
		errors.Is(err, ecosystem.ErrCursorPlanRequired),
		errors.Is(err, ecosystem.ErrGrokBadAnswer):
		return badRequestErr(err.Error())
	default:
		return domainHTTPError(err)
	}
}

func (cp *ControlPlane) handleAuthPasswordChange(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	var p struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("invalid params"))
		return
	}
	if err := local.ChangeLocalPassword(ctx, caller, p.Old, p.New); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *ControlPlane) handleCursorStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, ecosystem.CursorStatus{})
		return
	}
	st, err := apps.GetCursorStatus(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

func (cp *ControlPlane) handleCursorSignIn(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	loginURL, err := apps.StartCursorSignIn(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": loginURL})
}

func (cp *ControlPlane) handleCursorSignOut(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"signed_out": true})
		return
	}
	if err := apps.SignOutCursor(ctx, caller); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"signed_out": true})
}

func (cp *ControlPlane) handleGrokPreview(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		Link string `json:"link"`
	}
	_ = bindJSON(c, &p)
	if strings.TrimSpace(p.Link) == "" {
		abortHTTPError(c, badRequestErr("请粘贴 Grok 岗位链接"))
		return
	}
	card, grokPkg, rawJSON, err := apps.FetchGrokBotFromLink(ctx, caller, p.Link)
	if err != nil {
		if errors.Is(err, ecosystem.ErrCursorNotConnected) {
			c.JSON(http.StatusOK, gin.H{
				"need_cursor_auth": true,
				"message":          err.Error(),
			})
			return
		}
		if errors.Is(err, ecosystem.ErrCursorUnauthorized) {
			c.JSON(http.StatusOK, gin.H{
				"need_cursor_auth": true,
				"expired":          true,
				"message":          err.Error(),
			})
			return
		}
		abortHTTPError(c, grokHTTPError(err))
		return
	}
	parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
	if perr != nil {
		abortHTTPError(c, badRequestErr(perr.Error()))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"need_cursor_auth": false,
		"card":             card,
		"grok_package":     grokPkg,
		"package":          parsedPkg,
		"raw_json":         string(rawJSON),
	})
}

func (cp *ControlPlane) handleGrokImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		Link     string `json:"link"`
		RunnerID string `json:"runner_id"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Link) == "" {
		abortHTTPError(c, badRequestErr("请粘贴 Grok 岗位链接"))
		return
	}
	_, _, rawJSON, err := apps.FetchGrokBotFromLink(ctx, caller, p.Link)
	if err != nil {
		abortHTTPError(c, grokHTTPError(err))
		return
	}
	parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
	if perr != nil {
		abortHTTPError(c, badRequestErr(perr.Error()))
		return
	}
	created, ierr := cp.importBotPackage(ctx, caller, parsedPkg, p.RunnerID, false)
	if ierr != nil {
		abortDomainError(c, ierr)
		return
	}
	c.JSON(http.StatusOK, created)
}
