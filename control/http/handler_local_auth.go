package controlhttp

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/gin-gonic/gin"
)

// serveLocalLoginHTTP handles POST /auth/local/login.
func (cp *Server) serveLocalLoginHTTP(c *gin.Context) {
	r := c.Request
	local := cp.LocalAuth
	if local == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.AbortErrorJSON(c, http.StatusBadRequest, "请求格式不正确")
		return
	}
	acc, err := local.AuthenticateLocalAccount(r.Context(), req.Username, req.Password)
	if err != nil {
		response.AbortErrorJSON(c, http.StatusUnauthorized, localauth.ErrLocalAuthFailed.Error())
		return
	}
	_ = local.TouchLogin(r.Context(), acc.UserID)
	displayName := acc.DisplayName
	if displayName == "" {
		displayName = acc.Username
	}
	prin := auth.Principal{
		UserID:      acc.UserID,
		Username:    acc.Username,
		Email:       acc.Email,
		DisplayName: displayName,
	}
	isAdmin := acc.IsAdmin || cp.IsAdminPrincipal(r.Context(), prin)
	token, refreshTok, expiresAt, serr := cp.MintSessionTokens(r.Context(), prin, "local", r.UserAgent(), c.ClientIP())
	if serr != nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "签发登录凭证失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"token":         token,
		"refresh_token": refreshTok,
		"expires_at":    expiresAt.Unix(),
		"user_id":       prin.UserID,
		"username":      acc.Username,
		"is_admin":      isAdmin,
	})
}

// serveAdminUsersHTTP handles POST /api/v1/admin/users.
func (cp *Server) serveAdminUsersHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	r := c.Request
	local := cp.LocalAuth
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		IsAdmin  bool   `json:"is_admin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response.AbortErrorJSON(c, http.StatusBadRequest, "请求格式不正确")
		return
	}
	created, err := local.CreateLocalAccount(r.Context(), req.Username, req.Password, req.IsAdmin)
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
	cp.RecordAdminAudit(r.Context(), caller.UserID, "user.create", "user", created.UserID, map[string]any{
		"username": created.Username,
		"is_admin": req.IsAdmin,
	})
	c.JSON(http.StatusCreated, created)
}

func (cp *Server) handleAuthPasswordChange(c *gin.Context) {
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
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.UserID)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
