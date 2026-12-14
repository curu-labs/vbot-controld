package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) defaultLocalOrg() string {
	if org := strings.TrimSpace(cp.DefaultLocalOrg); org != "" {
		return org
	}
	return "local"
}

// BootstrapAdminFromEnv ensures `ADMIN_USERNAME` + `ADMIN_PASSWORD` creates or updates the initial local admin (`VBOT-9`).
func (cp *ControlPlane) BootstrapAdminFromEnv(ctx context.Context, username, password string) (bool, error) {
	apps := cp.ensureAppStore()
	if apps == nil {
		return false, nil
	}
	return apps.BootstrapLocalAdmin(ctx, cp.defaultLocalOrg(), username, password)
}

func writeHTTPErrorJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

// serveLocalLoginHTTP handles `POST /auth/local/login` and `POST /api/auth/login` (`VBOT-9`).
func (cp *ControlPlane) serveLocalLoginHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	apps := cp.ensureAppStore()
	if apps == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	var req struct {
		OrgID    string `json:"org_id"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "请求格式不正确")
		return
	}
	org := strings.TrimSpace(req.OrgID)
	if org == "" {
		org = cp.defaultLocalOrg()
	}
	acc, err := apps.AuthenticateLocalAccount(r.Context(), org, req.Username, req.Password)
	if err != nil {
		// Always return uniform error message to prevent username enumeration (`VBOT-9`).
		writeHTTPErrorJSON(w, http.StatusUnauthorized, ecosystem.ErrLocalAuthFailed.Error())
		return
	}
	prin := tenant.Principal{
		OrgID:       acc.OrgID,
		UserID:      acc.Username,
		DisplayName: acc.Username,
	}
	isAdmin := acc.IsAdmin || cp.isAdminPrincipal(r.Context(), prin)
	token, serr := cp.Authn.SignToken(prin)
	if serr != nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "签发登录凭证失败")
		return
	}
	writeJSON(w, map[string]any{
		"token":    token,
		"org_id":   prin.OrgID,
		"user_id":  prin.UserID,
		"username": acc.Username,
		"is_admin": isAdmin,
	})
}

// serveLocalPasswordHTTP handles `POST /api/auth/password` (`VBOT-9`).
func (cp *ControlPlane) serveLocalPasswordHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusUnauthorized, "未登录或登录已过期")
		return
	}
	apps := cp.ensureAppStore()
	if apps == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	if apps.IsUserDisabled(r.Context(), caller) {
		writeHTTPErrorJSON(w, http.StatusForbidden, "账号已被管理员禁用")
		return
	}
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "请求格式不正确")
		return
	}
	if err := apps.ChangeLocalPassword(r.Context(), caller, req.Old, req.New); err != nil {
		if ecosystem.IsValidationError(err) {
			writeHTTPErrorJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		writeHTTPErrorJSON(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"status": "ok"})
}

// serveAdminUsersHTTP handles `POST /api/admin/users` (`VBOT-9`).
func (cp *ControlPlane) serveAdminUsersHTTP(w http.ResponseWriter, r *http.Request) {
	cp.setCORS(w, r)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	caller, err := cp.authenticateRequest(r)
	if err != nil {
		writeHTTPErrorJSON(w, http.StatusUnauthorized, "未登录或登录已过期")
		return
	}
	apps := cp.ensureAppStore()
	if apps == nil {
		writeHTTPErrorJSON(w, http.StatusInternalServerError, "认证存储不可用")
		return
	}
	if apps.IsUserDisabled(r.Context(), caller) || !cp.isAdminPrincipal(r.Context(), caller) {
		writeHTTPErrorJSON(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	var req struct {
		OrgID    string `json:"org_id"`
		Username string `json:"username"`
		Password string `json:"password"`
		IsAdmin  bool   `json:"is_admin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeHTTPErrorJSON(w, http.StatusBadRequest, "请求格式不正确")
		return
	}
	org := strings.TrimSpace(req.OrgID)
	if org == "" {
		org = caller.OrgID
	}
	if org == "" {
		org = cp.defaultLocalOrg()
	}
	created, err := apps.CreateLocalAccount(r.Context(), org, req.Username, req.Password, req.IsAdmin)
	if err != nil {
		switch {
		case errors.Is(err, ecosystem.ErrLocalUserExists):
			writeHTTPErrorJSON(w, http.StatusConflict, ecosystem.ErrLocalUserExists.Error())
		case ecosystem.IsValidationError(err):
			writeHTTPErrorJSON(w, http.StatusBadRequest, err.Error())
		default:
			writeHTTPErrorJSON(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

func mapGrokError(err error) *protocol.RpcError {
	switch {
	case errors.Is(err, ecosystem.ErrGrokBadLink),
		errors.Is(err, ecosystem.ErrGrokCardMissing),
		errors.Is(err, ecosystem.ErrGrokNotShared),
		errors.Is(err, ecosystem.ErrCursorNotConnected),
		errors.Is(err, ecosystem.ErrCursorUnauthorized),
		errors.Is(err, ecosystem.ErrCursorPlanRequired),
		errors.Is(err, ecosystem.ErrGrokBadAnswer):
		return &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}
	default:
		return mapDomainError(err)
	}
}

func (cp *ControlPlane) handleLocalAuthAndGrokRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	apps := cp.ensureAppStore()

	switch method {
	case "auth.password.change":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			Old string `json:"old"`
			New string `json:"new"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid params"}, true
		}
		if err := apps.ChangeLocalPassword(ctx, caller, p.Old, p.New); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"ok": true}, nil, true

	case "cursor.status":
		if apps == nil {
			return ecosystem.CursorStatus{}, nil, true
		}
		st, err := apps.GetCursorStatus(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return st, nil, true

	case "cursor.signin":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		loginURL, err := apps.StartCursorSignIn(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"url": loginURL}, nil, true

	case "cursor.signout":
		if apps == nil {
			return map[string]any{"signed_out": true}, nil, true
		}
		if err := apps.SignOutCursor(ctx, caller); err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"signed_out": true}, nil, true

	case "grok.preview":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			Link string `json:"link"`
		}
		_ = json.Unmarshal(params, &p)
		if strings.TrimSpace(p.Link) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "请粘贴 Grok 岗位链接"}, true
		}
		card, grokPkg, rawJSON, err := apps.FetchGrokBotFromLink(ctx, caller, p.Link)
		if err != nil {
			if errors.Is(err, ecosystem.ErrCursorNotConnected) {
				return map[string]any{
					"need_cursor_auth": true,
					"message":          err.Error(),
				}, nil, true
			}
			if errors.Is(err, ecosystem.ErrCursorUnauthorized) {
				return map[string]any{
					"need_cursor_auth": true,
					"expired":          true,
					"message":          err.Error(),
				}, nil, true
			}
			return nil, mapGrokError(err), true
		}
		parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
		if perr != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: perr.Error()}, true
		}
		return map[string]any{
			"need_cursor_auth": false,
			"card":             card,
			"grok_package":     grokPkg,
			"package":          parsedPkg,
			"raw_json":         string(rawJSON),
		}, nil, true

	case "grok.import":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			Link string `json:"link"`

			RunnerID string `json:"runner_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.Link) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "请粘贴 Grok 岗位链接"}, true
		}
		_, _, rawJSON, err := apps.FetchGrokBotFromLink(ctx, caller, p.Link)
		if err != nil {
			return nil, mapGrokError(err), true
		}
		parsedPkg, perr := bot.ParseBotSpecPackage(rawJSON)
		if perr != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: perr.Error()}, true
		}
		created, ierr := cp.importBotPackage(ctx, caller, parsedPkg, p.RunnerID, false)
		if ierr != nil {
			return nil, mapDomainError(ierr), true
		}
		return created, nil, true
	}

	return nil, nil, false
}
