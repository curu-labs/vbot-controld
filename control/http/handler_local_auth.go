package controlhttp

import (
	"context"
	"net/http"

	"github.com/curu-labs/vbot-controld/auth"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/danielgtaylor/huma/v2"
)

type LocalLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type localLoginInput struct {
	Body LocalLoginRequest
}

type LocalLoginResponse struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	UserID       string `json:"user_id"`
	Username     string `json:"username"`
	IsAdmin      bool   `json:"is_admin"`
}

type localLoginOutput struct {
	Body LocalLoginResponse
}

type AuthMeResponse struct {
	UserID           string `json:"user_id"`
	Username         string `json:"username,omitempty"`
	Email            string `json:"email"`
	Name             string `json:"name"`
	IsAdmin          bool   `json:"is_admin"`
	HasLocalPassword bool   `json:"has_local_password"`
	AuthEnabled      bool   `json:"auth_enabled"`
	SandboxPoolReady bool   `json:"sandbox_pool_ready"`
	AuthSource       string `json:"auth_source,omitempty"`
}

type authMeOutput struct {
	Body AuthMeResponse
}

type ChangePasswordRequest struct {
	Old string `json:"old"`
	New string `json:"new"`
}

type changePasswordInput struct {
	Body ChangePasswordRequest
}

func (cp *Server) registerLocalAuthHumaRoutes(root, authed huma.API) {
	huma.Register(root, huma.Operation{
		OperationID: "localLogin",
		Method:      http.MethodPost,
		Path:        "/auth/local/login",
		Summary:     "本地用户名密码登录",
		Tags:        []string{"Auth"},
		Security:    []map[string][]string{},
	}, cp.humaLocalLogin)

	huma.Register(root, huma.Operation{
		OperationID: "getAuthMe",
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/me",
		Summary:     "获取当前登录用户信息（账号被禁用时仍可查询状态）",
		Tags:        []string{"User"},
		Security:    []map[string][]string{{"bearerAuth": {}}},
		Middlewares: huma.Middlewares{cp.humaRequireAuth(root)},
	}, cp.humaAuthWhoami)

	huma.Register(authed, huma.Operation{
		OperationID: "changePassword",
		Method:      http.MethodPost,
		Path:        "/auth/password",
		Summary:     "修改本地登录密码",
		Tags:        []string{"User"},
	}, cp.humaAuthPasswordChange)
}

func (cp *Server) humaLocalLogin(ctx context.Context, in *localLoginInput) (*localLoginOutput, error) {
	local := cp.LocalAuth
	if local == nil {
		return nil, humaHTTPError(ctx, internalErr("认证存储不可用"))
	}
	acc, err := local.AuthenticateLocalAccount(ctx, in.Body.Username, in.Body.Password)
	if err != nil {
		return nil, humaHTTPError(ctx, unauthorizedErr(localauth.ErrLocalAuthFailed.Error()))
	}
	_ = local.TouchLogin(ctx, acc.UserID)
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
	isAdmin := acc.IsAdmin || cp.IsAdminPrincipal(ctx, prin)
	var userAgent, clientIP string
	if c := humaGinContext(ctx); c != nil {
		userAgent = c.Request.UserAgent()
		clientIP = c.ClientIP()
	}
	token, refreshTok, expiresAt, serr := cp.MintSessionTokens(ctx, prin, "local", userAgent, clientIP)
	if serr != nil {
		return nil, humaHTTPError(ctx, internalErr("签发登录凭证失败"))
	}
	return &localLoginOutput{
		Body: LocalLoginResponse{
			Token:        token,
			RefreshToken: refreshTok,
			ExpiresAt:    expiresAt.Unix(),
			UserID:       prin.UserID,
			Username:     acc.Username,
			IsAdmin:      isAdmin,
		},
	}, nil
}

func (cp *Server) humaAuthWhoami(ctx context.Context, _ *struct{}) (*authMeOutput, error) {
	caller := humaCaller(ctx)
	cp.BindSandboxStore()

	hasLocalPass := false
	email := caller.Email
	name := caller.DisplayName
	username := caller.Username
	authSource := ""
	if local := cp.LocalAuth; local != nil {
		hasLocalPass = local.HasLocalPassword(ctx, caller)
		authSource = local.AuthSourceOf(ctx, caller.UserID)
		if rec, ok, err := local.GetUser(ctx, caller.UserID); err == nil && ok {
			if rec.Email != "" {
				email = rec.Email
			}
			if rec.DisplayName != "" {
				name = rec.DisplayName
			}
			if rec.Username != "" {
				username = rec.Username
			}
		}
	}
	return &authMeOutput{
		Body: AuthMeResponse{
			UserID:           caller.UserID,
			Username:         username,
			Email:            email,
			Name:             name,
			IsAdmin:          cp.IsAdminPrincipal(ctx, caller),
			HasLocalPassword: hasLocalPass,
			AuthEnabled:      cp.Authn != nil && cp.Authn.Enabled(),
			SandboxPoolReady: cp.Sandboxes != nil,
			AuthSource:       authSource,
		},
	}, nil
}

func (cp *Server) humaAuthPasswordChange(ctx context.Context, in *changePasswordInput) (*okOutput, error) {
	caller := humaCaller(ctx)
	local := cp.LocalAuth
	if local == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	if err := local.ChangeLocalPassword(ctx, caller, in.Body.Old, in.Body.New); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(caller.UserID)
	}
	return &okOutput{Body: OkResponse{OK: true}}, nil
}
