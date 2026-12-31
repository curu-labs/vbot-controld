package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/service"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/danielgtaylor/huma/v2"
)

// --- Huma Typed Request / Response Contracts for Admin Users & Machine Control ---

type AdminUserSummary struct {
	localauth.AdminUserSummary
	MachineID     string `json:"machine_id"`
	MachineStatus string `json:"machine_status"`
}

type AdminOverviewResponse struct {
	SelfUserID   string                 `json:"self_user_id"`
	Users        []AdminUserSummary     `json:"users"`
	CatalogApps  []ecosystem.CatalogApp `json:"catalog_apps"`
	PublicSkills []bot.Skill            `json:"public_skills"`
	Market       []bot.MarketTemplate   `json:"market"`
	HubStatus    service.HubSyncStatus  `json:"hub_status"`
}

type adminOverviewOutput struct {
	Body AdminOverviewResponse
}

type AdminCreateUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	IsAdmin  bool   `json:"is_admin,omitempty"`
}

type adminCreateUserInput struct {
	Body AdminCreateUserRequest
}

type adminCreateUserOutput struct {
	Body localauth.LocalAccount
}

type AdminUpdateUserRequest struct {
	UserID   string  `json:"user_id,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
	IsAdmin  *bool   `json:"is_admin,omitempty"`
	Password *string `json:"password,omitempty"`
}

type adminUpdateUserInput struct {
	UserID string `path:"userID"`
	Body   AdminUpdateUserRequest
}

type adminUserIDPathInput struct {
	UserID string `path:"userID"`
}

type AdminMachineControlRequest struct {
	UserID    string `json:"user_id,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
	Action    string `json:"action" enum:"start,stop"`
}

type adminMachineControlInput struct {
	ID   string `path:"id"`
	Body AdminMachineControlRequest
}

// AdminMachineControlResponse encodes either a started SandboxInstance or a stopped machine status.
type AdminMachineControlResponse struct {
	_   struct{} `additionalProperties:"true"`
	raw any
}

func (r AdminMachineControlResponse) MarshalJSON() ([]byte, error) {
	if r.raw == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(r.raw)
}

type adminMachineControlOutput struct {
	Body AdminMachineControlResponse
}

func (cp *Server) registerAdminUsersHumaRoutes(admin huma.API) {
	huma.Register(admin, huma.Operation{
		OperationID: "getAdminOverview",
		Method:      http.MethodGet,
		Path:        "/overview",
		Summary:     "获取平台管理概览",
		Tags:        []string{"Admin"},
	}, cp.humaAdminOverview)

	huma.Register(admin, huma.Operation{
		OperationID:   "createAdminUser",
		Method:        http.MethodPost,
		Path:          "/users",
		Summary:       "创建本地用户账号",
		Tags:          []string{"Admin"},
		DefaultStatus: http.StatusCreated,
	}, cp.humaAdminUsersCreate)

	huma.Register(admin, huma.Operation{
		OperationID: "updateAdminUser",
		Method:      http.MethodPatch,
		Path:        "/users/{userID}",
		Summary:     "更新用户账号属性（禁用/启用/角色/重置密码等）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminUsersUpdate)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminUser",
		Method:      http.MethodDelete,
		Path:        "/users/{userID}",
		Summary:     "删除本地用户账号",
		Tags:        []string{"Admin"},
	}, cp.humaAdminUsersDelete)

	huma.Register(admin, huma.Operation{
		OperationID: "revokeAdminUserSessions",
		Method:      http.MethodPost,
		Path:        "/users/{userID}/revoke-sessions",
		Summary:     "强制吊销指定用户全部会话",
		Tags:        []string{"Admin"},
	}, cp.humaAdminUsersRevokeSessions)

	huma.Register(admin, huma.Operation{
		OperationID: "controlAdminMachine",
		Method:      http.MethodPost,
		Path:        "/machines/{id}/control",
		Summary:     "管理操作指定云电脑（启动或停止）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminMachinesControl)
}

func (cp *Server) humaAdminOverview(ctx context.Context, _ *struct{}) (*adminOverviewOutput, error) {
	if cp.LocalAuth == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	caller := humaCaller(ctx)
	users, err := cp.LocalAuth.ListUsersAdmin(ctx)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	enriched := make([]AdminUserSummary, 0, len(users))
	for _, u := range users {
		p := auth.Principal{UserID: u.UserID, Username: u.Username}
		u.IsAdmin = u.IsAdmin || cp.IsAdminPrincipal(ctx, p)
		mid := providersvc.UserMachineID(p)
		mStatus := "absent"
		if cp.Sandboxes != nil {
			for _, inst := range cp.Sandboxes.ListForUser(p) {
				if inst.SandboxID == mid || inst.Persistent {
					mid = inst.SandboxID
					mStatus = string(inst.Status)
					break
				}
			}
		}
		enriched = append(enriched, AdminUserSummary{
			AdminUserSummary: u,
			MachineID:        mid,
			MachineStatus:    mStatus,
		})
	}
	catalog := make([]ecosystem.CatalogApp, 0)
	if cp.Apps != nil {
		if list, err := cp.Apps.ListCatalog(ctx, true); err == nil && list != nil {
			catalog = list
		}
	}
	pubSkills := make([]bot.Skill, 0)
	market := make([]bot.MarketTemplate, 0)
	if cp.Bots != nil {
		if list, err := cp.Bots.ListPublicSkillsAdmin(ctx); err == nil && list != nil {
			pubSkills = list
		}
		if list, err := cp.Bots.ListMarketTemplates(ctx, true); err == nil && list != nil {
			market = list
		}
	}
	return &adminOverviewOutput{
		Body: AdminOverviewResponse{
			SelfUserID:   caller.UserID,
			Users:        enriched,
			CatalogApps:  catalog,
			PublicSkills: pubSkills,
			Market:       market,
			HubStatus:    cp.GetHubSyncStatus(),
		},
	}, nil
}

func (cp *Server) humaAdminUsersCreate(ctx context.Context, in *adminCreateUserInput) (*adminCreateUserOutput, error) {
	if cp.LocalAuth == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	created, err := cp.LocalAuth.CreateLocalAccount(ctx, in.Body.Username, in.Body.Password, in.Body.IsAdmin)
	if err != nil {
		switch {
		case errors.Is(err, localauth.ErrLocalUserExists):
			return nil, humaHTTPError(ctx, conflictErr(localauth.ErrLocalUserExists.Error()))
		case localauth.IsValidationError(err):
			return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
		default:
			return nil, humaHTTPError(ctx, internalErr(err.Error()))
		}
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "user.create", "user", created.UserID, map[string]any{
		"username": created.Username,
		"is_admin": in.Body.IsAdmin,
	})
	return &adminCreateUserOutput{Body: created}, nil
}

func (cp *Server) humaAdminUsersUpdate(ctx context.Context, in *adminUpdateUserInput) (*okOutput, error) {
	if cp.LocalAuth == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	caller := humaCaller(ctx)
	p := in.Body
	if uid := strings.TrimSpace(in.UserID); uid != "" {
		p.UserID = uid
	}
	if p.UserID == "" {
		return nil, humaHTTPError(ctx, badRequestErr("user_id is required"))
	}
	if p.Disabled != nil && *p.Disabled && p.UserID == caller.UserID {
		return nil, humaHTTPError(ctx, badRequestErr("不能禁用当前管理员自身账号"))
	}
	if p.IsAdmin != nil && !*p.IsAdmin && p.UserID == caller.UserID {
		return nil, humaHTTPError(ctx, badRequestErr("不能取消当前管理员自身的管理员权限"))
	}
	if p.Password != nil && *p.Password != "" {
		if err := cp.LocalAuth.SetLocalPasswordAdmin(ctx, p.UserID, *p.Password); err != nil {
			return nil, humaDomainError(ctx, err)
		}
		if cp.Runners != nil {
			cp.Runners.DisconnectUserRunners(p.UserID)
		}
	}
	if p.Disabled != nil || p.IsAdmin != nil {
		if err := cp.LocalAuth.SetUserAdminControl(ctx, p.UserID, p.Disabled, p.IsAdmin); err != nil {
			return nil, humaDomainError(ctx, err)
		}
	}
	if p.Disabled != nil && *p.Disabled {
		if cp.Sandboxes != nil {
			target := auth.Principal{UserID: p.UserID}
			if urec, ok, _ := cp.LocalAuth.GetUser(ctx, p.UserID); ok {
				target.Username = urec.Username
			}
			mid := providersvc.UserMachineID(target)
			_ = cp.Sandboxes.Hibernate(ctx, mid)
		}
		if cp.Runners != nil {
			cp.Runners.DisconnectUserRunners(p.UserID)
		}
	}
	detail := map[string]any{}
	if p.Disabled != nil {
		detail["disabled"] = *p.Disabled
	}
	if p.IsAdmin != nil {
		detail["is_admin"] = *p.IsAdmin
	}
	if p.Password != nil && *p.Password != "" {
		detail["password_reset"] = true
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "user.update", "user", p.UserID, detail)
	return &okOutput{Body: OkResponse{OK: true}}, nil
}

func (cp *Server) humaAdminUsersRevokeSessions(ctx context.Context, in *adminUserIDPathInput) (*revokeSessionsOutput, error) {
	if cp.LocalAuth == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	uid := strings.TrimSpace(in.UserID)
	if uid == "" {
		return nil, humaHTTPError(ctx, badRequestErr("user_id is required"))
	}
	n, err := cp.LocalAuth.RevokeUserSessions(ctx, uid, localauth.RevokeReasonAdminRevoke)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(uid)
	}
	cp.RecordAdminAudit(ctx, humaCaller(ctx).UserID, "user.revoke_sessions", "user", uid, map[string]any{
		"revoked_sessions": n,
	})
	return &revokeSessionsOutput{Body: RevokeSessionsResponse{OK: true, RevokedSessions: n}}, nil
}

func (cp *Server) humaAdminUsersDelete(ctx context.Context, in *adminUserIDPathInput) (*deletedOutput, error) {
	if cp.LocalAuth == nil {
		return nil, humaHTTPError(ctx, internalErr("localauth store unavailable"))
	}
	uid := strings.TrimSpace(in.UserID)
	if uid == "" {
		return nil, humaHTTPError(ctx, badRequestErr("user_id is required"))
	}
	caller := humaCaller(ctx)
	target := auth.Principal{UserID: uid}
	if target.UserID == caller.UserID {
		return nil, humaHTTPError(ctx, badRequestErr("不能删除当前管理员自身账号"))
	}
	if !cp.LocalAuth.IsUserDisabled(ctx, target) {
		return nil, humaHTTPError(ctx, badRequestErr("请先禁用该用户账号后再执行永久删除"))
	}
	if cp.Sandboxes != nil {
		for _, inst := range cp.Sandboxes.ListForUser(target) {
			_ = cp.Sandboxes.Release(ctx, target, inst.SandboxID)
		}
	}
	if cp.Bots != nil {
		_, _ = cp.Bots.DeleteAllUserDataAdmin(ctx, target.UserID)
	}
	if cp.Agent != nil {
		st := cp.Agent.Store()
		if sessions, serr := st.ListSessions(ctx, target.UserID, 500); serr == nil {
			for _, s := range sessions {
				cp.Agent.Cancel(ctx, s.SessionID)
				_ = st.DeleteSession(ctx, s.SessionID)
			}
		}
	}
	if err := cp.LocalAuth.DeleteUserData(ctx, target.UserID); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "user.delete", "user", target.UserID, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

func (cp *Server) humaAdminMachinesControl(ctx context.Context, in *adminMachineControlInput) (*adminMachineControlOutput, error) {
	if cp.Sandboxes == nil {
		return nil, humaHTTPError(ctx, internalErr("sandbox pool unavailable"))
	}
	caller := humaCaller(ctx)
	p := in.Body
	if id := strings.TrimSpace(in.ID); id != "" {
		p.MachineID = id
	}
	target := auth.Principal{UserID: p.UserID}
	if p.UserID != "" && cp.LocalAuth != nil {
		if urec, ok, _ := cp.LocalAuth.GetUser(ctx, p.UserID); ok {
			target.Username = urec.Username
		}
	}
	mid := strings.TrimSpace(p.MachineID)
	if mid == "" && p.UserID != "" {
		mid = providersvc.UserMachineID(target)
	}
	switch strings.ToLower(strings.TrimSpace(p.Action)) {
	case "start":
		if p.UserID != "" {
			inst, err := cp.Sandboxes.EnsureUserMachine(ctx, target)
			if err != nil {
				return nil, humaDomainError(ctx, err)
			}
			cp.RecordAdminAudit(ctx, caller.UserID, "machine.start", "machine", inst.SandboxID, map[string]any{"user_id": p.UserID})
			return &adminMachineControlOutput{Body: AdminMachineControlResponse{raw: inst}}, nil
		}
		inst, _, err := cp.Sandboxes.WakeIfStopped(ctx, mid)
		if err != nil {
			return nil, humaDomainError(ctx, err)
		}
		cp.RecordAdminAudit(ctx, caller.UserID, "machine.start", "machine", inst.SandboxID, nil)
		return &adminMachineControlOutput{Body: AdminMachineControlResponse{raw: inst}}, nil
	case "stop":
		if err := cp.Sandboxes.Hibernate(ctx, mid); err != nil {
			return nil, humaDomainError(ctx, err)
		}
		cp.RecordAdminAudit(ctx, caller.UserID, "machine.stop", "machine", mid, nil)
		return &adminMachineControlOutput{
			Body: AdminMachineControlResponse{raw: map[string]string{"machine_id": mid, "status": "stopped"}},
		}, nil
	default:
		return nil, humaHTTPError(ctx, badRequestErr("action must be start or stop"))
	}
}
