package transport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) isAdminPrincipal(ctx context.Context, caller tenant.Principal) bool {
	if fixed := strings.TrimSpace(cp.SingleOrgID); fixed != "" && caller.OrgID != fixed {
		return false
	}
	for _, entry := range cp.AdminUsers {
		t := strings.TrimSpace(entry)
		if t != "" && (strings.EqualFold(t, caller.UserID) || strings.EqualFold(t, caller.Email)) {
			return true
		}
	}
	if admins := strings.TrimSpace(os.Getenv("VBOT_ADMIN_USERS")); admins != "" {
		for _, entry := range strings.Split(admins, ",") {
			t := strings.TrimSpace(entry)
			if t != "" && (strings.EqualFold(t, caller.UserID) || strings.EqualFold(t, caller.Email)) {
				return true
			}
		}
	}
	if caller.UserID == "admin_root" && cp.OIDC == nil && strings.TrimSpace(cp.SingleOrgID) == "" {
		return true
	}
	if local := cp.ensureLocalAuthStore(); local != nil && local.IsUserAdmin(ctx, caller) {
		return true
	}
	return false
}

type userLLMView struct {
	models.UserLLMConfig
	Ready bool `json:"llm_ready"`
}

func mapModelEndpointError(err error) *protocol.RpcError {
	if llm.IsNetworkBlocked(err) {
		return invalidParams(llm.NetworkBlockedMessage)
	}
	return mapDomainError(err)
}

func (cp *ControlPlane) handleUserLLMRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	ms := cp.ensureModelStore()

	switch method {
	case "user.llm.get":
		if ms == nil {
			return userLLMView{UserLLMConfig: models.UserLLMConfig{OrgID: caller.OrgID, UserID: caller.UserID}, Ready: cp.llmReady(ctx, caller)}, nil, true
		}
		cfg, err := ms.GetUserLLMConfig(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return userLLMView{UserLLMConfig: cfg, Ready: cp.llmReady(ctx, caller)}, nil, true

	case "llm.models":
		return cp.modelCatalog(), nil, true

	case "user.llm.save":
		if ms == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "model store unavailable"}, true
		}
		var in models.SaveUserLLMInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		if in.ContextWindow != nil && (*in.ContextWindow < 0 || *in.ContextWindow > 2147483647) {
			return nil, invalidParams("invalid context_window"), true
		}
		// A default model saved without an enabled gateway of the user's own
		// runs on the platform gateway, so it must be one the platform serves.
		// Enabled left out keeps the current setting.
		ownGateway := in.Enabled != nil && *in.Enabled
		if in.Enabled == nil {
			ownGateway = cp.usesOwnGateway(ctx, caller) || (in.APIKey != nil && strings.TrimSpace(*in.APIKey) != "")
		}
		if !ownGateway {
			model, rpcErr := cp.catalogModel(in.DefaultModel)
			if rpcErr != nil {
				return nil, rpcErr, true
			}
			in.DefaultModel = model
		}
		cfg, err := ms.SaveUserLLMConfig(ctx, caller, in)
		if err != nil {
			return nil, mapModelEndpointError(err), true
		}
		cp.resumePendingOnboarding(ctx, caller)
		return userLLMView{UserLLMConfig: cfg, Ready: cp.llmReady(ctx, caller)}, nil, true

	case "user.llm.probe_models":
		if ms == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "model store unavailable"}, true
		}
		var p struct {
			ProviderKind string `json:"provider_kind"`
			BaseURL      string `json:"base_url"`
			APIKey       string `json:"api_key"`
		}
		_ = json.Unmarshal(params, &p)
		foundModels, err := ms.ProbeLLMModels(ctx, caller, p.ProviderKind, p.BaseURL, p.APIKey)
		if err != nil {
			return nil, mapModelEndpointError(err), true
		}
		return map[string]any{"models": foundModels}, nil, true
	}
	return nil, nil, false
}

func (cp *ControlPlane) handleAdminRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	if res, rpcErr, handled := cp.handleAdminSystemRPC(ctx, caller, method, params); handled {
		return res, rpcErr, true
	}
	bots := cp.ensureBotStore()
	apps := cp.ensureAppStore()
	local := cp.ensureLocalAuthStore()

	switch method {
	case "admin.overview":
		if local == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "localauth store unavailable"}, true
		}
		users, err := local.ListUsersForOrgAdmin(ctx, caller.OrgID)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		type adminUserWithMachine struct {
			localauth.AdminUserSummary
			MachineID     string `json:"machine_id"`
			MachineStatus string `json:"machine_status"`
		}
		enriched := make([]adminUserWithMachine, 0, len(users))
		for _, u := range users {
			p := tenant.Principal{OrgID: u.OrgID, UserID: u.UserID}
			u.IsAdmin = u.IsAdmin || cp.isAdminPrincipal(ctx, p)
			mid := sandboxprovider.UserMachineID(p)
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
			enriched = append(enriched, adminUserWithMachine{
				AdminUserSummary: u,
				MachineID:        mid,
				MachineStatus:    mStatus,
			})
		}
		var catalog []ecosystem.CatalogApp
		if apps != nil {
			catalog, _ = apps.ListCatalog(ctx, true)
		}
		var pubSkills []bot.Skill
		var market []bot.MarketTemplate
		if bots != nil {
			pubSkills, _ = bots.ListPublicSkillsAdmin(ctx)
			market, _ = bots.ListMarketTemplates(ctx, true)
		}
		return map[string]any{
			"self_org_id":   caller.OrgID,
			"self_user_id":  caller.UserID,
			"users":         enriched,
			"catalog_apps":  catalog,
			"public_skills": pubSkills,
			"market":        market,
			"hub_status":    cp.GetHubSyncStatus(),
		}, nil, true

	case "admin.hub.status":
		return cp.GetHubSyncStatus(), nil, true

	case "admin.hub.sync":
		st, err := cp.SyncHub(ctx, true)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "hub.sync", "hub", cp.HubDir, map[string]any{
			"templates": st.TemplatesUpdated, "skills": st.SkillsUpdated, "apps": st.AppsUpdated,
		})
		return st, nil, true

	case "admin.users.create":
		if local == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "localauth store unavailable"}, true
		}
		var p struct {
			OrgID    string `json:"org_id"`
			Username string `json:"username"`
			Password string `json:"password"`
			IsAdmin  bool   `json:"is_admin"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid params"}, true
		}
		org := strings.TrimSpace(p.OrgID)
		if org != "" && org != caller.OrgID {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "cross-org admin action denied"}, true
		}
		org = caller.OrgID
		if org == "" {
			org = cp.defaultLocalOrg()
		}
		created, err := local.CreateLocalAccount(ctx, org, p.Username, p.Password, p.IsAdmin)
		if err != nil {
			if errors.Is(err, localauth.ErrLocalUserExists) {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
			}
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "users.create", "user", created.Username, map[string]any{"is_admin": p.IsAdmin})
		return created, nil, true

	case "admin.users.update":
		if local == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "localauth store unavailable"}, true
		}
		var p struct {
			OrgID    string  `json:"org_id"`
			UserID   string  `json:"user_id"`
			Disabled *bool   `json:"disabled"`
			IsAdmin  *bool   `json:"is_admin"`
			Password *string `json:"password"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.UserID == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "user_id is required"}, true
		}
		if p.OrgID != "" && p.OrgID != caller.OrgID {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "cross-org admin action denied"}, true
		}
		p.OrgID = caller.OrgID
		if p.Disabled != nil && *p.Disabled && p.OrgID == caller.OrgID && p.UserID == caller.UserID {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "不能禁用当前管理员自身账号"}, true
		}
		if p.IsAdmin != nil && !*p.IsAdmin && p.OrgID == caller.OrgID && p.UserID == caller.UserID {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "不能取消当前管理员自身的管理员权限"}, true
		}
		if p.Password != nil && *p.Password != "" {
			if err := local.SetLocalPasswordAdmin(ctx, p.OrgID, p.UserID, *p.Password); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		if p.Disabled != nil || p.IsAdmin != nil {
			if err := local.SetUserAdminControl(ctx, p.OrgID, p.UserID, p.Disabled, p.IsAdmin); err != nil {
				return nil, mapDomainError(err), true
			}
		}
		if p.Disabled != nil && *p.Disabled {
			if cp.Sandboxes != nil {
				mid := sandboxprovider.UserMachineID(tenant.Principal{OrgID: p.OrgID, UserID: p.UserID})
				_ = cp.Sandboxes.Hibernate(ctx, mid)
			}
			if cp.Runners != nil {
				cp.Runners.DisconnectUserRunners(p.OrgID, p.UserID)
			}
		}
		cp.recordAdminAudit(ctx, caller, "users.update", "user", p.UserID, map[string]any{
			"disabled": p.Disabled, "is_admin": p.IsAdmin, "password_reset": p.Password != nil && *p.Password != "",
		})
		return map[string]any{"ok": true}, nil, true

	case "admin.users.revoke_sessions":
		if local == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "localauth store unavailable"}, true
		}
		var p struct {
			OrgID  string `json:"org_id"`
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.UserID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "user_id is required"}, true
		}
		if p.OrgID != "" && p.OrgID != caller.OrgID {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "cross-org admin action denied"}, true
		}
		org := caller.OrgID
		uid := strings.TrimSpace(p.UserID)
		n, err := local.RevokeUserSessions(ctx, org, uid)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if cp.Runners != nil {
			cp.Runners.DisconnectUserRunners(org, uid)
		}
		cp.recordAdminAudit(ctx, caller, "users.revoke_sessions", "user", uid, map[string]any{"revoked_sessions": n})
		return map[string]any{"ok": true, "revoked_sessions": n}, nil, true

	case "admin.users.delete":
		if local == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "localauth store unavailable"}, true
		}
		var p struct {
			OrgID  string `json:"org_id"`
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.UserID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "user_id is required"}, true
		}
		if p.OrgID != "" && p.OrgID != caller.OrgID {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "cross-org admin action denied"}, true
		}
		p.OrgID = caller.OrgID
		target := tenant.Principal{OrgID: p.OrgID, UserID: strings.TrimSpace(p.UserID)}
		if target.OrgID == caller.OrgID && target.UserID == caller.UserID {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "不能删除当前管理员自身账号"}, true
		}
		if !local.IsUserDisabled(ctx, target) {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "请先禁用该用户账号后再执行永久删除"}, true
		}
		if cp.Sandboxes != nil {
			for _, inst := range cp.Sandboxes.ListForUser(target) {
				_ = cp.Sandboxes.Release(ctx, target, inst.SandboxID)
			}
		}
		if bots != nil {
			_, _ = bots.DeleteAllUserDataAdmin(ctx, target.OrgID, target.UserID)
		}
		if cp.Agent != nil {
			st := cp.Agent.Store()
			if sessions, serr := st.ListSessions(ctx, target.OrgID, target.UserID, 500); serr == nil {
				for _, s := range sessions {
					cp.Agent.Cancel(ctx, s.SessionID)
					_ = st.DeleteSession(ctx, s.SessionID)
				}
			}
		}
		if err := local.DeleteTenantUserData(ctx, target.OrgID, target.UserID); err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "users.delete", "user", target.UserID, nil)
		return map[string]any{"deleted": true}, nil, true

	case "admin.machines.control":
		if cp.Sandboxes == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "sandbox pool unavailable"}, true
		}
		var p struct {
			OrgID     string `json:"org_id"`
			UserID    string `json:"user_id"`
			MachineID string `json:"machine_id"`
			Action    string `json:"action"` // start | stop
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		if p.OrgID != "" && p.OrgID != caller.OrgID {
			return nil, &protocol.RpcError{Code: CodeForbidden, Message: "cross-org admin action denied"}, true
		}
		p.OrgID = caller.OrgID
		mid := strings.TrimSpace(p.MachineID)
		if mid == "" && p.UserID != "" {
			org := p.OrgID
			if org == "" {
				org = caller.OrgID
			}
			mid = sandboxprovider.UserMachineID(tenant.Principal{OrgID: org, UserID: p.UserID})
		}
		switch strings.ToLower(strings.TrimSpace(p.Action)) {
		case "start":
			if p.UserID != "" {
				org := p.OrgID
				if org == "" {
					org = caller.OrgID
				}
				inst, err := cp.Sandboxes.EnsureUserMachine(ctx, tenant.Principal{OrgID: org, UserID: p.UserID})
				if err != nil {
					return nil, mapDomainError(err), true
				}
				cp.recordAdminAudit(ctx, caller, "machines.start", "machine", inst.SandboxID, map[string]any{"user_id": p.UserID})
				return inst, nil, true
			}
			inst, _, err := cp.Sandboxes.WakeIfStopped(ctx, mid)
			if err != nil {
				return nil, mapDomainError(err), true
			}
			cp.recordAdminAudit(ctx, caller, "machines.start", "machine", inst.SandboxID, nil)
			return inst, nil, true
		case "stop":
			if err := cp.Sandboxes.Hibernate(ctx, mid); err != nil {
				return nil, mapDomainError(err), true
			}
			cp.recordAdminAudit(ctx, caller, "machines.stop", "machine", mid, map[string]any{"user_id": p.UserID})
			return map[string]any{"machine_id": mid, "status": "stopped"}, nil, true
		case "destroy":
			target := tenant.Principal{OrgID: p.OrgID, UserID: strings.TrimSpace(p.UserID)}
			if target.UserID == "" && mid != "" {
				if db, pg, ok := cp.sqlDatabase(); ok && db != nil {
					var ownerID string
					if err := db.QueryRowContext(
						ctx,
						rebindAdminSQL(pg, `SELECT owner_user_id FROM cloud_sandboxes WHERE org_id = ? AND sandbox_id = ?`),
						p.OrgID, mid,
					).Scan(&ownerID); err == nil {
						target.UserID = strings.TrimSpace(ownerID)
					}
				}
			}
			if target.UserID == "" {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "user_id is required to destroy machine"}, true
			}
			if err := cp.Sandboxes.Release(ctx, target, mid); err != nil {
				return nil, mapDomainError(err), true
			}
			cp.recordAdminAudit(ctx, caller, "machines.destroy", "machine", mid, map[string]any{"user_id": target.UserID})
			return map[string]any{"machine_id": mid, "status": "terminated"}, nil, true
		default:
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "action must be start, stop, or destroy"}, true
		}

	case "admin.skills.list":
		if bots == nil {
			return map[string]any{"skills": []bot.Skill{}}, nil, true
		}
		list, err := bots.ListPublicSkillsAdmin(ctx)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"skills": list}, nil, true

	case "admin.skills.save":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var in bot.SaveSkillInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		sk, err := bots.SavePublicSkillAdmin(ctx, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "skills.save", "skill", sk.SkillID, map[string]any{"name": sk.Name})
		return sk, nil, true

	case "admin.skills.toggle":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			SkillID string `json:"skill_id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.SkillID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "skill_id is required"}, true
		}
		sk, err := bots.TogglePublicSkillAdmin(ctx, p.SkillID, p.Enabled)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "skills.toggle", "skill", sk.SkillID, map[string]any{"enabled": p.Enabled})
		return sk, nil, true

	case "admin.skills.delete":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			SkillID string `json:"skill_id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := bots.DeletePublicSkillAdmin(ctx, p.SkillID); err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "skills.delete", "skill", p.SkillID, nil)
		return map[string]any{"deleted": true}, nil, true

	case "admin.mcp.catalog.list":
		if apps == nil {
			return map[string]any{"apps": []ecosystem.CatalogApp{}}, nil, true
		}
		list, err := apps.ListCatalog(ctx, true)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"apps": list}, nil, true

	case "admin.mcp.catalog.save":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var in ecosystem.SaveCatalogAppInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		saved, err := apps.SaveCatalogAppAdmin(ctx, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "apps.save", "app", saved.AppID, map[string]any{"slug": saved.Slug, "title": saved.Title})
		return saved, nil, true

	case "admin.mcp.catalog.toggle":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			AppID   string `json:"app_id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.AppID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "app_id is required"}, true
		}
		saved, err := apps.ToggleCatalogAppAdmin(ctx, p.AppID, p.Enabled)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "apps.toggle", "app", saved.AppID, map[string]any{"enabled": p.Enabled})
		return saved, nil, true

	case "admin.mcp.catalog.delete":
		if apps == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "ecosystem store unavailable"}, true
		}
		var p struct {
			AppID string `json:"app_id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := apps.DeleteCatalogAppAdmin(ctx, p.AppID); err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "apps.delete", "app", p.AppID, nil)
		return map[string]any{"deleted": true}, nil, true

	case "admin.market.list":
		if bots == nil {
			return map[string]any{"templates": []bot.MarketTemplate{}}, nil, true
		}
		list, err := bots.ListMarketTemplates(ctx, true)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return map[string]any{"templates": list}, nil, true

	case "admin.market.save":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			TemplateID string              `json:"template_id"`
			Tagline    string              `json:"tagline"`
			Enabled    *bool               `json:"enabled"`
			RawJSON    string              `json:"raw_json"`
			Package    *bot.BotSpecPackage `json:"package"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		var pkg bot.BotSpecPackage
		var err error
		if p.Package != nil {
			pkg = *p.Package
		} else {
			pkg, err = bot.ParseBotSpecPackage([]byte(p.RawJSON))
			if err != nil {
				return nil, mapDomainError(err), true
			}
		}
		enabled := true
		if p.Enabled != nil {
			enabled = *p.Enabled
		}
		saved, err := bots.SaveMarketTemplateAdmin(ctx, p.TemplateID, p.Tagline, enabled, caller.UserID, pkg)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "market.save", "template", saved.TemplateID, map[string]any{"name": saved.Name, "enabled": enabled})
		return saved, nil, true

	case "admin.market.toggle":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			TemplateID string `json:"template_id"`
			Enabled    bool   `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil || strings.TrimSpace(p.TemplateID) == "" {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "template_id is required"}, true
		}
		saved, err := bots.ToggleMarketTemplateAdmin(ctx, p.TemplateID, p.Enabled)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "market.toggle", "template", saved.TemplateID, map[string]any{"enabled": p.Enabled})
		return saved, nil, true

	case "admin.market.import_batch":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			Files []struct {
				File       string `json:"file"`
				TemplateID string `json:"template_id"`
				RawJSON    string `json:"raw_json"`
			} `json:"files"`
		}
		if err := json.Unmarshal(params, &p); err != nil || len(p.Files) == 0 {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "files array is required"}, true
		}
		type batchItemResult struct {
			File       string `json:"file"`
			OK         bool   `json:"ok"`
			TemplateID string `json:"template_id,omitempty"`
			Name       string `json:"name,omitempty"`
			Error      string `json:"error,omitempty"`
		}
		results := make([]batchItemResult, 0, len(p.Files))
		imported := 0
		for _, f := range p.Files {
			pkg, perr := bot.ParseBotSpecPackage([]byte(f.RawJSON))
			if perr != nil {
				results = append(results, batchItemResult{File: f.File, OK: false, Error: perr.Error()})
				continue
			}
			tplID := strings.TrimSpace(f.TemplateID)
			if tplID == "" {
				base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f.File)), ".json")
				if idx := strings.LastIndexAny(base, "/\\"); idx >= 0 {
					base = base[idx+1:]
				}
				var slugBuf strings.Builder
				for _, ch := range base {
					if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
						slugBuf.WriteRune(ch)
					} else if slugBuf.Len() > 0 && !strings.HasSuffix(slugBuf.String(), "-") {
						slugBuf.WriteByte('-')
					}
				}
				cleanSlug := strings.Trim(slugBuf.String(), "-")
				if cleanSlug != "" {
					tplID = "mkt-" + cleanSlug
				}
			}
			saved, serr := bots.SaveMarketTemplateAdmin(ctx, tplID, pkg.Description, true, caller.UserID, pkg)
			if serr != nil {
				results = append(results, batchItemResult{File: f.File, OK: false, Error: serr.Error()})
				continue
			}
			imported++
			results = append(results, batchItemResult{
				File:       f.File,
				OK:         true,
				TemplateID: saved.TemplateID,
				Name:       saved.Name,
			})
		}
		cp.recordAdminAudit(ctx, caller, "market.import_batch", "template", "batch", map[string]any{"imported": imported, "total": len(p.Files)})
		return map[string]any{
			"imported": imported,
			"results":  results,
		}, nil, true

	case "admin.market.delete":
		if bots == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "bot store unavailable"}, true
		}
		var p struct {
			TemplateID string `json:"template_id"`
		}
		_ = json.Unmarshal(params, &p)
		if err := bots.DeleteMarketTemplateAdmin(ctx, p.TemplateID); err != nil {
			return nil, mapDomainError(err), true
		}
		cp.recordAdminAudit(ctx, caller, "market.delete", "template", p.TemplateID, nil)
		return map[string]any{"deleted": true}, nil, true
	}

	return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}, true
}
