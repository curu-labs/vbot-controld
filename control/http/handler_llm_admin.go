package controlhttp

import (
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/models"
	"github.com/curu-labs/vbot-controld/control/service"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

type userLLMView struct {
	models.UserLLMConfig
	Ready bool `json:"llm_ready"`
}

func (cp *Server) handleUserLLMGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		c.JSON(http.StatusOK, userLLMView{UserLLMConfig: models.UserLLMConfig{OrgID: caller.OrgID, UserID: caller.UserID}, Ready: cp.LLMReady(ctx, caller)})
		return
	}
	cfg, err := ms.GetUserLLMConfig(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, userLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)})
}

func (cp *Server) handleLLMModels(c *gin.Context) {
	c.JSON(http.StatusOK, cp.ModelCatalog())
}

func (cp *Server) handleUserLLMSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		abortHTTPError(c, internalErr("model store unavailable"))
		return
	}
	var in models.SaveUserLLMInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if in.ContextWindow != nil && (*in.ContextWindow < 0 || *in.ContextWindow > 2147483647) {
		abortHTTPError(c, badRequestErr("invalid context_window"))
		return
	}
	ownGateway := in.Enabled != nil && *in.Enabled
	if in.Enabled == nil {
		ownGateway = cp.UsesOwnGateway(ctx, caller) || (in.APIKey != nil && strings.TrimSpace(*in.APIKey) != "")
	}
	if !ownGateway {
		model, err := cp.CatalogModel(in.DefaultModel)
		if err != nil {
			abortHTTPError(c, badRequestErr(err.Error()))
			return
		}
		in.DefaultModel = model
	}
	cfg, err := ms.SaveUserLLMConfig(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.ResumePendingOnboarding(ctx, caller)
	c.JSON(http.StatusOK, userLLMView{UserLLMConfig: cfg, Ready: cp.LLMReady(ctx, caller)})
}

func (cp *Server) handleUserLLMProbe(c *gin.Context) {
	ctx, caller := requestContext(c)
	ms := cp.Models
	if ms == nil {
		abortHTTPError(c, internalErr("model store unavailable"))
		return
	}
	var p struct {
		ProviderKind string `json:"provider_kind"`
		BaseURL      string `json:"base_url"`
		APIKey       string `json:"api_key"`
	}
	_ = bindJSON(c, &p)
	foundModels, err := ms.ProbeLLMModels(ctx, caller, p.ProviderKind, p.BaseURL, p.APIKey)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"models": foundModels})
}

func (cp *Server) handleAdminOverview(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	users, err := local.ListUsersForOrgAdmin(ctx, caller.OrgID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	type adminUserWithMachine struct {
		localauth.AdminUserSummary
		MachineID     string `json:"machine_id"`
		MachineStatus string `json:"machine_status"`
	}
	enriched := make([]adminUserWithMachine, 0, len(users))
	for _, u := range users {
		p := tenant.Principal{OrgID: u.OrgID, UserID: u.UserID, Username: u.Username}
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
		enriched = append(enriched, adminUserWithMachine{
			AdminUserSummary: u,
			MachineID:        mid,
			MachineStatus:    mStatus,
		})
	}
	var catalog []ecosystem.CatalogApp
	if apps := cp.Apps; apps != nil {
		catalog, _ = apps.ListCatalog(ctx, true)
	}
	var pubSkills []bot.Skill
	var market []bot.MarketTemplate
	if bots := cp.Bots; bots != nil {
		pubSkills, _ = bots.ListPublicSkillsAdmin(ctx)
		market, _ = bots.ListMarketTemplates(ctx, true)
	}
	c.JSON(http.StatusOK, gin.H{
		"self_org_id":   caller.OrgID,
		"self_user_id":  caller.UserID,
		"users":         enriched,
		"catalog_apps":  catalog,
		"public_skills": pubSkills,
		"market":        market,
		"hub_status":    cp.GetHubSyncStatus(),
	})
}

func (cp *Server) handleAdminHubStatus(c *gin.Context) {
	c.JSON(http.StatusOK, cp.GetHubSyncStatus())
}

func (cp *Server) handleAdminHubSync(c *gin.Context) {
	ctx, caller := requestContext(c)
	st, err := cp.SyncHub(ctx, true)
	if err == nil && !st.Configured {
		abortHTTPError(c, badRequestErr("请先在 hub 设置里填写仓库"))
		return
	}
	detail := map[string]any{
		"repo":              st.Repo,
		"ref":               st.Ref,
		"commit":            st.Commit,
		"templates_updated": st.TemplatesUpdated,
		"skills_updated":    st.SkillsUpdated,
		"apps_updated":      st.AppsUpdated,
		"templates_removed": st.TemplatesRemoved,
		"skills_removed":    st.SkillsRemoved,
		"apps_removed":      st.AppsRemoved,
	}
	if err != nil {
		// 下载失败时 st 是上一次的结果，仓库以当前设置为准。
		detail = map[string]any{"error": err.Error()}
		if s, serr := cp.GetHubSettings(ctx); serr == nil {
			detail["repo"], detail["ref"] = s.Repo, s.Ref
		}
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "hub.sync", "hub", "default", detail)
	switch {
	case errors.Is(err, service.ErrHubSyncBusy), errors.Is(err, service.ErrHubSettingsChanged):
		abortHTTPError(c, conflictErr(err.Error()))
	case err != nil:
		abortDomainError(c, err)
	default:
		c.JSON(http.StatusOK, st)
	}
}

func (cp *Server) handleAdminHubSettingsGet(c *gin.Context) {
	ctx, _ := requestContext(c)
	v, err := cp.GetHubSettings(ctx)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, v)
}

func (cp *Server) handleAdminHubSettingsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	var in service.SaveHubSettingsInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	before, err := cp.GetHubSettings(ctx)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	after, err := cp.SaveHubSettings(ctx, caller.UserID, in)
	if errors.Is(err, service.ErrInvalidHubSettings) {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if err != nil {
		abortDomainError(c, err)
		return
	}
	// 令牌只记"已更换"，不记内容；清除体现在 after.token_configured。
	detail := map[string]any{"before": before, "after": after}
	if strings.TrimSpace(in.Token) != "" {
		detail["token"] = "updated"
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "hub.settings.save", "hub", "settings", detail)
	c.JSON(http.StatusOK, after)
}

func (cp *Server) handleAdminUsersUpdate(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	var p struct {
		OrgID    string  `json:"org_id"`
		UserID   string  `json:"user_id"`
		Disabled *bool   `json:"disabled"`
		IsAdmin  *bool   `json:"is_admin"`
		Password *string `json:"password"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	if uid := strings.TrimSpace(c.Param("userID")); uid != "" {
		p.UserID = uid
	}
	if p.UserID == "" {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	if p.OrgID != "" && p.OrgID != caller.OrgID {
		abortHTTPError(c, forbiddenErr("cross-org admin action denied"))
		return
	}
	p.OrgID = caller.OrgID
	if p.Disabled != nil && *p.Disabled && p.OrgID == caller.OrgID && p.UserID == caller.UserID {
		abortHTTPError(c, badRequestErr("不能禁用当前管理员自身账号"))
		return
	}
	if p.IsAdmin != nil && !*p.IsAdmin && p.OrgID == caller.OrgID && p.UserID == caller.UserID {
		abortHTTPError(c, badRequestErr("不能取消当前管理员自身的管理员权限"))
		return
	}
	if p.Password != nil && *p.Password != "" {
		if err := local.SetLocalPasswordAdmin(ctx, p.OrgID, p.UserID, *p.Password); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	if p.Disabled != nil || p.IsAdmin != nil {
		if err := local.SetUserAdminControl(ctx, p.OrgID, p.UserID, p.Disabled, p.IsAdmin); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	if p.Disabled != nil && *p.Disabled {
		if cp.Sandboxes != nil {
			target := tenant.Principal{OrgID: p.OrgID, UserID: p.UserID}
			if urec, ok, _ := local.GetUser(ctx, p.OrgID, p.UserID); ok {
				target.Username = urec.Username
			}
			mid := providersvc.UserMachineID(target)
			_ = cp.Sandboxes.Hibernate(ctx, mid)
		}
		if cp.Runners != nil {
			cp.Runners.DisconnectUserRunners(p.OrgID, p.UserID)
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
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "user.update", "user", p.UserID, detail)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *Server) handleAdminUsersRevokeSessions(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	uid := strings.TrimSpace(c.Param("userID"))
	if uid == "" {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	org := caller.OrgID
	n, err := local.RevokeUserSessions(ctx, org, uid)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(org, uid)
	}
	cp.RecordAdminAudit(ctx, org, caller.UserID, "user.revoke_sessions", "user", uid, map[string]any{
		"revoked_sessions": n,
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "revoked_sessions": n})
}

func (cp *Server) handleAdminUsersDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	uid := strings.TrimSpace(c.Param("userID"))
	if uid == "" {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	target := tenant.Principal{OrgID: caller.OrgID, UserID: uid}
	if target.OrgID == caller.OrgID && target.UserID == caller.UserID {
		abortHTTPError(c, badRequestErr("不能删除当前管理员自身账号"))
		return
	}
	if !local.IsUserDisabled(ctx, target) {
		abortHTTPError(c, badRequestErr("请先禁用该用户账号后再执行永久删除"))
		return
	}
	if cp.Sandboxes != nil {
		for _, inst := range cp.Sandboxes.ListForUser(target) {
			_ = cp.Sandboxes.Release(ctx, target, inst.SandboxID)
		}
	}
	if bots := cp.Bots; bots != nil {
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
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "user.delete", "user", target.UserID, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleAdminMachinesControl(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("sandbox pool unavailable"))
		return
	}
	var p struct {
		OrgID     string `json:"org_id"`
		UserID    string `json:"user_id"`
		MachineID string `json:"machine_id"`
		Action    string `json:"action"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.MachineID = id
	}
	if p.OrgID != "" && p.OrgID != caller.OrgID {
		abortHTTPError(c, forbiddenErr("cross-org admin action denied"))
		return
	}
	p.OrgID = caller.OrgID
	target := tenant.Principal{OrgID: caller.OrgID, UserID: p.UserID}
	if p.UserID != "" && cp.LocalAuth != nil {
		if urec, ok, _ := cp.LocalAuth.GetUser(ctx, caller.OrgID, p.UserID); ok {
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
				abortDomainError(c, err)
				return
			}
			cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "machine.start", "machine", inst.SandboxID, map[string]any{"user_id": p.UserID})
			c.JSON(http.StatusOK, inst)
			return
		}
		inst, _, err := cp.Sandboxes.WakeIfStopped(ctx, mid)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "machine.start", "machine", inst.SandboxID, nil)
		c.JSON(http.StatusOK, inst)
	case "stop":
		if err := cp.Sandboxes.Hibernate(ctx, mid); err != nil {
			abortDomainError(c, err)
			return
		}
		cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "machine.stop", "machine", mid, nil)
		c.JSON(http.StatusOK, gin.H{"machine_id": mid, "status": "stopped"})
	default:
		abortHTTPError(c, badRequestErr("action must be start or stop"))
	}
}

func (cp *Server) handleAdminSkillsList(c *gin.Context) {
	ctx, _ := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		c.JSON(http.StatusOK, gin.H{"skills": []bot.Skill{}})
		return
	}
	list, err := bots.ListPublicSkillsAdmin(ctx)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"skills": list})
}

func (cp *Server) handleAdminSkillsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var in bot.SaveSkillInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	sk, err := bots.SavePublicSkillAdmin(ctx, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "skill.save", "skill", sk.SkillID, map[string]any{"name": sk.Name})
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleAdminSkillsToggle(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		SkillID string `json:"skill_id"`
		Enabled bool   `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("skill_id is required"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.SkillID = id
	}
	if strings.TrimSpace(p.SkillID) == "" {
		abortHTTPError(c, badRequestErr("skill_id is required"))
		return
	}
	sk, err := bots.TogglePublicSkillAdmin(ctx, p.SkillID, p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "skill.toggle", "skill", p.SkillID, map[string]any{"enabled": p.Enabled})
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleAdminSkillsDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if err := bots.DeletePublicSkillAdmin(ctx, id); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "skill.delete", "skill", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleAdminMCPCatalogList(c *gin.Context) {
	ctx, _ := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		c.JSON(http.StatusOK, gin.H{"apps": []ecosystem.CatalogApp{}})
		return
	}
	list, err := apps.ListCatalog(ctx, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"apps": list})
}

func (cp *Server) handleAdminMCPCatalogSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var in ecosystem.SaveCatalogAppInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := apps.SaveCatalogAppAdmin(ctx, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "mcp_catalog.save", "mcp_catalog", saved.AppID, map[string]any{"title": saved.Title})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminMCPCatalogToggle(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	var p struct {
		AppID   string `json:"app_id"`
		Enabled bool   `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("app_id is required"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.AppID = id
	}
	if strings.TrimSpace(p.AppID) == "" {
		abortHTTPError(c, badRequestErr("app_id is required"))
		return
	}
	saved, err := apps.ToggleCatalogAppAdmin(ctx, p.AppID, p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "mcp_catalog.toggle", "mcp_catalog", p.AppID, map[string]any{"enabled": p.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminMCPCatalogDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	apps := cp.Apps
	if apps == nil {
		abortHTTPError(c, internalErr("ecosystem store unavailable"))
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if err := apps.DeleteCatalogAppAdmin(ctx, id); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "mcp_catalog.delete", "mcp_catalog", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleAdminMarketList(c *gin.Context) {
	ctx, _ := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		c.JSON(http.StatusOK, gin.H{"templates": []bot.MarketTemplate{}})
		return
	}
	list, err := bots.ListMarketTemplates(ctx, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"templates": list})
}

func (cp *Server) handleAdminMarketSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		TemplateID string              `json:"template_id"`
		Tagline    string              `json:"tagline"`
		Enabled    *bool               `json:"enabled"`
		RawJSON    string              `json:"raw_json"`
		Package    *bot.BotSpecPackage `json:"package"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	var pkg bot.BotSpecPackage
	var err error
	if p.Package != nil {
		pkg = *p.Package
	} else {
		pkg, err = bot.ParseBotSpecPackage([]byte(p.RawJSON))
		if err != nil {
			abortDomainError(c, err)
			return
		}
	}
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	saved, err := bots.SaveMarketTemplateAdmin(ctx, p.TemplateID, p.Tagline, enabled, caller.UserID, pkg)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "market.save", "market_template", saved.TemplateID, map[string]any{"name": saved.Name, "enabled": enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminMarketToggle(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		TemplateID string `json:"template_id"`
		Enabled    bool   `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("template_id is required"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.TemplateID = id
	}
	if strings.TrimSpace(p.TemplateID) == "" {
		abortHTTPError(c, badRequestErr("template_id is required"))
		return
	}
	saved, err := bots.ToggleMarketTemplateAdmin(ctx, p.TemplateID, p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "market.toggle", "market_template", p.TemplateID, map[string]any{"enabled": p.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminMarketImportBatch(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		Files []struct {
			File       string `json:"file"`
			TemplateID string `json:"template_id"`
			RawJSON    string `json:"raw_json"`
		} `json:"files"`
	}
	if err := bindJSON(c, &p); err != nil || len(p.Files) == 0 {
		abortHTTPError(c, badRequestErr("files array is required"))
		return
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
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "market.import_batch", "market_template", "batch", map[string]any{
		"total":    len(p.Files),
		"imported": imported,
	})
	c.JSON(http.StatusOK, gin.H{
		"imported": imported,
		"results":  results,
	})
}

func (cp *Server) handleAdminMarketDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	if err := bots.DeleteMarketTemplateAdmin(ctx, id); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.OrgID, caller.UserID, "market.delete", "market_template", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
