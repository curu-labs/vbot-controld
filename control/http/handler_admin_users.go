package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	providersvc "github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleAdminOverview(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	users, err := local.ListUsersAdmin(ctx)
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
		"self_user_id":  caller.UserID,
		"users":         enriched,
		"catalog_apps":  catalog,
		"public_skills": pubSkills,
		"market":        market,
		"hub_status":    cp.GetHubSyncStatus(),
	})
}

func (cp *Server) handleAdminUsersUpdate(c *gin.Context) {
	ctx, caller := requestContext(c)
	local := cp.LocalAuth
	if local == nil {
		abortHTTPError(c, internalErr("localauth store unavailable"))
		return
	}
	var p struct {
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
	if p.Disabled != nil && *p.Disabled && p.UserID == caller.UserID {
		abortHTTPError(c, badRequestErr("不能禁用当前管理员自身账号"))
		return
	}
	if p.IsAdmin != nil && !*p.IsAdmin && p.UserID == caller.UserID {
		abortHTTPError(c, badRequestErr("不能取消当前管理员自身的管理员权限"))
		return
	}
	if p.Password != nil && *p.Password != "" {
		if err := local.SetLocalPasswordAdmin(ctx, p.UserID, *p.Password); err != nil {
			abortDomainError(c, err)
			return
		}
		if cp.Runners != nil {
			cp.Runners.DisconnectUserRunners(p.UserID)
		}
	}
	if p.Disabled != nil || p.IsAdmin != nil {
		if err := local.SetUserAdminControl(ctx, p.UserID, p.Disabled, p.IsAdmin); err != nil {
			abortDomainError(c, err)
			return
		}
	}
	if p.Disabled != nil && *p.Disabled {
		if cp.Sandboxes != nil {
			target := auth.Principal{UserID: p.UserID}
			if urec, ok, _ := local.GetUser(ctx, p.UserID); ok {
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
	n, err := local.RevokeUserSessions(ctx, uid, localauth.RevokeReasonAdminRevoke)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if cp.Runners != nil {
		cp.Runners.DisconnectUserRunners(uid)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "user.revoke_sessions", "user", uid, map[string]any{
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
	target := auth.Principal{UserID: uid}
	if target.UserID == caller.UserID {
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
		_, _ = bots.DeleteAllUserDataAdmin(ctx, target.UserID)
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
	if err := local.DeleteUserData(ctx, target.UserID); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "user.delete", "user", target.UserID, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (cp *Server) handleAdminMachinesControl(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Sandboxes == nil {
		abortHTTPError(c, internalErr("sandbox pool unavailable"))
		return
	}
	var p struct {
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
				abortDomainError(c, err)
				return
			}
			cp.RecordAdminAudit(ctx, caller.UserID, "machine.start", "machine", inst.SandboxID, map[string]any{"user_id": p.UserID})
			c.JSON(http.StatusOK, inst)
			return
		}
		inst, _, err := cp.Sandboxes.WakeIfStopped(ctx, mid)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		cp.RecordAdminAudit(ctx, caller.UserID, "machine.start", "machine", inst.SandboxID, nil)
		c.JSON(http.StatusOK, inst)
	case "stop":
		if err := cp.Sandboxes.Hibernate(ctx, mid); err != nil {
			abortDomainError(c, err)
			return
		}
		cp.RecordAdminAudit(ctx, caller.UserID, "machine.stop", "machine", mid, nil)
		c.JSON(http.StatusOK, gin.H{"machine_id": mid, "status": "stopped"})
	default:
		abortHTTPError(c, badRequestErr("action must be start or stop"))
	}
}
