package controlhttp

import (
	"errors"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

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
	cp.RecordAdminAudit(ctx, caller.UserID, "hub.sync", "hub", "default", detail)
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
	cp.RecordAdminAudit(ctx, caller.UserID, "hub.settings.save", "hub", "settings", detail)
	c.JSON(http.StatusOK, after)
}
