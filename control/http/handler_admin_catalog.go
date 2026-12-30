package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/gin-gonic/gin"
)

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
	cp.RecordAdminAudit(ctx, caller.UserID, "skill.save", "skill", sk.SkillID, map[string]any{"name": sk.Name})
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
	cp.RecordAdminAudit(ctx, caller.UserID, "skill.toggle", "skill", p.SkillID, map[string]any{"enabled": p.Enabled})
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
	cp.RecordAdminAudit(ctx, caller.UserID, "skill.delete", "skill", id, nil)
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
	cp.RecordAdminAudit(ctx, caller.UserID, "mcp_catalog.save", "mcp_catalog", saved.AppID, map[string]any{"title": saved.Title})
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
	cp.RecordAdminAudit(ctx, caller.UserID, "mcp_catalog.toggle", "mcp_catalog", p.AppID, map[string]any{"enabled": p.Enabled})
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
	cp.RecordAdminAudit(ctx, caller.UserID, "mcp_catalog.delete", "mcp_catalog", id, nil)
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
	cp.RecordAdminAudit(ctx, caller.UserID, "market.save", "market_template", saved.TemplateID, map[string]any{"name": saved.Name, "enabled": enabled})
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
	cp.RecordAdminAudit(ctx, caller.UserID, "market.toggle", "market_template", p.TemplateID, map[string]any{"enabled": p.Enabled})
	c.JSON(http.StatusOK, saved)
}

func templateIDFromFileName(fileName string) string {
	base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fileName)), ".json")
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
	if cleanSlug == "" {
		return ""
	}
	return "mkt-" + cleanSlug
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
			tplID = templateIDFromFileName(f.File)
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
	cp.RecordAdminAudit(ctx, caller.UserID, "market.import_batch", "market_template", "batch", map[string]any{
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
	cp.RecordAdminAudit(ctx, caller.UserID, "market.delete", "market_template", id, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
