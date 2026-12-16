package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleSkillsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		c.JSON(http.StatusOK, gin.H{"skills": []bot.Skill{}})
		return
	}
	list, err := bots.ListVisibleSkills(ctx, caller, strings.TrimSpace(c.Query("bot_id")), queryBool(c, "include_body"))
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"skills": list})
}

func (cp *Server) handleSkillsGetByID(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	sk, err := bots.GetSkillByID(ctx, caller, strings.TrimSpace(c.Param("id")), false)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleSkillsGetByName(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	sk, err := bots.GetVisibleSkillByName(ctx, caller, strings.TrimSpace(c.Param("name")))
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleSkillsSave(c *gin.Context) {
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
	sk, err := bots.SaveUserSkill(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleSkillsUndo(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		SkillID      string `json:"skill_id"`
		ExpectSHA256 string `json:"expect_sha256"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing skill_id"))
		return
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" {
		p.SkillID = id
	}
	if p.SkillID == "" {
		abortHTTPError(c, badRequestErr("missing skill_id"))
		return
	}
	sk, err := bots.UndoUserSkill(ctx, caller, p.SkillID, p.ExpectSHA256)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, sk)
}

func (cp *Server) handleSkillsDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	skillID := strings.TrimSpace(c.Param("id"))
	if skillID == "" {
		abortHTTPError(c, badRequestErr("missing skill_id"))
		return
	}
	if err := bots.DeleteUserSkill(ctx, caller, skillID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
