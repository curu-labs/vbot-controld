package controlhttp

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/http/middleware"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/gin-gonic/gin"
)

// --- HTTP REST Endpoints (`/api/v1/bots/:botID/memories*`, `/api/v1/team-memories*`, `/api/v1/memory-journal/:id/undo`) ---

func (cp *Server) listScopedMemoriesHTTP(c *gin.Context, scope, botID string) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	ctx := c.Request.Context()
	hot, archivedCount, err := st.InjectedScopedMemories(ctx, caller, scope, botID, "")
	if err != nil {
		abortDomainError(c, err)
		return
	}
	resp := gin.H{
		"items":          hot,
		"memories":       hot,
		"hidden":         archivedCount,
		"archived_count": archivedCount,
		"quota":          st.QuotaForScope(scope),
	}
	if c.Query("tier") == "all" || queryBool(c, "include_archived") {
		cold, cerr := st.ListScopedMemories(ctx, caller, scope, botID, "", bot.MemoryTierCold, 0)
		if cerr != nil {
			abortDomainError(c, cerr)
			return
		}
		resp["cold"] = cold
		resp["archived"] = cold
	}
	c.JSON(http.StatusOK, resp)
}

func (cp *Server) saveScopedMemoryHTTP(c *gin.Context, scope, botID string) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(c.Request.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
		response.AbortErrorJSON(c, http.StatusBadRequest, "记忆内容不能为空")
		return
	}
	saved, demoted, dup, err := st.SaveScopedMemory(c.Request.Context(), caller, bot.SaveScopedMemoryInput{
		Scope:   scope,
		BotID:   botID,
		Content: body.Content,
		Actor:   "user",
	})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"memory":    saved,
		"memory_id": saved.MemoryID,
		"content":   saved.Content,
		"demoted":   demoted,
		"duplicate": dup,
	})
}

func (cp *Server) listScopedMemoryJournalHTTP(c *gin.Context, scope, botID string) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	list, err := st.ListMemoryJournal(c.Request.Context(), caller, scope, botID, "", 40)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if list == nil {
		list = []bot.MemoryJournal{}
	}
	c.JSON(http.StatusOK, gin.H{"journal": list})
}

func (cp *Server) replaceScopedMemoryHTTP(c *gin.Context, scope, botID string) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	memoryID := strings.TrimSpace(c.Param("memoryID"))
	if memoryID == "" {
		response.AbortErrorJSON(c, http.StatusNotFound, "invalid memory id")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(c.Request.Body).Decode(&body); err != nil || strings.TrimSpace(body.Content) == "" {
		response.AbortErrorJSON(c, http.StatusBadRequest, "记忆内容不能为空")
		return
	}
	updated, demoted, err := st.ReplaceScopedMemory(c.Request.Context(), caller, bot.ReplaceScopedMemoryInput{
		MemoryID: memoryID,
		Scope:    scope,
		BotID:    botID,
		Content:  body.Content,
		Actor:    "user",
	})
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"memory": updated, "demoted": demoted})
}

func (cp *Server) deleteScopedMemoryHTTP(c *gin.Context, scope, botID string) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	memoryID := strings.TrimSpace(c.Param("memoryID"))
	if memoryID == "" {
		response.AbortErrorJSON(c, http.StatusNotFound, "invalid memory id")
		return
	}
	if err := st.RemoveScopedMemory(c.Request.Context(), caller, scope, botID, "", memoryID, "user"); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func requireBotIDParam(c *gin.Context) (string, bool) {
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		response.AbortErrorJSON(c, http.StatusNotFound, "invalid bot memories path")
		return "", false
	}
	return botID, true
}

func (cp *Server) serveListBotMemoriesHTTP(c *gin.Context) {
	if botID, ok := requireBotIDParam(c); ok {
		cp.listScopedMemoriesHTTP(c, bot.MemoryScopeBot, botID)
	}
}

func (cp *Server) serveCreateBotMemoryHTTP(c *gin.Context) {
	if botID, ok := requireBotIDParam(c); ok {
		cp.saveScopedMemoryHTTP(c, bot.MemoryScopeBot, botID)
	}
}

func (cp *Server) serveListBotMemoryJournalHTTP(c *gin.Context) {
	if botID, ok := requireBotIDParam(c); ok {
		cp.listScopedMemoryJournalHTTP(c, bot.MemoryScopeBot, botID)
	}
}

func (cp *Server) serveTidyBotMemoriesHTTP(c *gin.Context) {
	botID, ok := requireBotIDParam(c)
	if !ok {
		return
	}
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	b, err := st.GetBot(c.Request.Context(), caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	applied, err := cp.TidySessionMemories(c.Request.Context(), b.SessionID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"applied": applied})
}

func (cp *Server) servePatchBotMemoryHTTP(c *gin.Context) {
	if botID, ok := requireBotIDParam(c); ok {
		cp.replaceScopedMemoryHTTP(c, bot.MemoryScopeBot, botID)
	}
}

func (cp *Server) serveDeleteBotMemoryHTTP(c *gin.Context) {
	if botID, ok := requireBotIDParam(c); ok {
		cp.deleteScopedMemoryHTTP(c, bot.MemoryScopeBot, botID)
	}
}

func (cp *Server) serveListTeamMemoriesHTTP(c *gin.Context) {
	cp.listScopedMemoriesHTTP(c, bot.MemoryScopeTeam, "")
}

func (cp *Server) serveCreateTeamMemoryHTTP(c *gin.Context) {
	cp.saveScopedMemoryHTTP(c, bot.MemoryScopeTeam, "")
}

func (cp *Server) serveListTeamMemoryJournalHTTP(c *gin.Context) {
	cp.listScopedMemoryJournalHTTP(c, bot.MemoryScopeTeam, "")
}

func (cp *Server) servePatchTeamMemoryHTTP(c *gin.Context) {
	cp.replaceScopedMemoryHTTP(c, bot.MemoryScopeTeam, "")
}

func (cp *Server) serveDeleteTeamMemoryHTTP(c *gin.Context) {
	cp.deleteScopedMemoryHTTP(c, bot.MemoryScopeTeam, "")
}

func (cp *Server) serveMemoryJournalHTTP(c *gin.Context) {
	caller, _ := middleware.Principal(c)
	st := cp.Bots
	if st == nil {
		response.AbortErrorJSON(c, http.StatusInternalServerError, "bot store unavailable")
		return
	}
	jid := strings.TrimSpace(c.Param("id"))
	if jid == "" {
		response.AbortErrorJSON(c, http.StatusBadRequest, "missing journal id")
		return
	}
	undoRec, err := st.UndoMemoryJournal(c.Request.Context(), caller, jid, "user")
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "undo_entry": undoRec})
}
