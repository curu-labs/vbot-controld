package controlhttp

import (
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleBotExportDraftCreate(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		BotID          string   `json:"bot_id"`
		Memories       []string `json:"memories"`
		Skills         []string `json:"skills"`
		GettingStarted string   `json:"getting_started"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	draft, err := bots.CreateExportDraft(ctx, caller, p.BotID, p.Memories, p.Skills, p.GettingStarted)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, draft)
}

func (cp *Server) handleBotExportDraftGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	draftID := strings.TrimSpace(c.Query("draft_id"))
	if draftID == "" {
		abortHTTPError(c, badRequestErr("missing draft_id"))
		return
	}
	draft, err := bots.GetExportDraft(ctx, caller, draftID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, draft)
}

func (cp *Server) handleBotShareGet(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		c.JSON(http.StatusOK, gin.H{"code": "", "published": false, "chat_sessions": 0, "chat_messages": 0})
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	code, chatSess, chatMsgs, err := bots.GetBotShareStatus(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"code":          code,
		"published":     code != "",
		"chat_sessions": chatSess,
		"chat_messages": chatMsgs,
	})
}

func (cp *Server) handleBotSharePublish(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		BotID        string   `json:"bot_id"`
		DraftID      string   `json:"draft_id"`
		IncludeChats bool     `json:"include_chats"`
		MessageIDs   []string `json:"message_ids"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("bot_id or draft_id is required"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if p.BotID == "" && p.DraftID == "" {
		abortHTTPError(c, badRequestErr("bot_id or draft_id is required"))
		return
	}
	var sharedChats []bot.BotSharedChatSession
	if p.IncludeChats || len(p.MessageIDs) > 0 {
		targetBotID := strings.TrimSpace(p.BotID)
		if targetBotID != "" {
			chats, cerr := cp.collectRedactedBotChats(ctx, caller, targetBotID, p.MessageIDs)
			if cerr != nil {
				abortDomainError(c, cerr)
				return
			}
			if len(p.MessageIDs) > 0 && len(chats) == 0 {
				abortHTTPError(c, badRequestErr("勾选的聊天记录已不存在，请重新勾选"))
				return
			}
			sharedChats = chats
		}
	}
	code, pkg, chatSess, chatMsgs, err := bots.PublishBotShareWithChats(ctx, caller, p.BotID, p.DraftID, sharedChats)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"code":          code,
		"published":     true,
		"package":       pkg,
		"chat_sessions": chatSess,
		"chat_messages": chatMsgs,
	})
}

func (cp *Server) handleBotShareRevoke(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if err := bots.RevokeBotShare(ctx, caller, botID); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"revoked": true})
}

func (cp *Server) handleBotSharePreview(c *gin.Context) {
	ctx, _ := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	code := strings.TrimSpace(c.Param("token"))
	if code == "" {
		abortHTTPError(c, badRequestErr("code is required"))
		return
	}
	pkg, err := bots.ResolveSharePackage(ctx, code)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	chatMsgs := 0
	for _, cs := range pkg.Chats {
		chatMsgs += len(cs.Messages)
	}
	c.JSON(http.StatusOK, gin.H{
		"code":          bot.FormatShareCode(code),
		"package":       pkg,
		"chat_sessions": len(pkg.Chats),
		"chat_messages": chatMsgs,
	})
}

func (cp *Server) handleBotShareImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		Code         string `json:"code"`
		RunnerID     string `json:"runner_id"`
		IncludeChats *bool  `json:"include_chats"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("code is required"))
		return
	}
	if token := strings.TrimSpace(c.Param("token")); token != "" {
		p.Code = token
	}
	if strings.TrimSpace(p.Code) == "" {
		abortHTTPError(c, badRequestErr("code is required"))
		return
	}
	pkg, err := bots.ResolveSharePackage(ctx, p.Code)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	includeChats := p.IncludeChats == nil || *p.IncludeChats
	created, err := cp.ImportBotPackage(ctx, caller, pkg, p.RunnerID, includeChats)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, created)
}

func (cp *Server) handleMarketTemplatesList(c *gin.Context) {
	ctx, _ := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		c.JSON(http.StatusOK, gin.H{"templates": []bot.MarketTemplate{}})
		return
	}
	list, err := bots.ListMarketTemplates(ctx, false)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"templates": list})
}

func (cp *Server) handleMarketTemplatesImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		TemplateID string `json:"template_id"`
		RunnerID   string `json:"runner_id"`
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
	tpl, err := bots.GetMarketTemplate(ctx, p.TemplateID)
	if err != nil || !tpl.Enabled {
		abortHTTPError(c, badRequestErr("market template not found"))
		return
	}
	created, err := cp.ImportBotPackage(ctx, caller, tpl.Package, p.RunnerID, false)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, created)
}
