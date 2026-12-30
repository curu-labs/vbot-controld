package controlhttp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleBotTemplates(c *gin.Context) {
	ctx, _ := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"templates": []bot.BotTemplate{}})
		return
	}
	tpls, err := st.ListOfficialTemplates(ctx)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"templates": tpls})
}

func (cp *Server) handleBotList(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		c.JSON(http.StatusOK, gin.H{"bots": []bot.Bot{}})
		return
	}
	autoBootstrap := queryBool(c, "auto_bootstrap")
	list, err := st.ListBots(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if len(list) == 0 && autoBootstrap {
		bootIn := bot.CreateBotInput{
			TemplateID: "chief-assistant",
			IsPrimary:  true,
		}
		if _, ok := st.ResolveTemplate(ctx, "chief-assistant"); !ok {
			bootIn.TemplateID = ""
			bootIn.Name = "首席助理"
			bootIn.Avatar = "👑"
			bootIn.Role = "chief"
			bootIn.FirstSkill = "assistant-getting-started"
		}
		seeded, serr := cp.CreateBotWithPrimarySession(ctx, caller, bootIn)
		if serr != nil {
			abortDomainError(c, serr)
			return
		}
		_, _, _ = cp.StartBotOnboarding(ctx, caller, &seeded, true, false)
		list = []bot.Bot{seeded}
	}

	sessions := cp.Agent.Store()
	for i := range list {
		sid := list[i].SessionID
		meta, merr := sessions.GetSession(ctx, sid)
		if merr != nil {
			continue
		}
		list[i].TurnStatus = meta.Status
		list[i].ActiveTurnID = meta.ActiveRunID
		if acts, _ := sessions.PendingActions(ctx, sid); len(acts) > 0 {
			list[i].HasPending = true
		}
		if msgs, _ := sessions.ListMessages(ctx, sid, agent.SenderUser, "", 0, 1); len(msgs) > 0 {
			list[i].Preview = protocol.ShortLine(msgs[0].Text, 80)
		}
		list[i].HasUnread = list[i].LastFinishedSeq > 0 && list[i].LastFinishedSeq > list[i].LastQuietSeq
	}
	c.JSON(http.StatusOK, gin.H{"bots": list})
}

func (cp *Server) handleBotCreate(c *gin.Context) {
	ctx, caller := requestContext(c)
	var body struct {
		bot.CreateBotInput
		Model string `json:"model"`
	}
	if err := bindJSON(c, &body); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if err := service.RejectBotModel(body.Model); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	created, err := cp.CreateBotWithPrimarySession(ctx, caller, body.CreateBotInput)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	_, _, _ = cp.StartBotOnboarding(ctx, caller, &created, true, false)
	c.JSON(http.StatusOK, created)
}

func (cp *Server) handleBotOnboardingStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		BotID string `json:"bot_id"`
		Skill string `json:"skill"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		p.BotID = botID
	}
	if strings.TrimSpace(p.BotID) == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	target, err := st.GetBot(ctx, caller, p.BotID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	candidateSkill := strings.TrimSpace(p.Skill)
	if candidateSkill == "" && strings.TrimSpace(target.FirstSkill) == "" {
		candidateSkill = service.DefaultOnboardingSkillForRole(target.Role)
	}
	if candidateSkill != "" {
		if savedName, _ := st.SetFirstSkill(ctx, caller, target.BotID, candidateSkill); savedName != "" {
			target.FirstSkill = savedName
		}
	}
	started, turnID, err := cp.StartBotOnboarding(ctx, caller, &target, true, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"started": started,
		"turn_id": turnID,
		"bot":     target,
	})
}

func (cp *Server) handleBotUpdate(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var body struct {
		bot.UpdateBotInput
		Model string `json:"model"`
	}
	if err := bindJSON(c, &body); err != nil {
		abortHTTPError(c, badRequestErr("invalid bot.update"))
		return
	}
	if botID := strings.TrimSpace(c.Param("botID")); botID != "" {
		body.BotID = botID
	}
	if body.BotID == "" {
		abortHTTPError(c, badRequestErr("invalid bot.update"))
		return
	}
	if err := service.RejectBotModel(body.Model); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	in := body.UpdateBotInput
	if in.RunnerID != nil {
		current, err := st.GetBot(ctx, caller, in.BotID)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		if *in.RunnerID != current.RunnerID || current.RunnerID == "" {
			abortDomainError(c, fmt.Errorf("%w: 员工主电脑不可切换", auth.ErrForbidden))
			return
		}
		if err := cp.CheckCloudRunner(ctx, caller, current.RunnerID); err != nil {
			abortDomainError(c, err)
			return
		}
		in.RunnerID = nil
	}
	updated, err := st.UpdateBot(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

func (cp *Server) handleBotDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	force := queryBool(c, "force")
	cur, err := st.GetBot(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if meta, merr := cp.AuthorizedSession(ctx, caller, cur.SessionID); merr == nil {
		busy := meta.Status != agent.SessionIdle
		if busy && !force {
			abortHTTPError(c, conflictErr("bot is currently working; confirm force=true to abort and delete"))
			return
		}
		if busy {
			cp.Agent.Cancel(ctx, cur.SessionID)
		}
	}
	sessID, err := st.DeleteBot(ctx, caller, botID)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	_ = cp.Agent.Store().DeleteSession(ctx, sessID)
	c.JSON(http.StatusOK, gin.H{"deleted": true, "session_id": sessID})
}

func (cp *Server) handleUserFactsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	facts, err := cp.Bots.ListUserFacts(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"facts": facts})
}

func (cp *Server) handleUserFactsSet(c *gin.Context) {
	ctx, caller := requestContext(c)
	var p struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.Key) == "" {
		abortHTTPError(c, badRequestErr("invalid user.facts.set"))
		return
	}
	if err := cp.Bots.SetUserFact(ctx, caller, p.Key, p.Value); err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (cp *Server) handleBotSpecExport(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	botID := strings.TrimSpace(c.Param("botID"))
	if botID == "" {
		abortHTTPError(c, badRequestErr("missing bot_id"))
		return
	}
	includeMemories := queryBool(c, "include_memories")
	includeChats := queryBool(c, "include_chats")
	var messageIDs []string
	if rawIDs := strings.TrimSpace(c.Query("message_ids")); rawIDs != "" {
		messageIDs = strings.Split(rawIDs, ",")
	}
	spec, err := st.ExportBotSpec(ctx, caller, botID, includeMemories)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if includeChats || len(messageIDs) > 0 {
		if chats, cerr := cp.collectRedactedBotChats(ctx, caller, botID, messageIDs); cerr == nil && len(chats) > 0 {
			spec.Chats = bot.CleanSharedChats(chats)
		}
	}
	rawBytes, _ := json.MarshalIndent(spec, "", "  ")
	c.JSON(http.StatusOK, gin.H{"spec": spec, "raw_json": string(rawBytes)})
}

func (cp *Server) handleBotSpecImport(c *gin.Context) {
	ctx, caller := requestContext(c)
	st := cp.Bots
	if st == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	var p struct {
		RawJSON      string `json:"raw_json"`
		RunnerID     string `json:"runner_id"`
		IncludeChats *bool  `json:"include_chats"`
	}
	if err := bindJSON(c, &p); err != nil || strings.TrimSpace(p.RawJSON) == "" {
		abortHTTPError(c, badRequestErr("raw_json is required"))
		return
	}
	pkg, err := bot.ParseBotSpecPackage([]byte(p.RawJSON))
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

func (cp *Server) handlePendingList(c *gin.Context) {
	ctx, caller := requestContext(c)
	items := []api.PendingActionItem{}
	botBySession := make(map[string]bot.Bot)
	if st := cp.Bots; st != nil {
		if bots, err := st.ListBots(ctx, caller); err == nil {
			for _, b := range bots {
				botBySession[b.SessionID] = b
			}
		}
	}
	if cp.Agent != nil {
		acts, err := cp.Agent.Store().PendingActionsForUser(ctx, caller.UserID)
		if err != nil {
			abortDomainError(c, err)
			return
		}
		for _, a := range acts {
			item := api.PendingActionItem{PendingActionView: a.View()}
			if b, ok := botBySession[a.SessionID]; ok {
				item.BotID, item.BotName, item.BotAvatar = b.BotID, b.Name, b.Avatar
			}
			items = append(items, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}
