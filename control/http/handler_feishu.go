package controlhttp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/http/response"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleFeishuStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		c.JSON(http.StatusOK, channel.FeishuConfig{})
		return
	}
	cfg, err := fb.GetConfig(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, cfg)
}

func (cp *Server) handleFeishuConfigure(c *gin.Context) {
	ctx, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		abortHTTPError(c, internalErr("feishu bridge unavailable"))
		return
	}
	var in channel.SaveFeishuConfigInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cfg, err := fb.SaveConfig(ctx, caller, in)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	if cfg.AppID != "" && cfg.HasSecret {
		cp.AutoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuConnect, "")
	}
	c.JSON(http.StatusOK, cfg)
}

func (cp *Server) handleFeishuBindCode(c *gin.Context) {
	_, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		abortHTTPError(c, internalErr("feishu bridge unavailable"))
		return
	}
	code := fb.GenerateBindCode(caller)
	c.JSON(http.StatusOK, gin.H{
		"code":        code,
		"instruction": fmt.Sprintf("请在飞书私聊机器人发送：绑定 %s（10 分钟内有效）", code),
	})
}

func (cp *Server) handleFeishuSetAway(c *gin.Context) {
	ctx, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		abortHTTPError(c, internalErr("feishu bridge unavailable"))
		return
	}
	var p struct {
		Away bool `json:"away"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if err := fb.SetAway(ctx, caller, p.Away); err != nil {
		abortDomainError(c, err)
		return
	}
	cfg, _ := fb.GetConfig(ctx, caller)
	c.JSON(http.StatusOK, cfg)
}

func (cp *Server) handleFeishuPushPolicy(c *gin.Context) {
	ctx, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		abortHTTPError(c, internalErr("feishu bridge unavailable"))
		return
	}
	var p struct {
		PushEnabled  *bool `json:"push_enabled"`
		PushDelaySec *int  `json:"push_delay_sec"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cfg, err := fb.SavePushPolicy(ctx, caller, p.PushEnabled, p.PushDelaySec)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, cfg)
}

func (cp *Server) handleFeishuScanStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		abortHTTPError(c, internalErr("feishu bridge unavailable"))
		return
	}
	st, err := fb.StartQRScan(ctx, caller)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, st)
}

func (cp *Server) handleFeishuScanStatus(c *gin.Context) {
	_, caller := requestContext(c)
	fb := cp.Feishu
	if fb == nil {
		c.JSON(http.StatusOK, gin.H{"status": "none"})
		return
	}
	c.JSON(http.StatusOK, fb.GetQRScanStatus(caller))
}

func (cp *Server) serveFeishuEvents(c *gin.Context) {
	r := c.Request
	if r.Method != http.MethodPost {
		response.AbortPlainError(c, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fb := cp.Feishu
	if fb == nil {
		response.AbortPlainError(c, http.StatusServiceUnavailable, "feishu unavailable")
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		response.AbortPlainError(c, http.StatusBadRequest, "bad body")
		return
	}

	var envelope struct {
		Type      string `json:"type"`
		Token     string `json:"token"`
		Challenge string `json:"challenge"`
		Header    struct {
			EventID   string `json:"event_id"`
			EventType string `json:"event_type"`
			AppID     string `json:"app_id"`
			Token     string `json:"token"`
		} `json:"header"`
		Event struct {
			Sender struct {
				SenderID struct {
					OpenID string `json:"open_id"`
				} `json:"sender_id"`
			} `json:"sender"`
			Message struct {
				ChatType    string `json:"chat_type"`
				MessageType string `json:"message_type"`
				Content     string `json:"content"`
			} `json:"message"`
		} `json:"event"`
	}
	if err := json.Unmarshal(rawBody, &envelope); err != nil {
		response.AbortPlainError(c, http.StatusBadRequest, "invalid json")
		return
	}
	incomingTok := envelope.Header.Token
	if incomingTok == "" {
		incomingTok = envelope.Token
	}
	if !fb.VerifyWebhookToken(r.Context(), nil, envelope.Header.AppID, incomingTok) {
		response.AbortPlainError(c, http.StatusForbidden, "invalid feishu verification token")
		return
	}

	if envelope.Type == "url_verification" || envelope.Challenge != "" {
		c.JSON(http.StatusOK, gin.H{"challenge": envelope.Challenge})
		return
	}

	if envelope.Header.EventType != "im.message.receive_v1" {
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}
	openID := strings.TrimSpace(envelope.Event.Sender.SenderID.OpenID)
	var contentObj struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal([]byte(envelope.Event.Message.Content), &contentObj)
	text := strings.TrimSpace(contentObj.Text)
	if text == "" || openID == "" {
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}

	if after, ok := strings.CutPrefix(text, "绑定"); ok {
		if !fb.MarkEventSeen(r.Context(), envelope.Header.EventID) {
			c.JSON(http.StatusOK, gin.H{"ok": true, "deduped": true})
			return
		}
		code := strings.TrimSpace(after)
		if prin, bound := fb.RedeemBindCode(r.Context(), code, openID); bound {
			cp.AutoResolvePendingToolGate(r.Context(), prin, office.ToolRequestFeishuPair, "")
			_ = fb.SendPrivateText(r.Context(), prin, "VBot", "飞书私聊已成功绑定！现在你可以直接在这里给首席助理下达指令或处理待办审批。")
			c.JSON(http.StatusOK, gin.H{"ok": true, "bound": true})
			return
		}
	}

	caller, ok := fb.LookupPrincipalByOpenID(r.Context(), envelope.Header.AppID, openID)
	if !ok {
		c.JSON(http.StatusOK, gin.H{"ok": true, "ignored": "unbound_sender"})
		return
	}
	if !fb.VerifyWebhookToken(r.Context(), &caller, envelope.Header.AppID, incomingTok) {
		response.AbortPlainError(c, http.StatusForbidden, "invalid feishu verification token")
		return
	}
	if !fb.MarkEventSeen(r.Context(), envelope.Header.EventID) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "deduped": true})
		return
	}
	bots := cp.Bots
	if bots == nil || cp.Agent == nil {
		c.JSON(http.StatusOK, gin.H{"ok": false})
		return
	}
	list, _ := bots.ListBots(r.Context(), caller)
	var chief *bot.Bot
	for i := range list {
		if list[i].IsPrimary {
			chief = &list[i]
			break
		}
	}
	if chief == nil && len(list) > 0 {
		chief = &list[0]
	}
	if chief == nil {
		cp.EnsureHubSyncedOnce(r.Context())
		bootIn := bot.CreateBotInput{
			TemplateID: "chief-assistant",
			IsPrimary:  true,
		}
		if _, ok := bots.ResolveTemplate(r.Context(), "chief-assistant"); !ok {
			bootIn.TemplateID = ""
			bootIn.Name = "首席助理"
			bootIn.Avatar = "👑"
			bootIn.Role = "chief"
		}
		if seeded, serr := cp.CreateBotWithPrimarySession(r.Context(), caller, bootIn); serr == nil {
			chief = &seeded
		}
	}
	routedID := ""
	if chief != nil {
		routedID = chief.BotID
		_, _ = cp.DeliverFromUser(r.Context(), caller, chief.SessionID, "【来自用户飞书私聊】\n"+text, nil, "")
	}
	c.JSON(http.StatusOK, gin.H{"ok": chief != nil, "routed_bot": routedID})
}

func (cp *Server) serveFeishuCardAction(c *gin.Context) {
	r := c.Request
	if r.Method != http.MethodPost {
		response.AbortPlainError(c, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fb := cp.Feishu
	if fb == nil {
		response.AbortPlainError(c, http.StatusServiceUnavailable, "feishu unavailable")
		return
	}
	type cardAction struct {
		Value struct {
			ApprovalID string `json:"approval_id"`
			QuestionID string `json:"question_id"`
			SessionID  string `json:"session_id"`
			Decision   string `json:"decision"`
		} `json:"value"`
		FormValue map[string]any `json:"form_value"`
	}
	var payload struct {
		Challenge string `json:"challenge"`
		Token     string `json:"token"`
		Header    struct {
			Token string `json:"token"`
		} `json:"header"`
		Action cardAction `json:"action"`
		Event  struct {
			Action *cardAction `json:"action"`
		} `json:"event"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&payload); err != nil {
		response.AbortPlainError(c, http.StatusBadRequest, "invalid json")
		return
	}
	if payload.Challenge != "" {
		c.JSON(http.StatusOK, gin.H{"challenge": payload.Challenge})
		return
	}
	act := payload.Action
	if payload.Event.Action != nil {
		act = *payload.Event.Action
	}
	val := act.Value
	gateID := strings.TrimSpace(val.ApprovalID)
	if gateID == "" {
		gateID = strings.TrimSpace(val.QuestionID)
	}
	cardRec, hasCard := fb.GetCardRecord(r.Context(), gateID)
	if !hasCard || (val.SessionID != "" && cardRec.SessionID != val.SessionID) {
		response.AbortPlainError(c, http.StatusForbidden, "unknown or unauthorized feishu approval card")
		return
	}
	cardOwner := tenant.Principal{OrgID: cardRec.OrgID, UserID: cardRec.UserID}
	incomingTok := payload.Header.Token
	if incomingTok == "" {
		incomingTok = payload.Token
	}
	if !fb.VerifyWebhookToken(r.Context(), &cardOwner, "", incomingTok) {
		response.AbortPlainError(c, http.StatusForbidden, "invalid feishu verification token")
		return
	}
	reqCtx := tenant.WithPrincipal(r.Context(), cardOwner)
	val.SessionID = cardRec.SessionID
	if val.QuestionID != "" && cp.Agent != nil {
		a, herr := cp.ownedAction(reqCtx, cardOwner, val.QuestionID, api.ActionQuestion)
		if herr != nil {
			c.JSON(http.StatusOK, gin.H{"toast": gin.H{"type": "warning", "content": "无效的提问卡片参数"}})
			return
		}
		answers, err := channel.ParseQuestionForm(agent.QuestionsOf(a), act.FormValue)
		if err != nil {
			c.JSON(http.StatusOK, gin.H{"toast": gin.H{"type": "warning", "content": err.Error()}})
			return
		}
		if herr := cp.respondAction(reqCtx, val.QuestionID, agent.Decision{
			Allow: true, Answers: answers, Via: api.ViaFeishu,
		}); herr != nil {
			c.JSON(http.StatusOK, gin.H{
				"toast": gin.H{"type": "info", "content": "该问题已在桌面端或其他入口回答完毕"},
			})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"toast": gin.H{"type": "success", "content": "已在飞书提交回答，AI 同事继续执行"},
		})
		return
	}
	if val.ApprovalID == "" || cp.Agent == nil {
		c.JSON(http.StatusOK, gin.H{"toast": gin.H{"type": "warning", "content": "无效的审批卡片参数"}})
		return
	}
	if _, herr := cp.ownedAction(reqCtx, cardOwner, val.ApprovalID, api.ActionApproval); herr != nil {
		c.JSON(http.StatusOK, gin.H{"toast": gin.H{"type": "warning", "content": "无效的审批卡片参数"}})
		return
	}
	if herr := cp.respondAction(reqCtx, val.ApprovalID, agent.Decision{
		Allow: val.Decision != "deny", Via: api.ViaFeishu,
	}); herr != nil {
		c.JSON(http.StatusOK, gin.H{
			"toast": gin.H{"type": "info", "content": "该事项已在桌面端或其他入口处理完毕"},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"toast": gin.H{"type": "success", "content": "已在飞书完成审批，AI 同事继续执行"},
	})
}
