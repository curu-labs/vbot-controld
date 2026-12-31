package controlhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/gin-gonic/gin"
)

func (cp *Server) handleChannelsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		c.JSON(http.StatusOK, gin.H{"channels": []any{}})
		return
	}
	adapters, err := gw.ListAdapters(ctx, false)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	bindings, _ := gw.ListUserBindings(ctx, caller)
	byChannel := make(map[string]channel.UserBinding, len(bindings))
	for _, b := range bindings {
		byChannel[b.ChannelID] = b
	}
	items := make([]map[string]any, 0, len(adapters))
	for i := range adapters {
		ad := adapters[i]
		b, ok := byChannel[ad.ChannelID]
		if !ok {
			b, _ = gw.GetBinding(ctx, caller, ad.ChannelID)
		}
		items = append(items, b.StatusView(&ad))
	}
	c.JSON(http.StatusOK, gin.H{"channels": items})
}

func (cp *Server) handleChannelStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if ch == "" {
		abortHTTPError(c, badRequestErr("missing channel"))
		return
	}
	b, err := gw.GetBinding(ctx, caller, ch)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	var adPtr *channel.Adapter
	if ad, aerr := gw.GetAdapter(ctx, ch); aerr == nil {
		adPtr = &ad
	}
	c.JSON(http.StatusOK, b.StatusView(adPtr))
}

func (cp *Server) handleChannelConfigure(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if ch == "" {
		abortHTTPError(c, badRequestErr("missing channel"))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		abortHTTPError(c, badRequestErr("invalid channel configuration payload"))
		return
	}
	if !json.Valid(raw) {
		abortHTTPError(c, badRequestErr("configuration payload must be valid JSON"))
		return
	}
	saved, err := gw.ConfigureUser(ctx, caller, ch, raw)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			abortHTTPError(c, badRequestErr(fmt.Sprintf("通道「%s」适配器尚未在管理后台配置或未启用", ch)))
			return
		}
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	var adPtr *channel.Adapter
	if ad, aerr := gw.GetAdapter(ctx, ch); aerr == nil {
		adPtr = &ad
	}
	c.JSON(http.StatusOK, saved.StatusView(adPtr))
}

func (cp *Server) handleChannelBindCode(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if ch == "" {
		abortHTTPError(c, badRequestErr("missing channel"))
		return
	}
	code := gw.GenerateBindCode(ctx, caller, ch)
	label := ch
	if ad, aerr := gw.GetAdapter(ctx, ch); aerr == nil && strings.TrimSpace(ad.Title) != "" {
		label = ad.Title
	}
	c.JSON(http.StatusOK, gin.H{
		"channel_id":     ch,
		"code":           code,
		"instruction":    fmt.Sprintf("在「%s」机器人私聊发送：绑定 %s", label, code),
		"expires_in_sec": 600,
	})
}

func (cp *Server) handleChannelSetAway(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	var p struct {
		Away bool `json:"away"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := gw.SetAway(ctx, caller, ch, p.Away)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	var adPtr *channel.Adapter
	if ad, aerr := gw.GetAdapter(ctx, ch); aerr == nil {
		adPtr = &ad
	}
	c.JSON(http.StatusOK, saved.StatusView(adPtr))
}

func (cp *Server) handleChannelPushPolicy(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	var p struct {
		PushEnabled  *bool `json:"push_enabled"`
		PushDelaySec *int  `json:"push_delay_sec"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := gw.SetPushPolicy(ctx, caller, ch, p.PushEnabled, p.PushDelaySec)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	var adPtr *channel.Adapter
	if ad, aerr := gw.GetAdapter(ctx, ch); aerr == nil {
		adPtr = &ad
	}
	c.JSON(http.StatusOK, saved.StatusView(adPtr))
}

func flattenOnboardingResponse(resp channel.AdapterOnboardingResponse) map[string]any {
	out := make(map[string]any, len(resp.Meta)+8)
	for k, v := range resp.Meta {
		out[k] = v
	}
	if resp.FlowID != "" {
		out["flow_id"] = resp.FlowID
	}
	out["status"] = resp.Status
	if resp.QRURL != "" {
		out["qr_url"] = resp.QRURL
	}
	if resp.InstallID != "" {
		out["install_id"] = resp.InstallID
	}
	if resp.ExternalUserID != "" {
		out["external_user_id"] = resp.ExternalUserID
		if _, exists := out["bound_open_id"]; !exists {
			out["bound_open_id"] = resp.ExternalUserID
		}
	}
	if resp.Error != "" {
		out["error"] = resp.Error
	}
	if resp.ExpiresAtMs > 0 {
		out["expires_at_ms"] = resp.ExpiresAtMs
	}
	return out
}

func (cp *Server) handleChannelOnboardingStart(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	resp, err := gw.StartOnboarding(ctx, caller, ch)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, flattenOnboardingResponse(resp))
}

func (cp *Server) handleChannelOnboardingStatus(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	flowID := strings.TrimSpace(c.Param("flowID"))
	resp, err := gw.GetOnboardingStatus(ctx, caller, ch, flowID)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, flattenOnboardingResponse(resp))
}

// --- Channel Gateway Inbound (Adapter -> controld, HMAC-SHA256 authenticated) ---

func (cp *Server) verifyChannelGatewayRequest(c *gin.Context) (channel.Adapter, []byte, bool) {
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return channel.Adapter{}, nil, false
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 2<<20))
	if err != nil {
		abortHTTPError(c, badRequestErr("failed to read request body"))
		return channel.Adapter{}, nil, false
	}
	ad, err := gw.VerifyInboundRequest(c.Request.Context(), ch, c.Request, body)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			abortHTTPError(c, notFoundErr("channel adapter unavailable"))
			return channel.Adapter{}, nil, false
		}
		abortHTTPError(c, unauthorizedErr("invalid channel gateway signature"))
		return channel.Adapter{}, nil, false
	}
	return ad, body, true
}

func (cp *Server) handleChannelGatewayInboundMessage(c *gin.Context) {
	ad, body, ok := cp.verifyChannelGatewayRequest(c)
	if !ok {
		return
	}
	var req channel.InboundMessageRequest
	if err := json.Unmarshal(body, &req); err != nil {
		abortHTTPError(c, badRequestErr("invalid inbound message payload"))
		return
	}
	if strings.TrimSpace(req.ExternalEventID) == "" {
		abortHTTPError(c, badRequestErr("external_event_id is required"))
		return
	}
	if strings.TrimSpace(req.ExternalUserID) == "" || strings.TrimSpace(req.Text) == "" {
		abortHTTPError(c, badRequestErr("external_user_id and text are required"))
		return
	}

	ctx := c.Request.Context()
	gw := cp.Channels
	alreadyDelivered, err := gw.BeginInboundEvent(ctx, ad.ChannelID, req.InstallID, req.ExternalEventID)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if alreadyDelivered {
		c.JSON(http.StatusOK, gin.H{"ok": true, "duplicate": true})
		return
	}

	binding, bound := gw.FindBindingByExternalUser(ctx, ad.ChannelID, req.InstallID, req.ExternalUserID)
	if !bound {
		c.JSON(http.StatusOK, gin.H{
			"ok":      false,
			"unbound": true,
			"reply":   "当前账号尚未绑定 VBot，请先在桌面端生成配对码并发送「绑定 <配对码>」。",
		})
		return
	}

	caller := auth.Principal{UserID: binding.UserID}
	bots := cp.Bots
	if bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	list, err := bots.ListBots(ctx, caller)
	if err != nil || len(list) == 0 {
		abortHTTPError(c, internalErr("no bot available for user"))
		return
	}
	targetSession := ""
	for _, b := range list {
		if b.Role == ad.ChannelID || b.Role == "channel" {
			targetSession = b.SessionID
			break
		}
	}
	if targetSession == "" {
		for _, b := range list {
			if b.IsPrimary {
				targetSession = b.SessionID
				break
			}
		}
	}
	if targetSession == "" {
		targetSession = list[0].SessionID
	}

	inst := strings.TrimSpace(req.InstallID)
	if inst == "" {
		inst = "default"
	}
	dedupeKey := fmt.Sprintf("ch:%s:%s:%s", ad.ChannelID, inst, strings.TrimSpace(req.ExternalEventID))
	label := ad.Title
	if strings.TrimSpace(label) == "" {
		label = ad.ChannelID
	}
	prompt := fmt.Sprintf("【来自用户%s私聊】%s", label, strings.TrimSpace(req.Text))
	if _, err := cp.DeliverFromUser(ctx, caller, targetSession, prompt, nil, dedupeKey); err != nil {
		// Delivery failed transiently: do NOT mark event delivered so the adapter may safely retry.
		abortHTTPError(c, internalErr("deliver inbound channel message failed: "+err.Error()))
		return
	}
	if err := gw.MarkInboundEventDelivered(ctx, ad.ChannelID, inst, req.ExternalEventID, binding.UserID, targetSession); err != nil {
		abortHTTPError(c, internalErr("commit inbound event failed: "+err.Error()))
		return
	}
	gw.RecordInboundActivity(ctx, binding.UserID, ad.ChannelID)
	c.JSON(http.StatusOK, gin.H{"ok": true, "user_id": binding.UserID, "session_id": targetSession})
}

func (cp *Server) handleChannelGatewayInboundRedeemBindCode(c *gin.Context) {
	ad, body, ok := cp.verifyChannelGatewayRequest(c)
	if !ok {
		return
	}
	var req channel.InboundRedeemBindCodeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		abortHTTPError(c, badRequestErr("invalid redeem payload"))
		return
	}
	prin, redeemed := cp.Channels.RedeemBindCode(c.Request.Context(), ad.ChannelID, req.Code, req.InstallID, req.ExternalUserID)
	if !redeemed {
		c.JSON(http.StatusOK, gin.H{
			"ok":    false,
			"reply": "配对码无效或已过期，请在 VBot 重新生成后重试。",
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"user_id": prin.UserID,
		"reply":   "绑定成功！现在你可以直接在这里发消息给你的 AI 同事，离开电脑时待办审批也会自动推送到这里。",
	})
}

func (cp *Server) handleChannelGatewayInboundApproval(c *gin.Context) {
	ad, body, ok := cp.verifyChannelGatewayRequest(c)
	if !ok {
		return
	}
	var req channel.InboundApprovalRequest
	if err := json.Unmarshal(body, &req); err != nil {
		abortHTTPError(c, badRequestErr("invalid inbound approval payload"))
		return
	}
	if strings.TrimSpace(req.ActionID) == "" || strings.TrimSpace(req.ExternalUserID) == "" {
		abortHTTPError(c, badRequestErr("action_id and external_user_id are required"))
		return
	}
	// Strict decision whitelist: unknown or empty strings fail closed!
	canonical, allow, valid := channel.ParseApprovalDecision(req.Decision)
	if !valid {
		abortHTTPError(c, badRequestErr(fmt.Sprintf("unsupported approval decision %q (expected allow_once, allow, or deny)", req.Decision)))
		return
	}
	ctx := c.Request.Context()
	binding, bound := cp.Channels.FindBindingByExternalUser(ctx, ad.ChannelID, req.InstallID, req.ExternalUserID)
	if !bound {
		abortHTTPError(c, forbiddenErr("external user is not bound"))
		return
	}
	act, err := cp.Agent.Store().GetAction(ctx, req.ActionID)
	if err != nil {
		abortHTTPError(c, notFoundErr("action not found"))
		return
	}
	sess, err := cp.Agent.Store().GetSession(ctx, act.SessionID)
	if err != nil || sess.UserID != binding.UserID {
		abortHTTPError(c, forbiddenErr("action does not belong to bound user"))
		return
	}
	if act.Kind != agent.ActionApproval {
		abortHTTPError(c, badRequestErr("only approval actions can be decided via approval endpoint"))
		return
	}
	_, err = cp.Agent.RespondAction(ctx, act.ActionID, agent.Decision{
		Via:      ad.ChannelID,
		Allow:    allow,
		Decision: canonical,
		Feedback: req.Feedback,
	})
	if errors.Is(err, agent.ErrActionDecided) {
		c.JSON(http.StatusOK, gin.H{"ok": false, "already_handled": true, "message": "该待办已在其他端处理完毕"})
		return
	}
	if err != nil {
		abortDomainError(c, err)
		return
	}
	status := "approved"
	if !allow {
		status = "denied"
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "action_id": act.ActionID, "status": status})
}

func (cp *Server) handleChannelGatewayInboundQuestion(c *gin.Context) {
	ad, body, ok := cp.verifyChannelGatewayRequest(c)
	if !ok {
		return
	}
	var req channel.InboundQuestionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		abortHTTPError(c, badRequestErr("invalid inbound question payload"))
		return
	}
	if strings.TrimSpace(req.ActionID) == "" || strings.TrimSpace(req.ExternalUserID) == "" {
		abortHTTPError(c, badRequestErr("action_id and external_user_id are required"))
		return
	}
	ctx := c.Request.Context()
	binding, bound := cp.Channels.FindBindingByExternalUser(ctx, ad.ChannelID, req.InstallID, req.ExternalUserID)
	if !bound {
		abortHTTPError(c, forbiddenErr("external user is not bound"))
		return
	}
	act, err := cp.Agent.Store().GetAction(ctx, req.ActionID)
	if err != nil {
		abortHTTPError(c, notFoundErr("action not found"))
		return
	}
	sess, err := cp.Agent.Store().GetSession(ctx, act.SessionID)
	if err != nil || sess.UserID != binding.UserID {
		abortHTTPError(c, forbiddenErr("action does not belong to bound user"))
		return
	}
	if act.Kind != agent.ActionQuestion {
		abortHTTPError(c, badRequestErr("action is not a question"))
		return
	}
	if err := agent.CheckAnswers(agent.QuestionsOf(act), req.Answers); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	_, err = cp.Agent.RespondAction(ctx, act.ActionID, agent.Decision{
		Via:      ad.ChannelID,
		Allow:    true,
		Answers:  req.Answers,
		Feedback: req.Feedback,
	})
	if errors.Is(err, agent.ErrActionDecided) {
		c.JSON(http.StatusOK, gin.H{"ok": false, "already_handled": true, "message": "该提问已在其他端处理完毕"})
		return
	}
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "action_id": act.ActionID, "status": "answered"})
}

func (cp *Server) handleChannelGatewayInboundOnboardingConnected(c *gin.Context) {
	ad, body, ok := cp.verifyChannelGatewayRequest(c)
	if !ok {
		return
	}
	var req channel.InboundOnboardingConnectedRequest
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.UserID) == "" {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	saved, err := cp.Channels.SaveBindingFromAdapter(
		c.Request.Context(),
		auth.Principal{UserID: strings.TrimSpace(req.UserID)},
		ad.ChannelID,
		req.Configured,
		req.InstallID,
		req.ExternalUserID,
		req.Meta,
	)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "binding": saved})
}

// --- Transparent Webhook Proxy to External Channel Adapter ---

func (cp *Server) serveChannelWebhookProxy(c *gin.Context, channelID, subpath string) {
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, notFoundErr("channel gateway unavailable"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 2<<20))
	if err != nil {
		abortHTTPError(c, badRequestErr("failed to read webhook body"))
		return
	}
	status, hdr, respBody, err := gw.ProxyWebhook(c.Request.Context(), channelID, subpath, c.Request, body)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			abortHTTPError(c, notFoundErr("channel adapter not configured"))
			return
		}
		abortHTTPError(c, internalErr("channel webhook proxy failed: "+err.Error()))
		return
	}
	ct := hdr.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	c.Data(status, ct, respBody)
}

func (cp *Server) handleChannelWebhookRoute(c *gin.Context) {
	cp.serveChannelWebhookProxy(c, c.Param("channel"), c.Param("subpath"))
}

// --- Admin Channel Adapter CRUD ---

func (cp *Server) handleAdminChannelsList(c *gin.Context) {
	ctx, _ := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		c.JSON(http.StatusOK, gin.H{"channels": []channel.Adapter{}})
		return
	}
	list, err := gw.ListAdapters(ctx, true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"channels": list})
}

func (cp *Server) handleAdminChannelsSave(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	var in channel.SaveAdapterInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := gw.SaveAdapterAdmin(ctx, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.save", "channel_adapter", saved.ChannelID, map[string]any{
		"title":        saved.Title,
		"endpoint_url": saved.EndpointURL,
		"enabled":      saved.Enabled,
	})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminChannelsToggle(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.TrimSpace(c.Param("channel"))
	var p struct {
		Enabled bool `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	saved, err := gw.ToggleAdapterAdmin(ctx, ch, p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.toggle", "channel_adapter", saved.ChannelID, map[string]any{"enabled": saved.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminChannelsDelete(c *gin.Context) {
	ctx, caller := requestContext(c)
	gw := cp.Channels
	if gw == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return
	}
	ch := strings.TrimSpace(c.Param("channel"))
	if err := gw.DeleteAdapterAdmin(ctx, ch); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.delete", "channel_adapter", ch, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
