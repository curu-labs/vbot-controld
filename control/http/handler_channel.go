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

func (cp *Server) requireChannelGateway(c *gin.Context) (*channel.Gateway, bool) {
	if cp.Channels == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return nil, false
	}
	return cp.Channels, true
}

func (cp *Server) requireChannelParam(c *gin.Context) (*channel.Gateway, string, bool) {
	gw, ok := cp.requireChannelGateway(c)
	if !ok {
		return nil, "", false
	}
	ch := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if ch == "" {
		abortHTTPError(c, badRequestErr("missing channel"))
		return nil, "", false
	}
	return gw, ch, true
}

func writeChannelStatus(c *gin.Context, gw *channel.Gateway, b channel.UserBinding) {
	var adPtr *channel.Adapter
	if ad, err := gw.GetAdapter(c.Request.Context(), b.ChannelID); err == nil {
		adPtr = &ad
	}
	c.JSON(http.StatusOK, b.StatusView(adPtr))
}

func (cp *Server) handleChannelsList(c *gin.Context) {
	ctx, caller := requestContext(c)
	if cp.Channels == nil {
		c.JSON(http.StatusOK, gin.H{"channels": []any{}})
		return
	}
	adapters, err := cp.Channels.ListAdapters(ctx, false)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	bindings, _ := cp.Channels.ListUserBindings(ctx, caller)
	byChannel := make(map[string]channel.UserBinding, len(bindings))
	for _, b := range bindings {
		byChannel[b.ChannelID] = b
	}
	items := make([]map[string]any, 0, len(adapters))
	for i := range adapters {
		ad := adapters[i]
		b, ok := byChannel[ad.ChannelID]
		if !ok {
			b, _ = cp.Channels.GetBinding(ctx, caller, ad.ChannelID)
		}
		items = append(items, b.StatusView(&ad))
	}
	c.JSON(http.StatusOK, gin.H{"channels": items})
}

func (cp *Server) handleChannelStatus(c *gin.Context) {
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	b, err := gw.GetBinding(ctx, caller, ch)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	writeChannelStatus(c, gw, b)
}

func (cp *Server) handleChannelConfigure(c *gin.Context) {
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 || !json.Valid(raw) {
		abortHTTPError(c, badRequestErr("configuration payload must be valid JSON"))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := gw.ConfigureUser(ctx, caller, ch, raw)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			abortHTTPError(c, badRequestErr(fmt.Sprintf("通道「%s」适配器尚未在管理后台配置或未启用", ch)))
			return
		}
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	writeChannelStatus(c, gw, saved)
}

func (cp *Server) handleChannelBindCode(c *gin.Context) {
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	code := gw.GenerateBindCode(ctx, caller, ch)
	label := ch
	if ad, err := gw.GetAdapter(ctx, ch); err == nil && strings.TrimSpace(ad.Title) != "" {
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
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	var p struct {
		Away bool `json:"away"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := gw.SetAway(ctx, caller, ch, p.Away)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	writeChannelStatus(c, gw, saved)
}

func (cp *Server) handleChannelPushPolicy(c *gin.Context) {
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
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
	ctx, caller := requestContext(c)
	saved, err := gw.SetPushPolicy(ctx, caller, ch, p.PushEnabled, p.PushDelaySec)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	writeChannelStatus(c, gw, saved)
}

func flattenOnboardingResponse(resp channel.AdapterOnboardingResponse) map[string]any {
	out := make(map[string]any, len(resp.Meta)+7)
	for k, v := range resp.Meta {
		out[k] = v
	}
	out["status"] = resp.Status
	if resp.FlowID != "" {
		out["flow_id"] = resp.FlowID
	}
	if resp.QRURL != "" {
		out["qr_url"] = resp.QRURL
	}
	if resp.InstallID != "" {
		out["install_id"] = resp.InstallID
	}
	if resp.ExternalUserID != "" {
		out["external_user_id"] = resp.ExternalUserID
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
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	resp, err := gw.StartOnboarding(ctx, caller, ch)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, flattenOnboardingResponse(resp))
}

func (cp *Server) handleChannelOnboardingStatus(c *gin.Context) {
	gw, ch, ok := cp.requireChannelParam(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	resp, err := gw.GetOnboardingStatus(ctx, caller, ch, strings.TrimSpace(c.Param("flowID")))
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	c.JSON(http.StatusOK, flattenOnboardingResponse(resp))
}

// --- Internal S2S Channel Gateway Inbound (HMAC-SHA256 authenticated) ---

func (cp *Server) verifyChannelGatewayRequest(c *gin.Context, dst any) (channel.Adapter, bool) {
	gw, ok := cp.requireChannelGateway(c)
	if !ok {
		return channel.Adapter{}, false
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 2<<20))
	if err != nil {
		abortHTTPError(c, badRequestErr("failed to read request body"))
		return channel.Adapter{}, false
	}
	ad, err := gw.VerifyInboundRequest(c.Request.Context(), c.Param("channel"), c.Request, body)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			abortHTTPError(c, notFoundErr("channel adapter unavailable"))
		} else {
			abortHTTPError(c, unauthorizedErr("invalid channel gateway signature"))
		}
		return channel.Adapter{}, false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		abortHTTPError(c, badRequestErr("invalid inbound gateway payload"))
		return channel.Adapter{}, false
	}
	return ad, true
}

func (cp *Server) loadInboundOwnedAction(c *gin.Context, ad channel.Adapter, installID, extUserID, actionID, wantKind string) (agent.Action, bool) {
	if strings.TrimSpace(actionID) == "" || strings.TrimSpace(extUserID) == "" {
		abortHTTPError(c, badRequestErr("action_id and external_user_id are required"))
		return agent.Action{}, false
	}
	ctx := c.Request.Context()
	binding, bound := cp.Channels.FindBindingByExternalUser(ctx, ad.ChannelID, installID, extUserID)
	if !bound {
		abortHTTPError(c, forbiddenErr("external user is not bound"))
		return agent.Action{}, false
	}
	act, err := cp.Agent.Store().GetAction(ctx, actionID)
	if err != nil {
		abortHTTPError(c, notFoundErr("action not found"))
		return agent.Action{}, false
	}
	if sess, err := cp.Agent.Store().GetSession(ctx, act.SessionID); err != nil || sess.UserID != binding.UserID {
		abortHTTPError(c, forbiddenErr("action does not belong to bound user"))
		return agent.Action{}, false
	}
	if act.Kind != wantKind {
		abortHTTPError(c, badRequestErr("action kind mismatch"))
		return agent.Action{}, false
	}
	return act, true
}

func (cp *Server) handleChannelGatewayInboundMessage(c *gin.Context) {
	var req channel.InboundMessageRequest
	ad, ok := cp.verifyChannelGatewayRequest(c, &req)
	if !ok {
		return
	}
	if strings.TrimSpace(req.ExternalEventID) == "" || strings.TrimSpace(req.ExternalUserID) == "" || strings.TrimSpace(req.Text) == "" {
		abortHTTPError(c, badRequestErr("external_event_id, external_user_id, and text are required"))
		return
	}
	ctx := c.Request.Context()
	alreadyDelivered, err := cp.Channels.BeginInboundEvent(ctx, ad.ChannelID, req.InstallID, req.ExternalEventID)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	if alreadyDelivered {
		c.JSON(http.StatusOK, gin.H{"ok": true, "duplicate": true})
		return
	}
	binding, bound := cp.Channels.FindBindingByExternalUser(ctx, ad.ChannelID, req.InstallID, req.ExternalUserID)
	if !bound {
		c.JSON(http.StatusOK, gin.H{"ok": false, "unbound": true, "reply": "当前账号尚未绑定 VBot，请先在桌面端生成配对码并发送「绑定 <配对码>」。"})
		return
	}
	caller := auth.Principal{UserID: binding.UserID}
	if cp.Bots == nil {
		abortHTTPError(c, internalErr("bot store unavailable"))
		return
	}
	list, err := cp.Bots.ListBots(ctx, caller)
	if err != nil || len(list) == 0 {
		abortHTTPError(c, internalErr("no bot available for user"))
		return
	}
	targetSession := list[0].SessionID
	for _, b := range list {
		if b.IsPrimary {
			targetSession = b.SessionID
		}
		if b.Role == ad.ChannelID || b.Role == "channel" {
			targetSession = b.SessionID
			break
		}
	}
	inst := strings.TrimSpace(req.InstallID)
	if inst == "" {
		inst = "default"
	}
	label := strings.TrimSpace(ad.Title)
	if label == "" {
		label = ad.ChannelID
	}
	dedupeKey := fmt.Sprintf("ch:%s:%s:%s", ad.ChannelID, inst, strings.TrimSpace(req.ExternalEventID))
	prompt := fmt.Sprintf("【来自用户%s私聊】%s", label, strings.TrimSpace(req.Text))
	if _, err := cp.DeliverFromUser(ctx, caller, targetSession, prompt, nil, dedupeKey); err != nil {
		abortHTTPError(c, internalErr("deliver inbound channel message failed: "+err.Error()))
		return
	}
	if err := cp.Channels.MarkInboundEventDelivered(ctx, ad.ChannelID, inst, req.ExternalEventID, binding.UserID, targetSession); err != nil {
		abortHTTPError(c, internalErr("commit inbound event failed: "+err.Error()))
		return
	}
	cp.Channels.RecordInboundActivity(ctx, binding.UserID, ad.ChannelID)
	c.JSON(http.StatusOK, gin.H{"ok": true, "user_id": binding.UserID, "session_id": targetSession})
}

func (cp *Server) handleChannelGatewayInboundRedeemBindCode(c *gin.Context) {
	var req channel.InboundRedeemBindCodeRequest
	ad, ok := cp.verifyChannelGatewayRequest(c, &req)
	if !ok {
		return
	}
	prin, redeemed := cp.Channels.RedeemBindCode(c.Request.Context(), ad.ChannelID, req.Code, req.InstallID, req.ExternalUserID)
	if !redeemed {
		c.JSON(http.StatusOK, gin.H{"ok": false, "reply": "配对码无效或已过期，请在 VBot 重新生成后重试。"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "user_id": prin.UserID, "reply": "绑定成功！现在你可以直接在这里发消息给你的 AI 同事，离开电脑时待办审批也会自动推送到这里。"})
}

func (cp *Server) handleChannelGatewayInboundApproval(c *gin.Context) {
	var req channel.InboundApprovalRequest
	ad, ok := cp.verifyChannelGatewayRequest(c, &req)
	if !ok {
		return
	}
	canonical, allow, valid := channel.ParseApprovalDecision(req.Decision)
	if !valid {
		abortHTTPError(c, badRequestErr(fmt.Sprintf("unsupported approval decision %q (expected allow_once, allow, or deny)", req.Decision)))
		return
	}
	act, ok := cp.loadInboundOwnedAction(c, ad, req.InstallID, req.ExternalUserID, req.ActionID, agent.ActionApproval)
	if !ok {
		return
	}
	_, err := cp.Agent.RespondAction(c.Request.Context(), act.ActionID, agent.Decision{
		Via: ad.ChannelID, Allow: allow, Decision: canonical, Feedback: req.Feedback,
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
	var req channel.InboundQuestionRequest
	ad, ok := cp.verifyChannelGatewayRequest(c, &req)
	if !ok {
		return
	}
	act, ok := cp.loadInboundOwnedAction(c, ad, req.InstallID, req.ExternalUserID, req.ActionID, agent.ActionQuestion)
	if !ok {
		return
	}
	if err := agent.CheckAnswers(agent.QuestionsOf(act), req.Answers); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	_, err := cp.Agent.RespondAction(c.Request.Context(), act.ActionID, agent.Decision{
		Via: ad.ChannelID, Allow: true, Answers: req.Answers, Feedback: req.Feedback,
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
	var req channel.InboundOnboardingConnectedRequest
	ad, ok := cp.verifyChannelGatewayRequest(c, &req)
	if !ok {
		return
	}
	if strings.TrimSpace(req.UserID) == "" {
		abortHTTPError(c, badRequestErr("user_id is required"))
		return
	}
	saved, err := cp.Channels.SaveBindingFromAdapter(
		c.Request.Context(), auth.Principal{UserID: strings.TrimSpace(req.UserID)},
		ad.ChannelID, req.Configured, req.InstallID, req.ExternalUserID, req.Meta,
	)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "binding": saved})
}

// --- Admin Channel Adapter CRUD ---

func (cp *Server) handleAdminChannelsList(c *gin.Context) {
	if cp.Channels == nil {
		c.JSON(http.StatusOK, gin.H{"channels": []channel.Adapter{}})
		return
	}
	list, err := cp.Channels.ListAdapters(c.Request.Context(), true)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"channels": list})
}

func (cp *Server) handleAdminChannelsSave(c *gin.Context) {
	gw, ok := cp.requireChannelGateway(c)
	if !ok {
		return
	}
	var in channel.SaveAdapterInput
	if err := bindJSON(c, &in); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := gw.SaveAdapterAdmin(ctx, in)
	if err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.save", "channel_adapter", saved.ChannelID, map[string]any{
		"title": saved.Title, "endpoint_url": saved.EndpointURL, "enabled": saved.Enabled,
	})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminChannelsToggle(c *gin.Context) {
	gw, ok := cp.requireChannelGateway(c)
	if !ok {
		return
	}
	var p struct {
		Enabled bool `json:"enabled"`
	}
	if err := bindJSON(c, &p); err != nil {
		abortHTTPError(c, badRequestErr(err.Error()))
		return
	}
	ctx, caller := requestContext(c)
	saved, err := gw.ToggleAdapterAdmin(ctx, strings.TrimSpace(c.Param("channel")), p.Enabled)
	if err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.toggle", "channel_adapter", saved.ChannelID, map[string]any{"enabled": saved.Enabled})
	c.JSON(http.StatusOK, saved)
}

func (cp *Server) handleAdminChannelsDelete(c *gin.Context) {
	gw, ok := cp.requireChannelGateway(c)
	if !ok {
		return
	}
	ctx, caller := requestContext(c)
	ch := strings.TrimSpace(c.Param("channel"))
	if err := gw.DeleteAdapterAdmin(ctx, ch); err != nil {
		abortDomainError(c, err)
		return
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.delete", "channel_adapter", ch, nil)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}
