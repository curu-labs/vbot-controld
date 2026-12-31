package controlhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/danielgtaylor/huma/v2"
	"github.com/gin-gonic/gin"
)

// --- Huma Typed Request / Response Contracts for Channels ---

// ChannelStatusView is the user-facing status view for a messaging channel,
// preserving adapter-supplied metadata fields at the top level.
type ChannelStatusView struct {
	_              struct{}    `additionalProperties:"true"`
	ChannelID      string      `json:"channel_id"`
	AdapterReady   bool        `json:"adapter_ready"`
	Title          string      `json:"title,omitempty"`
	Description    string      `json:"description,omitempty"`
	Capabilities   []string    `json:"capabilities,omitempty"`
	Configured     bool        `json:"configured"`
	InstallID      string      `json:"install_id,omitempty"`
	ExternalUserID string      `json:"external_user_id"`
	Away           bool        `json:"away"`
	PushEnabled    bool        `json:"push_enabled"`
	PushDelaySec   int         `json:"push_delay_sec"`
	UpdatedAtMs    int64       `json:"updated_at_ms"`
	Meta           *JSONObject `json:"meta,omitempty"`
	extra          map[string]any
}

func (v ChannelStatusView) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(v.extra)+12)
	for k, val := range v.extra {
		out[k] = val
	}
	out["channel_id"] = v.ChannelID
	out["adapter_ready"] = v.AdapterReady
	if v.Title != "" {
		out["title"] = v.Title
	}
	if v.Description != "" {
		out["description"] = v.Description
	}
	if len(v.Capabilities) > 0 {
		out["capabilities"] = v.Capabilities
	}
	out["configured"] = v.Configured
	if v.InstallID != "" {
		out["install_id"] = v.InstallID
	}
	out["external_user_id"] = v.ExternalUserID
	out["away"] = v.Away
	out["push_enabled"] = v.PushEnabled
	out["push_delay_sec"] = v.PushDelaySec
	out["updated_at_ms"] = v.UpdatedAtMs
	if v.Meta != nil && len(v.Meta.data) > 0 {
		out["meta"] = v.Meta.data
	}
	return json.Marshal(out)
}

func channelStatusViewFrom(b channel.UserBinding, ad *channel.Adapter) ChannelStatusView {
	v := ChannelStatusView{
		ChannelID:      b.ChannelID,
		AdapterReady:   ad != nil && ad.Enabled && strings.TrimSpace(ad.EndpointURL) != "",
		Configured:     b.Configured,
		InstallID:      b.InstallID,
		ExternalUserID: b.ExternalUserID,
		Away:           b.Away,
		PushEnabled:    b.PushEnabled,
		PushDelaySec:   b.PushDelaySec,
		UpdatedAtMs:    b.UpdatedAtMs,
		extra:          b.Meta,
	}
	if ad != nil {
		v.Title = ad.Title
		v.Description = ad.Description
		v.Capabilities = ad.Capabilities
	}
	if len(b.Meta) > 0 {
		meta := newJSONObject(b.Meta)
		v.Meta = &meta
	}
	return v
}

// ChannelConfigInput is a pass-through JSON object forwarded to the external channel adapter.
type ChannelConfigInput struct {
	_ struct{} `additionalProperties:"true"`
}

// ChannelOnboardingStatus represents an adapter-driven channel onboarding flow status.
type ChannelOnboardingStatus struct {
	_              struct{} `additionalProperties:"true"`
	FlowID         string   `json:"flow_id,omitempty"`
	Status         string   `json:"status"`
	QRURL          string   `json:"qr_url,omitempty"`
	ExpiresAtMs    int64    `json:"expires_at_ms,omitempty"`
	InstallID      string   `json:"install_id,omitempty"`
	ExternalUserID string   `json:"external_user_id,omitempty"`
	Error          string   `json:"error,omitempty"`
	extra          map[string]any
}

func (s ChannelOnboardingStatus) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(s.extra)+7)
	for k, v := range s.extra {
		out[k] = v
	}
	out["status"] = s.Status
	if s.FlowID != "" {
		out["flow_id"] = s.FlowID
	}
	if s.QRURL != "" {
		out["qr_url"] = s.QRURL
	}
	if s.InstallID != "" {
		out["install_id"] = s.InstallID
	}
	if s.ExternalUserID != "" {
		out["external_user_id"] = s.ExternalUserID
	}
	if s.Error != "" {
		out["error"] = s.Error
	}
	if s.ExpiresAtMs > 0 {
		out["expires_at_ms"] = s.ExpiresAtMs
	}
	return json.Marshal(out)
}

func onboardingStatusFrom(resp channel.AdapterOnboardingResponse) ChannelOnboardingStatus {
	return ChannelOnboardingStatus{
		FlowID:         resp.FlowID,
		Status:         resp.Status,
		QRURL:          resp.QRURL,
		ExpiresAtMs:    resp.ExpiresAtMs,
		InstallID:      resp.InstallID,
		ExternalUserID: resp.ExternalUserID,
		Error:          resp.Error,
		extra:          resp.Meta,
	}
}

type ChannelListBody struct {
	Channels []ChannelStatusView `json:"channels"`
}

type listChannelsOutput struct {
	Body ChannelListBody
}

type channelPathInput struct {
	Channel string `path:"channel" doc:"消息通道标识"`
}

type channelStatusOutput struct {
	Body ChannelStatusView
}

type configureChannelInput struct {
	Channel string `path:"channel" doc:"消息通道标识"`
	RawBody []byte
	Body    ChannelConfigInput
}

type ChannelBindCodeBody struct {
	ChannelID    string `json:"channel_id"`
	Code         string `json:"code"`
	Instruction  string `json:"instruction"`
	ExpiresInSec int    `json:"expires_in_sec"`
}

type generateChannelBindCodeOutput struct {
	Body ChannelBindCodeBody
}

type ChannelAwayRequest struct {
	Away bool `json:"away"`
}

type setChannelAwayInput struct {
	Channel string `path:"channel" doc:"消息通道标识"`
	Body    ChannelAwayRequest
}

type ChannelPushPolicyRequest struct {
	PushEnabled  *bool `json:"push_enabled,omitempty"`
	PushDelaySec *int  `json:"push_delay_sec,omitempty"`
}

type setChannelPushPolicyInput struct {
	Channel string `path:"channel" doc:"消息通道标识"`
	Body    ChannelPushPolicyRequest
}

type channelOnboardingStatusInput struct {
	Channel string `path:"channel" doc:"消息通道标识"`
	FlowID  string `path:"flowID"`
}

type channelOnboardingOutput struct {
	Body ChannelOnboardingStatus
}

type AdminChannelListBody struct {
	Channels []channel.Adapter `json:"channels"`
}

type listAdminChannelsOutput struct {
	Body AdminChannelListBody
}

type saveAdminChannelInput struct {
	Body channel.SaveAdapterInput
}

type channelAdapterOutput struct {
	Body channel.Adapter
}

type toggleAdminChannelInput struct {
	Channel string `path:"channel"`
	Body    ToggleEnabledRequest
}

type adminChannelPathInput struct {
	Channel string `path:"channel"`
}

func (cp *Server) registerChannelHumaRoutes(authed, admin huma.API) {
	// User Channel Gateway routes (`/api/v1/channels*`)
	huma.Register(authed, huma.Operation{
		OperationID: "listChannels",
		Method:      http.MethodGet,
		Path:        "/channels",
		Summary:     "列出已启用的消息通道适配器与当前用户绑定状态",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelsList)

	huma.Register(authed, huma.Operation{
		OperationID: "getChannelStatus",
		Method:      http.MethodGet,
		Path:        "/channels/{channel}",
		Summary:     "查询指定消息通道的绑定与在线状态",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelStatus)

	huma.Register(authed, huma.Operation{
		OperationID: "configureChannel",
		Method:      http.MethodPut,
		Path:        "/channels/{channel}",
		Summary:     "配置指定消息通道的凭据与参数（透传外部通道适配器）",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelConfigure)

	huma.Register(authed, huma.Operation{
		OperationID: "generateChannelBindCode",
		Method:      http.MethodPost,
		Path:        "/channels/{channel}/bind-code",
		Summary:     "生成指定消息通道的一次性账号绑定码",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelBindCode)

	huma.Register(authed, huma.Operation{
		OperationID: "setChannelAwayMode",
		Method:      http.MethodPut,
		Path:        "/channels/{channel}/away",
		Summary:     "设置指定消息通道的离开/自动推送开关",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelSetAway)

	huma.Register(authed, huma.Operation{
		OperationID: "setChannelPushPolicy",
		Method:      http.MethodPut,
		Path:        "/channels/{channel}/push-policy",
		Summary:     "设置指定消息通道的延迟推送策略",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelPushPolicy)

	huma.Register(authed, huma.Operation{
		OperationID: "startChannelOnboarding",
		Method:      http.MethodPost,
		Path:        "/channels/{channel}/onboarding/start",
		Summary:     "发起指定消息通道的快捷接入引导流程",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelOnboardingStart)

	huma.Register(authed, huma.Operation{
		OperationID: "getChannelOnboardingStatus",
		Method:      http.MethodGet,
		Path:        "/channels/{channel}/onboarding/{flowID}",
		Summary:     "查询指定消息通道的快捷接入进度",
		Tags:        []string{"Ecosystem"},
	}, cp.humaChannelOnboardingStatus)

	// Admin Channel Adapter CRUD routes (`/api/v1/admin/channels*`)
	huma.Register(admin, huma.Operation{
		OperationID: "listAdminChannels",
		Method:      http.MethodGet,
		Path:        "/channels",
		Summary:     "列出已注册的消息通道适配器",
		Tags:        []string{"Admin"},
	}, cp.humaAdminChannelsList)

	huma.Register(admin, huma.Operation{
		OperationID: "saveAdminChannel",
		Method:      http.MethodPut,
		Path:        "/channels",
		Summary:     "注册或更新消息通道适配器（热更新，无需重启 controld）",
		Tags:        []string{"Admin"},
	}, cp.humaAdminChannelsSave)

	huma.Register(admin, huma.Operation{
		OperationID: "toggleAdminChannel",
		Method:      http.MethodPost,
		Path:        "/channels/{channel}/toggle",
		Summary:     "启用或停用消息通道适配器",
		Tags:        []string{"Admin"},
	}, cp.humaAdminChannelsToggle)

	huma.Register(admin, huma.Operation{
		OperationID: "deleteAdminChannel",
		Method:      http.MethodDelete,
		Path:        "/channels/{channel}",
		Summary:     "删除消息通道适配器",
		Tags:        []string{"Admin"},
	}, cp.humaAdminChannelsDelete)
}

func (cp *Server) requireChannelGatewayHuma(ctx context.Context) (*channel.Gateway, error) {
	if cp.Channels == nil {
		return nil, humaHTTPError(ctx, internalErr("channel gateway unavailable"))
	}
	return cp.Channels, nil
}

func (cp *Server) requireChannelParamHuma(ctx context.Context, rawChannel string) (*channel.Gateway, string, error) {
	gw, err := cp.requireChannelGatewayHuma(ctx)
	if err != nil {
		return nil, "", err
	}
	ch := strings.ToLower(strings.TrimSpace(rawChannel))
	if ch == "" {
		return nil, "", humaHTTPError(ctx, badRequestErr("missing channel"))
	}
	return gw, ch, nil
}

func buildChannelStatusOutput(ctx context.Context, gw *channel.Gateway, b channel.UserBinding) *channelStatusOutput {
	var adPtr *channel.Adapter
	if ad, err := gw.GetAdapter(ctx, b.ChannelID); err == nil {
		adPtr = &ad
	}
	return &channelStatusOutput{Body: channelStatusViewFrom(b, adPtr)}
}

func (cp *Server) humaChannelsList(ctx context.Context, _ *struct{}) (*listChannelsOutput, error) {
	caller := humaCaller(ctx)
	if cp.Channels == nil {
		return &listChannelsOutput{Body: ChannelListBody{Channels: []ChannelStatusView{}}}, nil
	}
	adapters, err := cp.Channels.ListAdapters(ctx, false)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	bindings, _ := cp.Channels.ListUserBindings(ctx, caller)
	byChannel := make(map[string]channel.UserBinding, len(bindings))
	for _, b := range bindings {
		byChannel[b.ChannelID] = b
	}
	items := make([]ChannelStatusView, 0, len(adapters))
	for i := range adapters {
		ad := adapters[i]
		b, ok := byChannel[ad.ChannelID]
		if !ok {
			b, _ = cp.Channels.GetBinding(ctx, caller, ad.ChannelID)
		}
		items = append(items, channelStatusViewFrom(b, &ad))
	}
	return &listChannelsOutput{Body: ChannelListBody{Channels: items}}, nil
}

func (cp *Server) humaChannelStatus(ctx context.Context, in *channelPathInput) (*channelStatusOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	b, err := gw.GetBinding(ctx, caller, ch)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return buildChannelStatusOutput(ctx, gw, b), nil
}

func (cp *Server) humaChannelConfigure(ctx context.Context, in *configureChannelInput) (*channelStatusOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(in.RawBody))) == 0 || !json.Valid(in.RawBody) {
		return nil, humaHTTPError(ctx, badRequestErr("configuration payload must be valid JSON"))
	}
	caller := humaCaller(ctx)
	saved, err := gw.ConfigureUser(ctx, caller, ch, in.RawBody)
	if err != nil {
		if errors.Is(err, channel.ErrAdapterNotFound) || errors.Is(err, channel.ErrAdapterDisabled) {
			return nil, humaHTTPError(ctx, badRequestErr(fmt.Sprintf("通道「%s」适配器尚未在管理后台配置或未启用", ch)))
		}
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	return buildChannelStatusOutput(ctx, gw, saved), nil
}

func (cp *Server) humaChannelBindCode(ctx context.Context, in *channelPathInput) (*generateChannelBindCodeOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	code := gw.GenerateBindCode(ctx, caller, ch)
	label := ch
	if ad, err := gw.GetAdapter(ctx, ch); err == nil && strings.TrimSpace(ad.Title) != "" {
		label = ad.Title
	}
	return &generateChannelBindCodeOutput{
		Body: ChannelBindCodeBody{
			ChannelID:    ch,
			Code:         code,
			Instruction:  fmt.Sprintf("在「%s」机器人私聊发送：绑定 %s", label, code),
			ExpiresInSec: 600,
		},
	}, nil
}

func (cp *Server) humaChannelSetAway(ctx context.Context, in *setChannelAwayInput) (*channelStatusOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := gw.SetAway(ctx, caller, ch, in.Body.Away)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return buildChannelStatusOutput(ctx, gw, saved), nil
}

func (cp *Server) humaChannelPushPolicy(ctx context.Context, in *setChannelPushPolicyInput) (*channelStatusOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := gw.SetPushPolicy(ctx, caller, ch, in.Body.PushEnabled, in.Body.PushDelaySec)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	return buildChannelStatusOutput(ctx, gw, saved), nil
}

func (cp *Server) humaChannelOnboardingStart(ctx context.Context, in *channelPathInput) (*channelOnboardingOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	resp, err := gw.StartOnboarding(ctx, caller, ch)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	return &channelOnboardingOutput{Body: onboardingStatusFrom(resp)}, nil
}

func (cp *Server) humaChannelOnboardingStatus(ctx context.Context, in *channelOnboardingStatusInput) (*channelOnboardingOutput, error) {
	gw, ch, err := cp.requireChannelParamHuma(ctx, in.Channel)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	resp, err := gw.GetOnboardingStatus(ctx, caller, ch, strings.TrimSpace(in.FlowID))
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	return &channelOnboardingOutput{Body: onboardingStatusFrom(resp)}, nil
}

// --- Admin Channel Adapter CRUD ---

func (cp *Server) humaAdminChannelsList(ctx context.Context, _ *struct{}) (*listAdminChannelsOutput, error) {
	if cp.Channels == nil {
		return &listAdminChannelsOutput{Body: AdminChannelListBody{Channels: []channel.Adapter{}}}, nil
	}
	list, err := cp.Channels.ListAdapters(ctx, true)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	if list == nil {
		list = []channel.Adapter{}
	}
	return &listAdminChannelsOutput{Body: AdminChannelListBody{Channels: list}}, nil
}

func (cp *Server) humaAdminChannelsSave(ctx context.Context, in *saveAdminChannelInput) (*channelAdapterOutput, error) {
	gw, err := cp.requireChannelGatewayHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := gw.SaveAdapterAdmin(ctx, in.Body)
	if err != nil {
		return nil, humaHTTPError(ctx, badRequestErr(err.Error()))
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.save", "channel_adapter", saved.ChannelID, map[string]any{
		"title": saved.Title, "endpoint_url": saved.EndpointURL, "enabled": saved.Enabled,
	})
	return &channelAdapterOutput{Body: saved}, nil
}

func (cp *Server) humaAdminChannelsToggle(ctx context.Context, in *toggleAdminChannelInput) (*channelAdapterOutput, error) {
	gw, err := cp.requireChannelGatewayHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	saved, err := gw.ToggleAdapterAdmin(ctx, strings.TrimSpace(in.Channel), in.Body.Enabled)
	if err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.toggle", "channel_adapter", saved.ChannelID, map[string]any{"enabled": saved.Enabled})
	return &channelAdapterOutput{Body: saved}, nil
}

func (cp *Server) humaAdminChannelsDelete(ctx context.Context, in *adminChannelPathInput) (*deletedOutput, error) {
	gw, err := cp.requireChannelGatewayHuma(ctx)
	if err != nil {
		return nil, err
	}
	caller := humaCaller(ctx)
	ch := strings.TrimSpace(in.Channel)
	if err := gw.DeleteAdapterAdmin(ctx, ch); err != nil {
		return nil, humaDomainError(ctx, err)
	}
	cp.RecordAdminAudit(ctx, caller.UserID, "channel_adapter.delete", "channel_adapter", ch, nil)
	return &deletedOutput{Body: DeletedResponse{Deleted: true}}, nil
}

// --- Internal S2S Channel Gateway Inbound (HMAC-SHA256 authenticated, plain Gin) ---

func (cp *Server) requireChannelGateway(c *gin.Context) (*channel.Gateway, bool) {
	if cp.Channels == nil {
		abortHTTPError(c, internalErr("channel gateway unavailable"))
		return nil, false
	}
	return cp.Channels, true
}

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
