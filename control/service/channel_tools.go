package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/policy"
)

func (cp *ControlPlane) SyncChannelActionResolved(ctx context.Context, actionID, resolvedBy, decision string) {
	if gw := cp.Channels; gw != nil {
		gw.ResolveActionCards(ctx, actionID, resolvedBy, decision)
	}
}

func (cp *ControlPlane) resolveTargetChannel(ctx context.Context, caller auth.Principal, explicit, toolName string) (string, string) {
	gw := cp.Channels
	if gw == nil {
		return "", ""
	}
	cid := strings.ToLower(strings.TrimSpace(explicit))
	if cid == "" && (toolName == office.ToolRequestFeishuConnect || toolName == office.ToolRequestFeishuPair || toolName == office.ToolNotifyFeishu) {
		cid = "feishu"
	}
	if cid == "" {
		if bound, err := gw.ListBoundChannels(ctx, caller); err == nil && len(bound) > 0 {
			cid = bound[0].ChannelID
		}
	}
	if cid == "" {
		if adapters, err := gw.ListAdapters(ctx, false); err == nil && len(adapters) > 0 {
			cid = adapters[0].ChannelID
		}
	}
	title := cid
	if cid != "" {
		if ad, err := gw.GetAdapter(ctx, cid); err == nil && strings.TrimSpace(ad.Title) != "" {
			title = ad.Title
		}
	}
	return cid, title
}

func (cp *ControlPlane) prepareChannelTool(
	ctx context.Context,
	caller auth.Principal,
	_ office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	canon := office.CanonicalToolName(toolName)
	switch canon {
	case office.ToolSetAway, office.ToolNotifyChannel:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolChannelConnect:
		gw := cp.Channels
		if gw == nil {
			return true, "", "", nil, errors.New("channel gateway unavailable")
		}
		var p struct {
			Channel string `json:"channel"`
			Replace bool   `json:"replace"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		cid, title := cp.resolveTargetChannel(ctx, caller, p.Channel, toolName)
		if cid == "" {
			return true, "", "", nil, errors.New("平台尚未在管理后台启用任何消息通道适配器")
		}
		if !p.Replace {
			if b, berr := gw.GetBinding(ctx, caller, cid); berr == nil && b.Configured {
				if b.ExternalUserID != "" {
					return true, "", "", nil, fmt.Errorf("已连接通道「%s」且已完成账号绑定，无需重复连接；如需更换请传入 replace=true", title)
				}
				return true, "", "", nil, fmt.Errorf("已连接通道「%s」（尚未绑定个人账号），无需重复连接；请继续调用 %s 或如需更换请传入 replace=true", title, office.ToolChannelPair)
			}
		}
		previewKind := "channel_connect"
		if toolName == office.ToolRequestFeishuConnect {
			previewKind = "feishu_connect"
		}
		return true, policy.VerdictAsk, fmt.Sprintf("连接外部消息通道「%s」", title), map[string]any{
			"kind":       previewKind,
			"channel_id": cid,
			"title":      title,
		}, nil

	case office.ToolChannelPair:
		gw := cp.Channels
		if gw == nil {
			return true, "", "", nil, errors.New("channel gateway unavailable")
		}
		var p struct {
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		cid, title := cp.resolveTargetChannel(ctx, caller, p.Channel, toolName)
		if cid == "" {
			return true, "", "", nil, errors.New("平台尚未在管理后台启用任何消息通道适配器")
		}
		b, berr := gw.GetBinding(ctx, caller, cid)
		if berr != nil || !b.Configured {
			return true, "", "", nil, fmt.Errorf("尚未配置通道「%s」，请先调用 %s 完成通道连接", title, office.ToolChannelConnect)
		}
		code := gw.GenerateBindCode(ctx, caller, cid)
		previewKind := "channel_pair"
		if toolName == office.ToolRequestFeishuPair {
			previewKind = "feishu_pair"
		}
		preview := map[string]any{
			"kind":           previewKind,
			"channel_id":     cid,
			"title":          title,
			"code":           code,
			"instruction":    fmt.Sprintf("在「%s」机器人私聊发送：绑定 %s", title, code),
			"expires_in_min": 10,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("通道「%s」私聊配对码：%s（发送「绑定 %s」完成后点击确认）", title, code, code), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeChannelTool(
	ctx context.Context,
	caller auth.Principal,
	_, _ string,
	prof office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	canon := office.CanonicalToolName(toolName)
	switch canon {
	case office.ToolSetAway:
		gw := cp.Channels
		if gw == nil {
			return true, "", true, false, errors.New("channel gateway unavailable")
		}
		var p struct {
			Away    bool   `json:"away"`
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if err := gw.SetAwayAll(ctx, caller, p.Channel, p.Away); err != nil {
			return true, "", true, false, err
		}
		if p.Away {
			return true, "已开启通道外出模式：待办与重要通知将主动推送至你绑定的消息通道（回到桌面发消息会自动关闭外出模式）。", false, false, nil
		}
		return true, "已关闭通道外出模式。", false, false, nil

	case office.ToolNotifyChannel:
		gw := cp.Channels
		if gw == nil {
			return true, "", true, false, errors.New("channel gateway unavailable")
		}
		var p struct {
			Channel string `json:"channel"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil || strings.TrimSpace(p.Message) == "" {
			return true, "", true, false, errors.New("notify_channel requires non-empty message")
		}
		cid, title := cp.resolveTargetChannel(ctx, caller, p.Channel, toolName)
		if cid == "" {
			return true, "", true, false, errors.New("尚未绑定任何可用的消息通道")
		}
		body := p.Message
		if strings.TrimSpace(prof.Name) != "" {
			body = fmt.Sprintf("【%s】%s", prof.Name, p.Message)
		}
		if err := gw.SendText(ctx, caller, cid, body); err != nil {
			return true, "", true, false, err
		}
		return true, fmt.Sprintf("已将通知发送至用户绑定的「%s」消息通道。", title), false, false, nil

	case office.ToolChannelConnect:
		gw := cp.Channels
		if gw == nil {
			return true, "", true, false, errors.New("channel gateway unavailable")
		}
		var p struct {
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		cid, _ := cp.resolveTargetChannel(ctx, caller, p.Channel, toolName)
		b, _ := gw.GetBinding(ctx, caller, cid)
		if b.Configured {
			res, _ := json.Marshal(map[string]any{
				"status":     "connected",
				"channel_id": cid,
				"install_id": b.InstallID,
				"paired":     b.ExternalUserID != "",
			})
			return true, string(res), false, false, nil
		}
		return true, `{"status":"cancelled"}`, false, false, nil

	case office.ToolChannelPair:
		gw := cp.Channels
		if gw == nil {
			return true, "", true, false, errors.New("channel gateway unavailable")
		}
		var p struct {
			Channel string `json:"channel"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		cid, _ := cp.resolveTargetChannel(ctx, caller, p.Channel, toolName)
		b, _ := gw.GetBinding(ctx, caller, cid)
		if b.ExternalUserID != "" {
			return true, `{"status":"paired","paired":true}`, false, false, nil
		}
		return true, `{"status":"pending_bind"}`, false, false, nil
	}
	return false, "", false, false, nil
}
