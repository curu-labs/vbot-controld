package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) SyncFeishuApprovalResolved(ctx context.Context, approvalID, resolvedBy, decision string) {
	if fb := cp.Feishu; fb != nil {
		fb.SyncCardResolved(ctx, approvalID, resolvedBy, decision)
	}
}

func (cp *ControlPlane) prepareFeishuTool(
	ctx context.Context,
	caller tenant.Principal,
	_ office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	switch toolName {
	case office.ToolSetAway:
		return true, policy.VerdictAllow, "", nil, nil

	case office.ToolRequestFeishuConnect:
		fb := cp.Feishu
		if fb == nil {
			return true, "", "", nil, errors.New("feishu bridge unavailable")
		}
		var p struct {
			Replace bool `json:"replace"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if !p.Replace {
			if cfg, ferr := fb.GetConfig(ctx, caller); ferr == nil && cfg.AppID != "" && cfg.HasSecret {
				if cfg.BoundOpenID != "" {
					return true, "", "", nil, fmt.Errorf("已连接飞书应用（app_id=%s）且已完成私聊绑定，无需重复连接；如需更换请传入 replace=true", cfg.AppID)
				}
				return true, "", "", nil, fmt.Errorf("已连接飞书应用（app_id=%s，尚未绑定私聊），无需重复连接；请继续调用 request_feishu_pair_code 或如需更换请传入 replace=true", cfg.AppID)
			}
		}
		return true, policy.VerdictAsk, "连接飞书自建应用（支持扫码一键创建或填写 App ID / App Secret）", map[string]any{
			"kind": "feishu_connect",
		}, nil

	case office.ToolRequestFeishuPair:
		fb := cp.Feishu
		if fb == nil {
			return true, "", "", nil, errors.New("feishu bridge unavailable")
		}
		cfg, ferr := fb.GetConfig(ctx, caller)
		if ferr != nil || cfg.AppID == "" || !cfg.HasSecret {
			return true, "", "", nil, errors.New("尚未配置飞书应用，请先调用 request_feishu_connect 完成应用连接")
		}
		code := fb.GenerateBindCode(caller)
		preview := map[string]any{
			"kind":           "feishu_pair",
			"code":           code,
			"instruction":    fmt.Sprintf("向飞书机器人私聊发送：绑定 %s", code),
			"expires_in_min": 10,
		}
		return true, policy.VerdictAsk, fmt.Sprintf("飞书私聊配对码：%s（发送「绑定 %s」完成后点击确认）", code, code), preview, nil
	}
	return false, "", "", nil, nil
}

func (cp *ControlPlane) executeFeishuTool(
	ctx context.Context,
	caller tenant.Principal,
	_, _ string,
	_ office.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, string, bool, bool, error) {
	switch toolName {
	case office.ToolSetAway:
		fb := cp.Feishu
		if fb == nil {
			return true, "", true, false, errors.New("feishu bridge unavailable")
		}
		var p struct {
			Away bool `json:"away"`
		}
		_ = json.Unmarshal(rawArgs, &p)
		if err := fb.SetAway(ctx, caller, p.Away); err != nil {
			return true, "", true, false, err
		}
		if p.Away {
			return true, "已开启飞书外出模式：待办与重要通知将推送至你的飞书私聊（回到桌面发消息会自动关闭外出模式）。", false, false, nil
		}
		return true, "已关闭飞书外出模式。", false, false, nil

	case office.ToolRequestFeishuConnect:
		fb := cp.Feishu
		if fb == nil {
			return true, "", true, false, errors.New("feishu bridge unavailable")
		}
		cfg, _ := fb.GetConfig(ctx, caller)
		if cfg.AppID != "" && cfg.HasSecret {
			res, _ := json.Marshal(map[string]any{
				"status": "connected",
				"app_id": cfg.AppID,
				"paired": cfg.BoundOpenID != "",
			})
			return true, string(res), false, false, nil
		}
		return true, `{"status":"cancelled"}`, false, false, nil

	case office.ToolRequestFeishuPair:
		fb := cp.Feishu
		if fb == nil {
			return true, "", true, false, errors.New("feishu bridge unavailable")
		}
		cfg, _ := fb.GetConfig(ctx, caller)
		if cfg.BoundOpenID != "" {
			return true, `{"status":"paired","paired":true}`, false, false, nil
		}
		return true, `{"status":"pending_bind"}`, false, false, nil
	}
	return false, "", false, false, nil
}
