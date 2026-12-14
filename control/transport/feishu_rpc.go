package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/tenant"
)

func (cp *ControlPlane) ensureFeishuBridge() *channel.FeishuBridge {
	cp.subsysMu.Lock()
	if cp.Feishu != nil {
		f := cp.Feishu
		cp.subsysMu.Unlock()
		return f
	}
	cp.subsysMu.Unlock()
	db, pg, ok := cp.sqlDatabase()
	if !ok {
		return nil
	}
	fb, err := channel.NewFeishuBridge(db, pg, cp.credentialVault(), cp.FeishuHTTPClient)
	if err != nil {
		return nil
	}
	cp.subsysMu.Lock()
	if cp.Feishu == nil {
		fb.SetOnScanConnected(func(ctx context.Context, caller tenant.Principal, _ string, paired bool) {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuConnect, "")
			if paired {
				cp.autoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuPair, "")
			}
		})
		cp.Feishu = fb
	} else {
		fb = cp.Feishu
	}
	cp.subsysMu.Unlock()
	return fb
}

func (cp *ControlPlane) syncFeishuApprovalResolved(ctx context.Context, approvalID, resolvedBy, decision string) {
	if fb := cp.ensureFeishuBridge(); fb != nil {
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
		fb := cp.ensureFeishuBridge()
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
		fb := cp.ensureFeishuBridge()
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
		fb := cp.ensureFeishuBridge()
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
		fb := cp.ensureFeishuBridge()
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
		fb := cp.ensureFeishuBridge()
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

func (cp *ControlPlane) handleFeishuRPC(ctx context.Context, caller tenant.Principal, method string, params json.RawMessage) (any, *protocol.RpcError, bool) {
	switch method {
	case "channel.feishu.status":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return channel.FeishuConfig{}, nil, true
		}
		cfg, err := fb.GetConfig(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return cfg, nil, true

	case "channel.feishu.configure":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "feishu bridge unavailable"}, true
		}
		var in channel.SaveFeishuConfigInput
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		cfg, err := fb.SaveConfig(ctx, caller, in)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		if cfg.AppID != "" && cfg.HasSecret {
			cp.autoResolvePendingToolGate(ctx, caller, office.ToolRequestFeishuConnect, "")
		}
		return cfg, nil, true

	case "channel.feishu.bind_code":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "feishu bridge unavailable"}, true
		}
		code := fb.GenerateBindCode(caller)
		return map[string]any{
			"code":        code,
			"instruction": fmt.Sprintf("请在飞书私聊机器人发送：绑定 %s（10 分钟内有效）", code),
		}, nil, true

	case "channel.feishu.set_away":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "feishu bridge unavailable"}, true
		}
		var p struct {
			Away bool `json:"away"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		if err := fb.SetAway(ctx, caller, p.Away); err != nil {
			return nil, mapDomainError(err), true
		}
		cfg, _ := fb.GetConfig(ctx, caller)
		return cfg, nil, true

	case "channel.feishu.push_policy":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "feishu bridge unavailable"}, true
		}
		var p struct {
			PushEnabled  *bool `json:"push_enabled"`
			PushDelaySec *int  `json:"push_delay_sec"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		cfg, err := fb.SavePushPolicy(ctx, caller, p.PushEnabled, p.PushDelaySec)
		if err != nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: err.Error()}, true
		}
		return cfg, nil, true

	case "channel.feishu.scan.start":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "feishu bridge unavailable"}, true
		}
		st, err := fb.StartQRScan(ctx, caller)
		if err != nil {
			return nil, mapDomainError(err), true
		}
		return st, nil, true

	case "channel.feishu.scan.status":
		fb := cp.ensureFeishuBridge()
		if fb == nil {
			return map[string]any{"status": "none"}, nil, true
		}
		return fb.GetQRScanStatus(caller), nil, true
	}
	return nil, nil, false
}

func (cp *ControlPlane) serveFeishuEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fb := cp.ensureFeishuBridge()
	if fb == nil {
		http.Error(w, "feishu unavailable", http.StatusServiceUnavailable)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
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
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	incomingTok := envelope.Header.Token
	if incomingTok == "" {
		incomingTok = envelope.Token
	}
	if !fb.VerifyWebhookToken(r.Context(), nil, envelope.Header.AppID, incomingTok) {
		http.Error(w, "invalid feishu verification token", http.StatusForbidden)
		return
	}

	if envelope.Type == "url_verification" || envelope.Challenge != "" {
		writeJSON(w, map[string]string{"challenge": envelope.Challenge})
		return
	}

	if envelope.Header.EventType != "im.message.receive_v1" {
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	openID := strings.TrimSpace(envelope.Event.Sender.SenderID.OpenID)
	var contentObj struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal([]byte(envelope.Event.Message.Content), &contentObj)
	text := strings.TrimSpace(contentObj.Text)
	if text == "" || openID == "" {
		writeJSON(w, map[string]any{"ok": true})
		return
	}

	if after, ok := strings.CutPrefix(text, "绑定"); ok {
		if !fb.MarkEventSeen(r.Context(), envelope.Header.EventID) {
			writeJSON(w, map[string]any{"ok": true, "deduped": true})
			return
		}
		code := strings.TrimSpace(after)
		if prin, bound := fb.RedeemBindCode(r.Context(), code, openID); bound {
			cp.autoResolvePendingToolGate(r.Context(), prin, office.ToolRequestFeishuPair, "")
			_ = fb.SendPrivateText(r.Context(), prin, "VBot", "飞书私聊已成功绑定！现在你可以直接在这里给首席助理下达指令或处理待办审批。")
			writeJSON(w, map[string]any{"ok": true, "bound": true})
			return
		}
	}

	caller, ok := fb.LookupPrincipalByOpenID(r.Context(), envelope.Header.AppID, openID)
	if !ok {
		writeJSON(w, map[string]any{"ok": true, "ignored": "unbound_sender"})
		return
	}
	if !fb.VerifyWebhookToken(r.Context(), &caller, envelope.Header.AppID, incomingTok) {
		http.Error(w, "invalid feishu verification token", http.StatusForbidden)
		return
	}
	if !fb.MarkEventSeen(r.Context(), envelope.Header.EventID) {
		writeJSON(w, map[string]any{"ok": true, "deduped": true})
		return
	}
	bots := cp.ensureBotStore()
	if bots == nil || cp.Agent == nil {
		writeJSON(w, map[string]any{"ok": false})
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
		cp.ensureHubSyncedOnce(r.Context())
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
		if seeded, serr := cp.createBotWithPrimarySession(r.Context(), caller, bootIn); serr == nil {
			chief = &seeded
		}
	}
	routedID := ""
	if chief != nil {
		routedID = chief.BotID
		_, _ = cp.deliverFromUser(r.Context(), caller, chief.SessionID, "【来自用户飞书私聊】\n"+text, nil, "")
	}
	writeJSON(w, map[string]any{"ok": chief != nil, "routed_bot": routedID})
}

func (cp *ControlPlane) serveFeishuCardAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fb := cp.ensureFeishuBridge()
	if fb == nil {
		http.Error(w, "feishu unavailable", http.StatusServiceUnavailable)
		return
	}
	type cardAction struct {
		Value struct {
			ApprovalID string `json:"approval_id"`
			QuestionID string `json:"question_id"`
			SessionID  string `json:"session_id"`
			Decision   string `json:"decision"`
		} `json:"value"`
		// FormValue holds a submitted form card's fields (question cards).
		FormValue map[string]any `json:"form_value"`
	}
	var payload struct {
		Challenge string `json:"challenge"`
		Token     string `json:"token"`
		Header    struct {
			Token string `json:"token"`
		} `json:"header"`
		Action cardAction `json:"action"`
		// Card JSON 2.0 callbacks (card.action.trigger) nest the action.
		Event struct {
			Action *cardAction `json:"action"`
		} `json:"event"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&payload); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if payload.Challenge != "" {
		writeJSON(w, map[string]string{"challenge": payload.Challenge})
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
		http.Error(w, "unknown or unauthorized feishu approval card", http.StatusForbidden)
		return
	}
	cardOwner := tenant.Principal{OrgID: cardRec.OrgID, UserID: cardRec.UserID}
	incomingTok := payload.Header.Token
	if incomingTok == "" {
		incomingTok = payload.Token
	}
	if !fb.VerifyWebhookToken(r.Context(), &cardOwner, "", incomingTok) {
		http.Error(w, "invalid feishu verification token", http.StatusForbidden)
		return
	}
	reqCtx := tenant.WithPrincipal(r.Context(), cardOwner)
	val.SessionID = cardRec.SessionID
	if val.QuestionID != "" && cp.Agent != nil {
		a, rerr := cp.ownedAction(reqCtx, cardOwner, val.QuestionID, api.ActionQuestion)
		if rerr != nil {
			writeJSON(w, map[string]any{"toast": map[string]any{"type": "warning", "content": "无效的提问卡片参数"}})
			return
		}
		answers, err := channel.ParseQuestionForm(agent.QuestionsOf(a), act.FormValue)
		if err != nil {
			writeJSON(w, map[string]any{"toast": map[string]any{"type": "warning", "content": err.Error()}})
			return
		}
		if rerr := cp.respondAction(reqCtx, val.QuestionID, agent.Decision{
			Allow: true, Answers: answers, Via: api.ViaFeishu,
		}); rerr != nil {
			writeJSON(w, map[string]any{
				"toast": map[string]any{"type": "info", "content": "该问题已在桌面端或其他入口回答完毕"},
			})
			return
		}
		writeJSON(w, map[string]any{
			"toast": map[string]any{"type": "success", "content": "已在飞书提交回答，AI 同事继续执行"},
		})
		return
	}
	if val.ApprovalID == "" || cp.Agent == nil {
		writeJSON(w, map[string]any{"toast": map[string]any{"type": "warning", "content": "无效的审批卡片参数"}})
		return
	}
	if _, rerr := cp.ownedAction(reqCtx, cardOwner, val.ApprovalID, api.ActionApproval); rerr != nil {
		writeJSON(w, map[string]any{"toast": map[string]any{"type": "warning", "content": "无效的审批卡片参数"}})
		return
	}
	if rerr := cp.respondAction(reqCtx, val.ApprovalID, agent.Decision{
		Allow: val.Decision != "deny", Via: api.ViaFeishu,
	}); rerr != nil {
		writeJSON(w, map[string]any{
			"toast": map[string]any{"type": "info", "content": "该事项已在桌面端或其他入口处理完毕"},
		})
		return
	}
	writeJSON(w, map[string]any{
		"toast": map[string]any{"type": "success", "content": "已在飞书完成审批，AI 同事继续执行"},
	})
}
