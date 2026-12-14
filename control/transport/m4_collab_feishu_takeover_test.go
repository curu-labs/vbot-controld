package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestM4_CrossBotDelegation_FeishuDualSync_AndDesktopTakeoverResume(t *testing.T) {
	// 1. Mock Feishu OpenAPI Server (`tenant_access_token`, `POST /messages`, `PATCH /messages/{id}`)
	var feishuCardPushed atomic.Int32
	var feishuCardPatched atomic.Value
	var feishuTextsMu sync.Mutex
	var feishuTexts []string

	feishuAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tenant_access_token/internal"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":                0,
				"tenant_access_token": "t_feishu_mock_token",
				"expire":              7200,
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/im/v1/messages"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["msg_type"] == "interactive" {
				n := feishuCardPushed.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{"message_id": "om_card_" + string(rune('0'+n))},
				})
				return
			}
			feishuTextsMu.Lock()
			feishuTexts = append(feishuTexts, body["content"])
			feishuTextsMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"message_id": "om_txt_1"},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/im/v1/messages/"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			feishuCardPatched.Store(body["content"])
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer feishuAPI.Close()

	var sweCompleted atomic.Bool
	var chiefGotReviewerReply atomic.Bool
	var chiefName, revName, sweName string // set before any message is delivered

	// Each employee is routed by its role in the system prompt and reacts to the
	// latest inbox entry; tool results end the run.
	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		inbox := m4LatestInbox(req)
		send := func(to, text string) llm.ToolCall {
			args, _ := json.Marshal(map[string]string{"to": to, "text": text})
			return llm.ToolCall{ID: "c_send_" + to + fmt.Sprint(len(text)), Name: agent.ToolSend, Arguments: args}
		}
		sleep := llm.StreamResult{Text: "(done)"}
		if inbox == "" {
			return sleep
		}

		switch {
		case strings.Contains(req.SystemPrompt, "岗位：pr_review"):
			if strings.Contains(inbox, "核查 auth.go") {
				return llm.StreamResult{ToolCalls: []llm.ToolCall{send(chiefName, "P0 结论：auth.go 第 42 行缺少互斥锁保护。")}}
			}
			return sleep

		case strings.Contains(req.SystemPrompt, "岗位：swe"):
			if strings.Contains(inbox, "审批结果") && strings.Contains(inbox, "交还控制权") {
				sweCompleted.Store(true)
				return llm.StreamResult{ToolCalls: []llm.ToolCall{send(chiefName, "感谢完成 SSO 登录！已修复 auth.go 并验证通过。")}}
			}
			if strings.Contains(inbox, "互斥锁") {
				// SWE hits an SSO login wall and asks the user to take over the desktop.
				return llm.StreamResult{ToolCalls: []llm.ToolCall{{
					ID:        "c_take_1",
					Name:      "request_takeover",
					Arguments: json.RawMessage(`{"reason":"需要登录内部制品库 SSO","url":"https://sso.example.com/login"}`),
				}}}
			}
			return sleep

		default: // Chief Assistant
			switch {
			case strings.Contains(inbox, "已修复 auth.go"):
				return llm.StreamResult{ToolCalls: []llm.ToolCall{send("user", "auth.go 并发问题已修复并验证通过。")}}
			case strings.Contains(inbox, "P0 结论：auth.go"):
				chiefGotReviewerReply.Store(true)
				// Delegate the fix to the SWE colleague by messaging it.
				return llm.StreamResult{ToolCalls: []llm.ToolCall{send(sweName, "根据评审结论修复 auth.go 第 42 行互斥锁")}}
			case strings.Contains(inbox, "auth.go 的并发问题"):
				// Acknowledge the user and consult the PR reviewer.
				return llm.StreamResult{ToolCalls: []llm.ToolCall{
					send("user", "收到，先请代码评审员核查。"),
					send(revName, "请快速核查 auth.go 并发安全性"),
				}}
			}
			return sleep
		}
	}}

	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("m4-test-vault-key"))
	cp.FeishuHTTPClient = feishuAPI.Client()
	cp.HubDir = resolveTestHubDir(t)

	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	rpcCall := func(method string, params any) json.RawMessage {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      "1",
			"method":  method,
			"params":  params,
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer acme:m4-user")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("rpc %s err: %v", method, err)
		}
		defer resp.Body.Close()
		var env struct {
			Result json.RawMessage    `json:"result"`
			Error  *protocol.RpcError `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&env)
		if env.Error != nil {
			t.Fatalf("rpc %s failed: [%d] %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result
	}

	// 2. Seed Chief, PR Reviewer, and SWE Engineer
	rawList := rpcCall("bot.list", map[string]any{"auto_bootstrap": true})
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(rawList, &listOut)
	var chiefBot bot.Bot
	for _, b := range listOut.Bots {
		if b.IsPrimary {
			chiefBot = b
		}
	}
	if chiefBot.BotID == "" {
		t.Fatalf("expected an auto-bootstrapped chief, got %s", rawList)
	}
	rawRev := rpcCall("bot.create", map[string]any{"template_id": "pr-reviewer"})
	var revBot bot.Bot
	_ = json.Unmarshal(rawRev, &revBot)

	rawSWE := rpcCall("bot.create", map[string]any{"template_id": "swe-engineer"})
	var sweBot bot.Bot
	_ = json.Unmarshal(rawSWE, &sweBot)
	chiefName, revName, sweName = chiefBot.Name, revBot.Name, sweBot.Name

	// 3. Configure Feishu & bind user via one-time bind code webhook
	sec := "feishu_secret_xyz"
	rpcCall("channel.feishu.configure", map[string]any{
		"app_id":       "cli_vbot_test",
		"app_secret":   sec,
		"api_base_url": feishuAPI.URL,
	})
	rawBind := rpcCall("channel.feishu.bind_code", map[string]any{})
	var bindOut struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rawBind, &bindOut)

	postFeishuEvent := func(eventID, text string) {
		contentJSON, _ := json.Marshal(map[string]string{"text": text})
		evBody, _ := json.Marshal(map[string]any{
			"header": map[string]any{
				"event_id":   eventID,
				"event_type": "im.message.receive_v1",
				"app_id":     "cli_vbot_test",
			},
			"event": map[string]any{
				"sender": map[string]any{
					"sender_id": map[string]any{"open_id": "ou_alice_123"},
				},
				"message": map[string]any{
					"chat_type":    "p2p",
					"message_type": "text",
					"content":      string(contentJSON),
				},
			},
		})
		resp, err := http.Post(srv.URL+"/webhooks/feishu/events", "application/json", bytes.NewReader(evBody))
		if err != nil {
			t.Fatalf("feishu webhook post: %v", err)
		}
		_ = resp.Body.Close()
	}

	postFeishuEvent("ev_bind_1", "绑定 "+bindOut.Code)
	// Real task FROM Feishu DM -> Chief inbox -> `send` to PR Reviewer -> reviewer `send`s back
	// -> Chief `send`s the fix to SWE -> SWE asks for a desktop takeover (pending takeover action).
	postFeishuEvent("ev_task_1", "请检查并修复 auth.go 的并发问题")
	// Duplicate retry with same `event_id` MUST be ignored!
	postFeishuEvent("ev_task_1", "请检查并修复 auth.go 的并发问题")

	// 4. Wait until SWE's `request_takeover` is a pending takeover action (and a Feishu card is pushed!)
	var takeoverGate api.PendingActionItem
	waitFor(t, "SWE takeover action", func() bool {
		rawInbox := rpcCall("pending.list", map[string]any{})
		var wrap struct {
			Items []api.PendingActionItem `json:"items"`
		}
		_ = json.Unmarshal(rawInbox, &wrap)
		if len(wrap.Items) == 1 && wrap.Items[0].Kind == api.ActionTakeover {
			takeoverGate = wrap.Items[0]
			return true
		}
		return false
	})
	waitSessionIdle(t, cp, sweBot.SessionID)

	if !chiefGotReviewerReply.Load() {
		t.Fatalf("expected Chief Bot to receive the PR Reviewer's reply in its inbox")
	}
	if takeoverGate.ActionID == "" || takeoverGate.BotID != sweBot.BotID || takeoverGate.SessionID != sweBot.SessionID || takeoverGate.ToolName != "request_takeover" {
		t.Fatalf("expected SWE Bot takeover action after Chief delegation, got %+v", takeoverGate)
	}
	if sess, _ := cp.Agent.Store().GetSession(context.Background(), sweBot.SessionID); sess.Status != agent.SessionWaiting {
		t.Fatalf("expected SWE session waiting on the takeover, got %q", sess.Status)
	}
	// A takeover can only be completed from the desktop: Feishu gets a notice, not a card.
	if n := feishuCardPushed.Load(); n != 0 {
		t.Fatalf("expected no approval card on Feishu for a takeover, got %d", n)
	}
	feishuTextsMu.Lock()
	notified := false
	for _, txt := range feishuTexts {
		notified = notified || strings.Contains(txt, "接管")
	}
	feishuTextsMu.Unlock()
	if !notified {
		t.Fatalf("expected a Feishu notice asking the user to take over the desktop, got %q", feishuTexts)
	}

	// The duplicate Feishu event reached the chief once; colleague messages carry the sender bot.
	ctx := context.Background()
	if in := m4Inbound(t, cp, chiefBot.SessionID, agent.SenderUser); len(in) != 1 || !strings.Contains(in[0], "auth.go 的并发问题") {
		t.Fatalf("expected exactly one user message on the chief (dedup by event_id), got %q", in)
	}
	if in := m4Inbound(t, cp, revBot.SessionID, "bot:"+chiefBot.BotID); len(in) != 1 || !strings.Contains(in[0], "核查 auth.go") {
		t.Fatalf("expected reviewer inbox message from bot:%s, got %q", chiefBot.BotID, in)
	}
	if in := m4Inbound(t, cp, sweBot.SessionID, "bot:"+chiefBot.BotID); len(in) != 1 || !strings.Contains(in[0], "互斥锁") {
		t.Fatalf("expected SWE inbox message from bot:%s, got %q", chiefBot.BotID, in)
	}
	if got := sentToUser(t, cp, chiefBot.SessionID); len(got) != 1 {
		t.Fatalf("expected the chief to acknowledge the user once so far, got %q", got)
	}

	// A takeover is not an approval or a question: only takeover.release completes it.
	for method, params := range map[string]map[string]any{
		"approval.respond": {"action_id": takeoverGate.ActionID, "decision": "allow_once"},
		"question.respond": {"action_id": takeoverGate.ActionID, "answers": map[string]string{"default": "ok"}},
	} {
		resp := callRPC(t, srv.Config.Handler, "acme:m4-user", method, params)
		if resp.Error == nil || resp.Error.Code != api.CodeInvalidParams {
			t.Fatalf("expected %s on a takeover action to be -32602, got %+v", method, resp.Error)
		}
	}

	// 5. Acquire Desktop Takeover -> verify `browser_*` is blocked while user controls screen -> Release Takeover -> verify auto-resume & Feishu card sync!
	rpcCall("takeover.acquire", map[string]any{
		"bot_id":     sweBot.BotID,
		"conn_id":    "desk_win_1",
		"target_url": "https://sso.example.com/login",
	})
	if !cp.ensureTakeoverCoordinator().IsTakenOver(ctx, sweBot.BotID, time.Now()) {
		t.Fatalf("expected SWE Bot desktop to be marked taken over")
	}
	_, _, _, _, prepErr := cp.PrepareBotCloudTool(
		ctx,
		tenant.Principal{OrgID: "acme", UserID: "m4-user"},
		sweBot.SessionID,
		"",
		office.BotRuntimeProfile{BotID: sweBot.BotID, Name: sweBot.Name},
		office.ToolBrowserClick,
		json.RawMessage(`{"ref":"e1"}`),
	)
	if prepErr == nil || !strings.Contains(prepErr.Error(), "桌面接管中") {
		t.Fatalf("expected browser_click to yield while user holds desktop takeover, got %v", prepErr)
	}

	rawRel := rpcCall("takeover.release", map[string]any{
		"bot_id":  sweBot.BotID,
		"conn_id": "desk_win_1",
	})
	var rel struct {
		Released          bool     `json:"released"`
		ResolvedActionIDs []string `json:"resolved_action_ids"`
	}
	if err := json.Unmarshal(rawRel, &rel); err != nil || !rel.Released || len(rel.ResolvedActionIDs) != 1 || rel.ResolvedActionIDs[0] != takeoverGate.ActionID {
		t.Fatalf("expected takeover.release to resolve the pending takeover action, got %s", string(rawRel))
	}

	// SWE gets the handback as an action result, reports to the chief, the chief tells the user.
	waitFor(t, "SWE to resume after desktop handback", sweCompleted.Load)
	waitFor(t, "chief to report completion", func() bool { return len(sentToUser(t, cp, chiefBot.SessionID)) == 2 })
	waitSessionIdle(t, cp, sweBot.SessionID)
	waitSessionIdle(t, cp, chiefBot.SessionID)
	if got := sentToUser(t, cp, chiefBot.SessionID); !strings.Contains(got[1], "已修复") {
		t.Fatalf("expected chief to report the fix to the user, got %q", got)
	}
	if acts, _ := cp.Agent.Store().PendingActions(ctx, sweBot.SessionID); len(acts) != 0 {
		t.Fatalf("expected no pending actions after handback, got %+v", acts)
	}
	// The SWE stream tells clients about the takeover with its own event kinds.
	sweEvents, _ := cp.Agent.Store().ListEventsSince(ctx, sweBot.SessionID, 0)
	seen := map[string]bool{}
	for _, e := range sweEvents {
		switch e.Kind {
		case api.EventTakeoverRequested:
			var p api.TakeoverRequested
			seen[e.Kind] = json.Unmarshal(e.Payload, &p) == nil && p.ActionID == takeoverGate.ActionID &&
				p.Kind == api.ActionTakeover && p.BotID == sweBot.BotID && p.ToolCallID == takeoverGate.ToolCallID
		case api.EventTakeoverResolved:
			var p api.TakeoverResolved
			seen[e.Kind] = json.Unmarshal(e.Payload, &p) == nil && p.ActionID == takeoverGate.ActionID &&
				p.BotID == sweBot.BotID && p.Decision == "released" && p.Via == api.ViaDesktop
		case api.EventDesktopTaken, api.EventDesktopReleased:
			var p api.DesktopTakeover
			seen[e.Kind] = json.Unmarshal(e.Payload, &p) == nil && p.BotID == sweBot.BotID && p.ConnID == "desk_win_1"
		case api.EventApprovalRequested, api.EventApprovalResolved:
			t.Fatalf("a takeover must not be reported as an approval, got %s %s", e.Kind, e.Payload)
		}
	}
	for _, kind := range []string{api.EventTakeoverRequested, api.EventTakeoverResolved, api.EventDesktopTaken, api.EventDesktopReleased} {
		if !seen[kind] {
			t.Fatalf("expected a well-formed %s event in the SWE stream, got %+v", kind, sweEvents)
		}
	}

	// 6. Verify late duplicate Feishu button callback on already-resolved action is a safe no-op!
	dupCardBody, _ := json.Marshal(map[string]any{
		"action": map[string]any{
			"value": map[string]any{
				"approval_id": takeoverGate.ActionID,
				"session_id":  sweBot.SessionID,
				"decision":    "allow_once",
			},
		},
	})
	dupResp, err := http.Post(srv.URL+"/webhooks/feishu/card", "application/json", bytes.NewReader(dupCardBody))
	if err != nil {
		t.Fatal(err)
	}
	var dupOut map[string]any
	_ = json.NewDecoder(dupResp.Body).Decode(&dupOut)
	_ = dupResp.Body.Close()
	toastBytes, _ := json.Marshal(dupOut)
	// A takeover is only completed by takeover.release (C2 §2.2 (2)) and has no
	// Feishu card: a forged approval callback on it must not succeed.
	if strings.Contains(string(toastBytes), `"success"`) {
		t.Fatalf("expected a forged Feishu callback for the takeover to fail, got %s", string(toastBytes))
	}
	if a, _ := cp.Agent.Store().GetAction(ctx, takeoverGate.ActionID); a.Status == "pending" || a.Status == "denied" {
		t.Fatalf("expected the takeover action to stay resolved by the release, got %+v", a)
	}
	if sweCalls := m4Inbound(t, cp, sweBot.SessionID, "bot:"+chiefBot.BotID); len(sweCalls) != 1 {
		t.Fatalf("duplicate callback must not re-deliver work, got %q", sweCalls)
	}
}

// m4LatestInbox is the text of the newest inbox entry of a model call, or ""
// when the call follows a tool result.
func m4LatestInbox(req llm.StreamRequest) string {
	for i := len(req.Messages) - 1; i >= 0; i-- {
		m := req.Messages[i]
		if m.Role != llm.RoleUser {
			continue
		}
		var b strings.Builder
		for _, blk := range m.Blocks {
			if blk.Type != "text" {
				return ""
			}
			b.WriteString(blk.Text)
		}
		return b.String()
	}
	return ""
}

// m4Inbound lists the texts a session received from peer.
func m4Inbound(t *testing.T, cp *ControlPlane, sessionID, peer string) []string {
	t.Helper()
	msgs, err := cp.Agent.Store().ListMessages(context.Background(), sessionID, peer, "", 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range msgs {
		if m.Direction == "in" {
			out = append(out, m.Text)
		}
	}
	return out
}
