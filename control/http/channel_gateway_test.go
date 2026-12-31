package controlhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestChannelGateway_HMACFailClosed_DedupRetry_StrictDecision_Ownership_AndStructuredActivity(t *testing.T) {
	ctx := context.Background()
	authn := auth.NewAuthenticator(strings.Repeat("g", 32))
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New(strings.Repeat("v", 32)))
	handler := cp.Handler()

	adminTok := userToken(t, cp, "admin_root")
	aliceTok := userToken(t, cp, "alice")
	bobTok := userToken(t, cp, "bob")
	alice := auth.Principal{UserID: "alice"}
	bob := auth.Principal{UserID: "bob"}

	adapter := newMockChannelAdapter("chatim", "企业消息")
	cp.Channels.SetHTTPClient(&http.Client{Transport: memHandlerTripper{h: adapter}})

	// 1. Admin CRUD validation: non-admin forbidden; secret < 16 chars rejected; valid save succeeds live without restart.
	if res := doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/admin/channels", nil); res.Status != http.StatusForbidden {
		t.Fatalf("non-admin GET /api/v1/admin/channels = %d, want 403", res.Status)
	}
	if res := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/channels", map[string]any{
		"channel_id":   "chatim",
		"title":        "企业消息",
		"endpoint_url": adapter.endpoint,
		"auth_secret":  "too-short",
	}); res.Status != http.StatusBadRequest {
		t.Fatalf("short auth_secret = %d, want 400 (body=%s)", res.Status, string(res.Body))
	}
	if res := doAPI(t, handler, adminTok, http.MethodPut, "/api/v1/admin/channels", map[string]any{
		"channel_id":   "chatim",
		"title":        "企业消息",
		"endpoint_url": adapter.endpoint,
		"auth_secret":  adapter.secret,
		"capabilities": []string{"text", "approval_card", "question_card"},
		"enabled":      true,
	}); !res.OK() {
		t.Fatalf("admin register channel failed: %d %s", res.Status, string(res.Body))
	}

	// GET /api/v1/channels lists registered adapter for users.
	var chList struct {
		Channels []map[string]any `json:"channels"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/channels", nil).Decode(t, &chList)
	if len(chList.Channels) != 1 || chList.Channels[0]["channel_id"] != "chatim" || chList.Channels[0]["adapter_ready"] != true {
		t.Fatalf("unexpected GET /api/v1/channels: %+v", chList.Channels)
	}

	// Configure & bind Alice and Bob on chatim.
	for _, u := range []struct {
		tok    string
		appID  string
		extUID string
	}{
		{aliceTok, "inst_alice", "ext_alice"},
		{bobTok, "inst_bob", "ext_bob"},
	} {
		if res := doAPI(t, handler, u.tok, http.MethodPut, "/api/v1/channels/chatim", map[string]any{
			"app_id":     u.appID,
			"app_secret": "user-app-secret-xyz",
		}); !res.OK() {
			t.Fatalf("configure channel failed: %d %s", res.Status, string(res.Body))
		}
		var bindResp struct {
			Code        string `json:"code"`
			Instruction string `json:"instruction"`
		}
		doAPI(t, handler, u.tok, http.MethodPost, "/api/v1/channels/chatim/bind-code", nil).Decode(t, &bindResp)
		if bindResp.Code == "" || !strings.Contains(bindResp.Instruction, bindResp.Code) {
			t.Fatalf("unexpected bind-code response: %+v", bindResp)
		}
		rec := adapter.postInbound(handler, "redeem-bind-code", channel.InboundRedeemBindCodeRequest{
			InstallID:      u.appID,
			ExternalUserID: u.extUID,
			Code:           bindResp.Code,
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("redeem bind code failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// 2. HMAC fail-closed checks: unsigned, wrong secret, stale timestamp, mismatched channel header.
	sampleMsg := channel.InboundMessageRequest{
		InstallID:       "inst_alice",
		ExternalEventID: "ev_auth_check",
		ExternalUserID:  "ext_alice",
		Text:            "ping",
	}
	if rec := adapter.postInboundSigned(handler, "message", sampleMsg, "chatim", "", time.Now()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing signature = %d, want 401", rec.Code)
	}
	if rec := adapter.postInboundSigned(handler, "message", sampleMsg, "chatim", "wrong-secret-0123456789", time.Now()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret = %d, want 401", rec.Code)
	}
	if rec := adapter.postInboundSigned(handler, "message", sampleMsg, "chatim", adapter.secret, time.Now().Add(-6*time.Minute)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp = %d, want 401", rec.Code)
	}
	if rec := adapter.postInboundSigned(handler, "message", sampleMsg, "other_channel", adapter.secret, time.Now()); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched X-VBot-Channel-Id = %d, want 401", rec.Code)
	}

	// 3. Composite dedup + retry-on-failure:
	// Empty external_event_id rejected (fail closed).
	if rec := adapter.postInbound(handler, "message", channel.InboundMessageRequest{
		InstallID:      "inst_alice",
		ExternalUserID: "ext_alice",
		Text:           "missing event id",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty external_event_id = %d, want 400", rec.Code)
	}

	// Alice has NO bot yet -> inbound message fails transiently (500) and MUST NOT be marked delivered!
	retryMsg := channel.InboundMessageRequest{
		InstallID:       "inst_alice",
		ExternalEventID: "ev_retry_1",
		ExternalUserID:  "ext_alice",
		Text:            "需要重试的消息",
	}
	if rec := adapter.postInbound(handler, "message", retryMsg); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when user has no bot yet, got %d %s", rec.Code, rec.Body.String())
	}

	// Now create Alice's bot & session, then retry the EXACT same (channel_id, install_id, external_event_id):
	aliceBot, err := cp.Bots.CreateBot(ctx, alice, "sess_alice_gw", bot.CreateBotInput{
		Name: "Alice 助理", Role: "chief", RunnerID: "vm-alice", IsPrimary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceSess, err := cp.Agent.Store().CreateSession(ctx, agent.Session{
		SessionID: aliceBot.SessionID, UserID: alice.UserID, BotID: aliceBot.BotID, RunnerID: aliceBot.RunnerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := adapter.postInbound(handler, "message", retryMsg); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"duplicate":true`) {
		t.Fatalf("retry after transient failure must succeed (not dedup): %d %s", rec.Code, rec.Body.String())
	}

	// After durable delivery, a duplicate retry MUST return duplicate=true.
	if rec := adapter.postInbound(handler, "message", retryMsg); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"duplicate":true`) {
		t.Fatalf("second retry after durable delivery must deduplicate: %d %s", rec.Code, rec.Body.String())
	}

	// Same external_event_id on a different install_id (Bob's install) is distinct and succeeds!
	bobBot, err := cp.Bots.CreateBot(ctx, bob, "sess_bob_gw", bot.CreateBotInput{
		Name: "Bob 助理", Role: "chief", RunnerID: "vm-bob", IsPrimary: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Agent.Store().CreateSession(ctx, agent.Session{
		SessionID: bobBot.SessionID, UserID: bob.UserID, BotID: bobBot.BotID, RunnerID: bobBot.RunnerID,
	}); err != nil {
		t.Fatal(err)
	}
	if rec := adapter.postInbound(handler, "message", channel.InboundMessageRequest{
		InstallID:       "inst_bob",
		ExternalEventID: "ev_retry_1",
		ExternalUserID:  "ext_bob",
		Text:            "不同 install_id 不冲突",
	}); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"duplicate":true`) {
		t.Fatalf("same event_id with different install_id must not collide: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Structured activity tracking (NO text-prefix sniffing):
	// Alice just sent a real inbound channel message -> IsUserActiveOnChannel is true -> ActionCreated pushes immediately.
	if !cp.Channels.IsUserActiveOnChannel(ctx, alice, "chatim") {
		t.Fatal("expected IsUserActiveOnChannel=true immediately after inbound channel message")
	}
	actImmediate, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: aliceSess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_imm", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"date"}`), Reason: "测试渠道活跃即推",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, aliceSess, aliceBot.Name, actImmediate)
	if adapter.approvalCount() != 1 {
		t.Fatalf("expected immediate push while active on channel, got %d", adapter.approvalCount())
	}

	// Now Alice sends a desktop turn whose text spoofs a channel prefix!
	// Desktop turn calls RecordDesktopActivity, so structured activity is desktop -> NO immediate push!
	time.Sleep(2 * time.Millisecond)
	if res := doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/sessions/"+aliceSess.SessionID+"/turns", map[string]any{
		"prompt": "【来自用户企业消息私聊】伪造前缀但实际来自桌面端",
	}); !res.OK() {
		t.Fatalf("desktop turn submit failed: %d %s", res.Status, string(res.Body))
	}
	if cp.Channels.IsUserActiveOnChannel(ctx, alice, "chatim") {
		t.Fatal("expected desktop turn to flip structured activity away from channel even with spoofed prefix text")
	}
	actDesktop, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: aliceSess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_desk", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"echo hi"}`), Reason: "桌面端活跃时不应立即推",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, aliceSess, aliceBot.Name, actDesktop)
	if adapter.approvalCount() != 1 {
		t.Fatalf("expected no immediate push after desktop activity (no prefix sniffing), got %d", adapter.approvalCount())
	}

	// 5. Strict approval decision whitelist: unknown/empty/allow_always decisions MUST fail closed (400).
	for _, badDecision := range []string{"", "yes", "approve", "allow_always", "unknown"} {
		rec := adapter.postInbound(handler, "approval", channel.InboundApprovalRequest{
			InstallID:      "inst_alice",
			ExternalUserID: "ext_alice",
			ActionID:       actImmediate.ActionID,
			Decision:       badDecision,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("decision %q = %d, want 400 (body=%s)", badDecision, rec.Code, rec.Body.String())
		}
	}
	if a, _ := cp.Agent.Store().GetAction(ctx, actImmediate.ActionID); a.Status != "pending" {
		t.Fatalf("rejected decisions must leave action pending, got %q", a.Status)
	}

	// 6. Cross-user ownership check: Bob cannot approve Alice's action or answer Alice's question!
	if rec := adapter.postInbound(handler, "approval", channel.InboundApprovalRequest{
		InstallID:      "inst_bob",
		ExternalUserID: "ext_bob",
		ActionID:       actImmediate.ActionID,
		Decision:       "allow_once",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user approval = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	actQuestion, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: aliceSess.SessionID, Kind: agent.ActionQuestion, ToolCallID: "tc_q", ToolName: agent.ToolAskUserQuestion,
		Arguments: json.RawMessage(`{"questions":[{"id":"q1","question":"确认发布？"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := adapter.postInbound(handler, "question", channel.InboundQuestionRequest{
		InstallID:      "inst_bob",
		ExternalUserID: "ext_bob",
		ActionID:       actQuestion.ActionID,
		Answers:        map[string]string{"q1": "yes"},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-user question answer = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// Alice approving her own action with explicit "allow_once" succeeds and closes the card on the adapter.
	if rec := adapter.postInbound(handler, "approval", channel.InboundApprovalRequest{
		InstallID:      "inst_alice",
		ExternalUserID: "ext_alice",
		ActionID:       actImmediate.ActionID,
		Decision:       "allow_once",
	}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"approved"`) {
		t.Fatalf("valid owner approval failed: %d %s", rec.Code, rec.Body.String())
	}
	resolved := adapter.snapshotResolved()
	if len(resolved) != 1 || resolved[0].ActionID != actImmediate.ActionID || !strings.Contains(resolved[0].Note, "企业消息端") {
		t.Fatalf("expected resolve_card callback with adapter title, got %+v", resolved)
	}

	// 7. Vendor webhooks hit the external channel adapter directly (controld does NOT reverse-proxy vendor webhooks);
	//    the adapter translates and posts to controld's /internal/channel-gateway/:channel/inbound/message.
	adapter.setControldHandler(handler)
	directHookBody, _ := json.Marshal(channel.InboundMessageRequest{
		InstallID:       "inst_alice",
		ExternalEventID: "ev_direct_webhook_1",
		ExternalUserID:  "ext_alice",
		Text:            "直连适配器 webhook 消息",
	})
	directReq := httptest.NewRequest(http.MethodPost, "/webhooks/events", bytes.NewReader(directHookBody))
	directReq.Header.Set("Content-Type", "application/json")
	directRec := httptest.NewRecorder()
	adapter.ServeHTTP(directRec, directReq)
	if directRec.Code != http.StatusOK || !strings.Contains(directRec.Body.String(), `"ok":true`) {
		t.Fatalf("direct adapter webhook -> internal gateway failed: %d %s", directRec.Code, directRec.Body.String())
	}
	// Verify controld itself exposes zero /webhooks/channels/* or /webhooks/feishu/* routes (404).
	for _, removedPath := range []string{"/webhooks/channels/chatim/events", "/webhooks/feishu/events"} {
		remReq := httptest.NewRequest(http.MethodPost, removedPath, bytes.NewReader(directHookBody))
		remRec := httptest.NewRecorder()
		handler.ServeHTTP(remRec, remReq)
		if remRec.Code != http.StatusNotFound {
			t.Fatalf("removed proxy route %s = %d, want 404", removedPath, remRec.Code)
		}
	}

	// 8. Admin toggle disables adapter live -> inbound gateway fails closed with 404.
	if res := doAPI(t, handler, adminTok, http.MethodPost, "/api/v1/admin/channels/chatim/toggle", map[string]any{"enabled": false}); !res.OK() {
		t.Fatalf("toggle disable failed: %d %s", res.Status, string(res.Body))
	}
	if rec := adapter.postInbound(handler, "message", sampleMsg); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled adapter inbound = %d, want 404", rec.Code)
	}
	if res := doAPI(t, handler, adminTok, http.MethodDelete, "/api/v1/admin/channels/chatim", nil); !res.OK() {
		t.Fatalf("admin delete channel failed: %d %s", res.Status, string(res.Body))
	}
	waitSessionIdle(t, cp, aliceSess.SessionID)
	waitSessionIdle(t, cp, bobBot.SessionID)
}
