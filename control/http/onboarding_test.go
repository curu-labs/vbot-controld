package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/policy"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
)

const onboardingGreeting = "你好！我是你的专属 AI 助理，请问想怎么称呼我？"

// onboardingRecordingProvider greets the user with send when an inbox batch
// arrives and ends the run after the tool result. It records the requests that
// opened a batch.
type onboardingRecordingProvider struct {
	mu       sync.Mutex
	requests []llm.StreamRequest
}

func (p *onboardingRecordingProvider) StreamTurn(_ context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	if n := len(req.Messages); n > 0 {
		for _, b := range req.Messages[n-1].Blocks {
			if b.Type == "tool_result" {
				return llm.StreamResult{Text: "greeted"}, nil
			}
		}
	}
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.mu.Unlock()
	args, _ := json.Marshal(map[string]string{"to": "user", "text": onboardingGreeting})
	return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "c_greet", Name: agent.ToolSend, Arguments: args}}}, nil
}

func (p *onboardingRecordingProvider) snapshot() []llm.StreamRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]llm.StreamRequest, len(p.requests))
	copy(out, p.requests)
	return out
}

// onboardingPrompt is the text of the latest message of a request.
func onboardingPrompt(req llm.StreamRequest) string {
	if len(req.Messages) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, b := range req.Messages[len(req.Messages)-1].Blocks {
		sb.WriteString(b.Text)
	}
	return sb.String()
}

func TestOnboarding_DeferredUntilLLMReady_AndOneShotBootstrap(t *testing.T) {
	ctx := context.Background()
	authn := auth.NewAuthenticator("onboarding-secret")
	exp := time.Now().Add(time.Hour).Unix()
	alice := auth.Principal{UserID: "user_alice", ExpUnix: exp}
	aliceTok, _ := authn.SignToken(alice)

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	prov := &onboardingRecordingProvider{}
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("onboarding-vault-key"))
	useTestHub(t, cp, resolveTestHubDir(t))
	handler := cp.Handler()

	// 1. Before the LLM is ready, `GET /api/v1/bots?auto_bootstrap=true` keeps
	// `first_skill` intact and puts nothing in the inbox.
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &listOut)
	if len(listOut.Bots) != 1 {
		t.Fatalf("expected 1 bootstrapped bot, got %d", len(listOut.Bots))
	}
	primary := listOut.Bots[0]
	if primary.FirstSkill != "assistant-getting-started" {
		t.Fatalf("expected deferred first_skill='assistant-getting-started', got %q", primary.FirstSkill)
	}
	if pending, _ := cp.Agent.Store().PendingInbox(ctx, primary.SessionID); len(pending) != 0 {
		t.Fatalf("expected an empty inbox before the LLM is ready, got %+v", pending)
	}
	if len(prov.snapshot()) != 0 {
		t.Fatalf("expected no model call before the LLM is ready, got %d", len(prov.snapshot()))
	}

	// 2. Once the LLM is ready, saving LLM settings resumes the deferred
	// onboarding: a system note asks the employee to load the skill and greet.
	cp.EnableAutoOnboarding = true
	if saveResp := doAPI(t, handler, aliceTok, http.MethodPut, "/api/v1/user/llm", map[string]any{
		"provider_kind": "anthropic",
		"default_model": "claude-sonnet-5.5",
		"enabled":       false,
	}); !saveResp.OK() {
		t.Fatalf("PUT /api/v1/user/llm failed: status=%d body=%s", saveResp.Status, string(saveResp.Body))
	}
	waitFor(t, "onboarding greeting", func() bool { return len(sentToUser(t, cp, primary.SessionID)) == 1 })
	waitSessionIdle(t, cp, primary.SessionID)

	reqs := prov.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("expected 1 onboarding wake, got %d", len(reqs))
	}
	if p := onboardingPrompt(reqs[0]); !strings.Contains(p, `skill_load("assistant-getting-started")`) || !strings.Contains(p, "send") {
		t.Fatalf("expected onboarding note to request skill_load(\"assistant-getting-started\") and send, got %q", p)
	}

	// The system note stays out of the chat view: only the greeting shows.
	msgs, _ := cp.Agent.Store().ListMessages(ctx, primary.SessionID, agent.SenderUser, "", 0, 10)
	if len(msgs) != 1 || msgs[0].Direction != "out" || msgs[0].Text != onboardingGreeting {
		t.Fatalf("expected the chat view to hold only the greeting, got %+v", msgs)
	}

	// `first_skill` was claimed and cleared; saving the settings again does
	// not re-run onboarding.
	var listAfterOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	doAPI(t, handler, aliceTok, http.MethodGet, "/api/v1/bots", nil).Decode(t, &listAfterOut)
	if listAfterOut.Bots[0].FirstSkill != "" {
		t.Fatalf("expected first_skill cleared after claim, got %q", listAfterOut.Bots[0].FirstSkill)
	}
	_ = doAPI(t, handler, aliceTok, http.MethodPut, "/api/v1/user/llm", map[string]any{
		"provider_kind": "anthropic",
		"default_model": "claude-sonnet-5.5",
		"enabled":       false,
	})
	if pending, _ := cp.Agent.Store().PendingInbox(ctx, primary.SessionID); len(pending) != 0 {
		t.Fatalf("expected one-shot onboarding not to re-deliver, got %+v", pending)
	}
	waitSessionIdle(t, cp, primary.SessionID)
	if len(prov.snapshot()) != 1 {
		t.Fatalf("expected one-shot onboarding not to re-run, got %d wakes", len(prov.snapshot()))
	}

	// 3. Creating a specialist Bot when the LLM is ready starts its onboarding skill.
	var planeBot bot.Bot
	doAPI(t, handler, aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"template_id": "plane-pm",
	}).Decode(t, &planeBot)
	waitFor(t, "plane-pm greeting", func() bool { return len(sentToUser(t, cp, planeBot.SessionID)) == 1 })
	waitSessionIdle(t, cp, planeBot.SessionID)

	reqs = prov.snapshot()
	if len(reqs) != 2 || !strings.Contains(onboardingPrompt(reqs[1]), `skill_load("plane-onboarding")`) {
		t.Fatalf("expected plane-pm onboarding with plane-onboarding, got %d wakes", len(reqs))
	}
}

func TestOnboarding_ActionPreviewPreservesSetupFields(t *testing.T) {
	t.Run("app_connect", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"kind":              "app_connect",
			"app_id":            "builtin-plane",
			"slug":              "plane",
			"title":             "Plane",
			"auth_type":         "token",
			"description":       "Plane 项目管理",
			"token_hint":        "前往 Plane API Tokens 获取",
			"endpoint_url":      "https://mcp.plane.so/mcp",
			"needs_user_client": false,
		})
		pv := (agent.Action{Preview: raw}).PreviewView()
		if pv == nil || pv.Kind != "app_connect" || pv.Slug != "plane" || pv.Title != "Plane" ||
			pv.AuthType != "token" || pv.EndpointURL != "https://mcp.plane.so/mcp" || pv.TokenHint != "前往 Plane API Tokens 获取" {
			t.Fatalf("unexpected app_connect preview: %+v", pv)
		}
	})

	t.Run("app_grant_keeps_public_fields_and_drops_connection_id", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"kind":          "app_grant",
			"connection_id": "conn_secret_1",
			"slug":          "plane",
			"title":         "Plane",
			"bot_id":        "bot_123",
		})
		pv := (agent.Action{Preview: raw}).PreviewView()
		if pv == nil || pv.Kind != "app_grant" || pv.Slug != "plane" || pv.Title != "Plane" || pv.BotID != "bot_123" {
			t.Fatalf("unexpected app_grant preview: %+v", pv)
		}
		wire, _ := json.Marshal(pv)
		if strings.Contains(string(wire), "conn_secret_1") {
			t.Fatalf("connection_id must not leak in wire preview: %s", string(wire))
		}
	})

	t.Run("channel_connect_and_pair", func(t *testing.T) {
		connectRaw, _ := json.Marshal(map[string]any{"kind": "channel_connect", "channel_id": "feishu", "title": "飞书"})
		cpv := (agent.Action{Preview: connectRaw}).PreviewView()
		if cpv == nil || cpv.Kind != "channel_connect" || cpv.ChannelID != "feishu" || cpv.Title != "飞书" {
			t.Fatalf("unexpected channel_connect preview: %+v", cpv)
		}

		pairRaw, _ := json.Marshal(map[string]any{
			"kind":           "channel_pair",
			"channel_id":     "feishu",
			"title":          "飞书",
			"code":           "a1b2c3",
			"instruction":    "在「飞书」机器人私聊发送：绑定 a1b2c3",
			"expires_in_min": 10,
		})
		ppv := (agent.Action{Preview: pairRaw}).PreviewView()
		if ppv == nil || ppv.Kind != "channel_pair" || ppv.ChannelID != "feishu" || ppv.Code != "a1b2c3" ||
			ppv.Instruction != "在「飞书」机器人私聊发送：绑定 a1b2c3" || ppv.ExpiresInMin != 10 {
			t.Fatalf("unexpected channel_pair preview: %+v", ppv)
		}
	})

	t.Run("feishu_connect_and_pair", func(t *testing.T) {
		connectRaw, _ := json.Marshal(map[string]any{"kind": "feishu_connect"})
		cpv := (agent.Action{Preview: connectRaw}).PreviewView()
		if cpv == nil || cpv.Kind != "feishu_connect" {
			t.Fatalf("unexpected feishu_connect preview: %+v", cpv)
		}

		pairRaw, _ := json.Marshal(map[string]any{
			"kind":           "feishu_pair",
			"code":           "a1b2c3",
			"instruction":    "向飞书机器人私聊发送：绑定 a1b2c3",
			"expires_in_min": 10,
		})
		ppv := (agent.Action{Preview: pairRaw}).PreviewView()
		if ppv == nil || ppv.Kind != "feishu_pair" || ppv.Code != "a1b2c3" ||
			ppv.Instruction != "向飞书机器人私聊发送：绑定 a1b2c3" || ppv.ExpiresInMin != 10 {
			t.Fatalf("unexpected feishu_pair preview: %+v", ppv)
		}
	})
}

func TestOnboarding_GrantAndFeishuAutoResolve(t *testing.T) {
	ctx := context.Background()
	h := newM6Harness(t,
		// Turn 1 (plane bot): app_connect with app_id ("builtin-plane")
		toolCallStep(m6ToolCall("call_conn_id", office.ToolAppConnect, `{"app":"builtin-plane"}`)),
		sendStep("请先在下方卡片连接 Plane"),
		sleepStep(),
		// Turn 2 (plane bot): after auto-resolved connect, ask for app_grant
		toolCallStep(m6ToolCall("call_grant_1", office.ToolAppGrant, `{"app":"plane"}`)),
		sendStep("请授权我使用 Plane"),
		sleepStep(),
		// Turn 3 (plane bot): after out-of-band bot.grants.save auto-resolves grant
		sendStep("Plane 授权已完成"),
		sleepStep(),
		// Turn 4 (feishu bot): request_feishu_connect
		toolCallStep(m6ToolCall("call_fs_conn", office.ToolRequestFeishuConnect, `{}`)),
		sendStep("请先在下方卡片连接飞书"),
		sleepStep(),
		// Turn 5 (feishu bot): after channel.feishu.configure with secret
		sendStep("飞书应用已连接"),
		sleepStep(),
	)

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var rpcReq struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpcReq)
		switch rpcReq.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "result": map[string]any{"protocolVersion": "2025-03-26"}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "result": map[string]any{"tools": []any{}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mcpSrv.Close()

	// 1. Plane bot: app_connect called with app_id ("builtin-plane") preserves slug preview and auto-resolves.
	var pmBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name": "Plane 助理测试",
		"role": "general",
	}).Decode(t, &pmBot)

	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+pmBot.SessionID+"/turns", map[string]any{
		"prompt": "帮我连 Plane",
	})
	connAct := m6WaitPendingAction(t, h, pmBot.SessionID, office.ToolAppConnect)
	if pv := connAct.PreviewView(); pv == nil || pv.Kind != "app_connect" || pv.Slug != "plane" || pv.Title != "Plane" || pv.AuthType != "token" {
		t.Fatalf("expected enriched app_connect preview, got %+v", pv)
	}
	waitSessionIdle(t, h.cp, pmBot.SessionID)

	var conn ecosystem.AppConnection
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/apps/catalog/plane/connect", map[string]any{
		"token":        "plane_tok_123",
		"endpoint_url": mcpSrv.URL,
	}).Decode(t, &conn)

	// 2. Auto-resolved app_connect wakes the bot -> bot requests app_grant.
	grantAct := m6WaitPendingAction(t, h, pmBot.SessionID, office.ToolAppGrant)
	if pv := grantAct.PreviewView(); pv == nil || pv.Kind != "app_grant" || pv.Slug != "plane" || pv.Title != "Plane" || pv.BotID != pmBot.BotID {
		t.Fatalf("expected enriched app_grant preview, got %+v", pv)
	}
	waitSessionIdle(t, h.cp, pmBot.SessionID)

	// Out-of-band PUT /api/v1/bots/:id/grants auto-resolves pending app_grant.
	if grantResp := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/bots/"+pmBot.BotID+"/grants", map[string]any{
		"connection_id": conn.ConnectionID,
		"enabled":       true,
	}); !grantResp.OK() {
		t.Fatalf("PUT /api/v1/bots/%s/grants failed: status=%d body=%s", pmBot.BotID, grantResp.Status, string(grantResp.Body))
	}
	m6WaitSent(t, h, pmBot.SessionID, "Plane 授权已完成")
	waitSessionIdle(t, h.cp, pmBot.SessionID)

	// Already-granted app_grant short-circuits with VerdictAllow instead of asking again.
	alice := auth.Principal{UserID: "user_alice"}
	handled, verdict, _, _, err := h.cp.PrepareBotCloudTool(ctx, alice, pmBot.SessionID, pmBot.RunnerID, office.BotRuntimeProfile{BotID: pmBot.BotID, Name: pmBot.Name}, office.ToolAppGrant, json.RawMessage(`{"app":"plane"}`))
	if !handled || err != nil || verdict != policy.VerdictAllow {
		t.Fatalf("expected already-granted app_grant to allow immediately, got handled=%v verdict=%q err=%v", handled, verdict, err)
	}

	// 3. Feishu bot: configure without app_secret must NOT prematurely resolve request_feishu_connect.
	adapter := newMockChannelAdapter("feishu", "飞书")
	adapter.attach(t, h.cp)
	var fsBot bot.Bot
	doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/bots", map[string]any{
		"name": "飞书管家测试",
		"role": "feishu",
	}).Decode(t, &fsBot)
	_ = doAPI(t, h.handler, h.aliceTok, http.MethodPost, "/api/v1/sessions/"+fsBot.SessionID+"/turns", map[string]any{
		"prompt": "连接飞书",
	})
	fsAct := m6WaitPendingAction(t, h, fsBot.SessionID, office.ToolRequestFeishuConnect)
	if pv := fsAct.PreviewView(); pv == nil || pv.Kind != "feishu_connect" {
		t.Fatalf("expected feishu_connect preview, got %+v", pv)
	}
	waitSessionIdle(t, h.cp, fsBot.SessionID)

	if partialCfg := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/channels/feishu", map[string]any{
		"app_id": "cli_test_123",
	}); !partialCfg.OK() {
		t.Fatalf("partial PUT /api/v1/channels/feishu failed: status=%d body=%s", partialCfg.Status, string(partialCfg.Body))
	}
	if stillPending, _ := h.cp.Agent.Store().PendingActions(ctx, fsBot.SessionID); len(stillPending) != 1 {
		t.Fatalf("expected request_feishu_connect to stay pending without app_secret, got %+v", stillPending)
	}

	if fullCfg := doAPI(t, h.handler, h.aliceTok, http.MethodPut, "/api/v1/channels/feishu", map[string]any{
		"app_id":     "cli_test_123",
		"app_secret": "sec_test_xyz",
	}); !fullCfg.OK() {
		t.Fatalf("full PUT /api/v1/channels/feishu failed: status=%d body=%s", fullCfg.Status, string(fullCfg.Body))
	}
	m6WaitSent(t, h, fsBot.SessionID, "飞书应用已连接")
	waitSessionIdle(t, h.cp, fsBot.SessionID)
}
