package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/agent/office"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/transport/response"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestFeishuPushPolicy_DelayedTimeoutDisableAndAway(t *testing.T) {
	ctx := context.Background()

	var mu sync.Mutex
	var pushed []string
	var seq int
	feishuAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/auth/v3/tenant_access_token/internal"):
			response.WriteJSON(w, map[string]any{"code": 0, "tenant_access_token": "tok_test", "expire": 7200})
		case strings.Contains(r.URL.Path, "/im/v1/messages") && r.Method == http.MethodPost:
			var body struct {
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			seq++
			id := "om_push_" + string(rune('0'+seq))
			pushed = append(pushed, body.Content)
			mu.Unlock()
			response.WriteJSON(w, map[string]any{"code": 0, "data": map[string]any{"message_id": id}})
		default:
			response.WriteJSON(w, map[string]any{"code": 0})
		}
	}))
	defer feishuAPI.Close()

	authn := tenant.NewAuthenticator(strings.Repeat("p", 32))
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, noopProvider{}, hub, nil, authn)
	cp.SetVault(vault.New(strings.Repeat("v", 32)))
	tok, _ := authn.SignToken(tenant.Principal{OrgID: "org_a", UserID: "alice", ExpUnix: time.Now().Add(time.Hour).Unix()})
	caller := tenant.Principal{OrgID: "org_a", UserID: "alice"}

	mustAPI := func(method, path string, body any) []byte {
		t.Helper()
		resp := doAPI(t, cp.Handler(), tok, method, path, body)
		if !resp.OK() {
			t.Fatalf("%s %s failed: status=%d body=%s", method, path, resp.Status, string(resp.Body))
		}
		return resp.Body
	}

	// Configure and bind Feishu
	mustAPI(http.MethodPut, "/api/v1/channels/feishu", map[string]any{
		"app_id":       "cli_delay",
		"app_secret":   "sec_delay",
		"api_base_url": feishuAPI.URL,
	})
	var bind struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(mustAPI(http.MethodPost, "/api/v1/channels/feishu/bind-code", nil), &bind)
	if _, ok := cp.Feishu.RedeemBindCode(ctx, bind.Code, "ou_alice"); !ok {
		t.Fatal("RedeemBindCode failed")
	}

	// Default policy: enabled=true, delay=180s
	var st channel.FeishuConfig
	_ = json.Unmarshal(mustAPI(http.MethodGet, "/api/v1/channels/feishu", nil), &st)
	if !st.PushEnabled || st.PushDelaySec != channel.DefaultFeishuPushDelaySec {
		t.Fatalf("unexpected default push policy: enabled=%v delay=%d", st.PushEnabled, st.PushDelaySec)
	}

	// Create bot + session with a desktop user message (user is active in App)
	bots := cp.Bots
	b, err := bots.CreateBot(ctx, caller, "sess_delay_1", bot.CreateBotInput{Name: "首席助理", Role: "chief", RunnerID: "vm-1", IsPrimary: true})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := cp.Agent.Store().CreateSession(ctx, agent.Session{
		SessionID: b.SessionID, OrgID: caller.OrgID, UserID: caller.UserID, BotID: b.BotID, RunnerID: b.RunnerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cp.Agent.Store().AppendMessage(ctx, agent.ChatMessage{
		SessionID: sess.SessionID, Direction: "in", Peer: "user", Text: "帮我运行一下检查",
	})

	pushedCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(pushed)
	}

	// 1. Custom delay = 60s via HTTP
	_ = json.Unmarshal(mustAPI(http.MethodPut, "/api/v1/channels/feishu/push-policy", map[string]any{"push_delay_sec": 60}), &st)
	if !st.PushEnabled || st.PushDelaySec != 60 {
		t.Fatalf("expected delay=60, got %+v", st)
	}

	// 2. Action created while user is in App -> must NOT push immediately
	act1, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: sess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_1", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"ls"}`), Reason: "执行检查命令",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, sess, b.Name, act1)
	if n := pushedCount(); n != 0 {
		t.Fatalf("expected 0 immediate pushes while user in App, got %d", n)
	}

	// 3. Tick before timeout (30s) -> still 0 pushes
	cp.TickScheduler(ctx, time.UnixMilli(act1.CreatedAtMs).Add(30*time.Second))
	if n := pushedCount(); n != 0 {
		t.Fatalf("expected 0 pushes before 60s timeout, got %d", n)
	}

	// 4. Tick after timeout (65s) -> pushes exactly once; another tick does NOT duplicate
	cp.TickScheduler(ctx, time.UnixMilli(act1.CreatedAtMs).Add(65*time.Second))
	if n := pushedCount(); n != 1 {
		t.Fatalf("expected 1 push after 60s timeout, got %d", n)
	}
	cp.TickScheduler(ctx, time.UnixMilli(act1.CreatedAtMs).Add(90*time.Second))
	if n := pushedCount(); n != 1 {
		t.Fatalf("expected no duplicate push on next tick, got %d", n)
	}

	// 5. Action answered in App before timeout -> NEVER pushed even after timeout
	act2, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: sess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_2", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"pwd"}`), Reason: "查看目录",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, sess, b.Name, act2)
	if err := cp.Agent.Store().DecideAction(ctx, act2.ActionID, "denied"); err != nil {
		t.Fatal(err)
	}
	cp.TickScheduler(ctx, time.UnixMilli(act2.CreatedAtMs).Add(120*time.Second))
	if n := pushedCount(); n != 1 {
		t.Fatalf("expected resolved-in-app action to never push to Feishu, got %d", n)
	}

	// 6. Setup action (`app_connect`) must never push even after timeout
	actSetup, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: sess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_setup", ToolName: office.ToolAppConnect,
		Arguments: json.RawMessage(`{"app":"plane"}`), Reason: "连接 Plane",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, sess, b.Name, actSetup)
	cp.TickScheduler(ctx, time.UnixMilli(actSetup.CreatedAtMs).Add(120*time.Second))
	if n := pushedCount(); n != 1 {
		t.Fatalf("expected setup action to never push to Feishu, got %d", n)
	}

	// 7. Disable Feishu push (`push_enabled: false`) -> never pushes even past timeout or in away mode
	_ = json.Unmarshal(mustAPI(http.MethodPut, "/api/v1/channels/feishu/push-policy", map[string]any{"push_enabled": false}), &st)
	if st.PushEnabled {
		t.Fatalf("expected push_enabled=false, got %+v", st)
	}
	mustAPI(http.MethodPut, "/api/v1/channels/feishu/away", map[string]any{"away": true})
	act3, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: sess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_3", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"uname -a"}`), Reason: "禁用推送测试",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, sess, b.Name, act3)
	cp.TickScheduler(ctx, time.UnixMilli(act3.CreatedAtMs).Add(300*time.Second))
	if n := pushedCount(); n != 1 {
		t.Fatalf("expected 0 new pushes when push_enabled=false, got %d", n)
	}

	// 8. Re-enable push while away=true -> ActionCreated pushes immediately
	_ = json.Unmarshal(mustAPI(http.MethodPut, "/api/v1/channels/feishu/push-policy", map[string]any{"push_enabled": true}), &st)
	act4, err := cp.Agent.Store().CreateAction(ctx, agent.Action{
		SessionID: sess.SessionID, Kind: agent.ActionApproval, ToolCallID: "tc_4", ToolName: "Bash",
		Arguments: json.RawMessage(`{"command":"whoami"}`), Reason: "外出模式立即推送",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp.ActionCreated(ctx, sess, b.Name, act4)
	if n := pushedCount(); n != 2 {
		t.Fatalf("expected immediate push when away=true and push_enabled=true, got %d", n)
	}
}
