package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

// An AskUserQuestion reaches Feishu as a form card, a 2.0 form submission
// answers it by question id, and the card closes; a second submission is a
// no-op.
func TestFeishuQuestionFormCard(t *testing.T) {
	var mu sync.Mutex
	var pushed, patched []string
	feishuAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/tenant_access_token/internal"):
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "tenant_access_token": "t", "expire": 7200})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/im/v1/messages"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if body["msg_type"] == "interactive" {
				pushed = append(pushed, body["content"])
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"message_id": "om_q_1"}})
		case r.Method == http.MethodPatch:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			patched = append(patched, body["content"])
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer feishuAPI.Close()

	var answeredMu sync.Mutex
	var answered string
	prov := scriptedBotProvider{fn: func(req llm.StreamRequest) llm.StreamResult {
		last := m4LatestInbox(req)
		switch {
		case strings.Contains(last, "用户回答了你的问题"):
			answeredMu.Lock()
			answered = last
			answeredMu.Unlock()
			return llm.StreamResult{Text: "(ok)"}
		case strings.Contains(last, "定上线时间"):
			return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "c_ask", Name: agent.ToolAskUserQuestion, Arguments: json.RawMessage(`{"questions":[
				{"id":"env","question":"先上哪个环境？","input_type":"single_select","options":[{"label":"预发"},{"label":"生产"}]},
				{"id":"day","question":"哪天上线？","input_type":"date"}]}`)}}}
		}
		return llm.StreamResult{Text: "(idle)"}
	}}
	authn := tenant.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("feishu-question-key"))
	cp.FeishuHTTPClient = feishuAPI.Client()
	cp.HubDir = resolveTestHubDir(t)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	rpc := func(method string, params any) json.RawMessage {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "1", "method": method, "params": params})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer acme:fq-user")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var env struct {
			Result json.RawMessage    `json:"result"`
			Error  *protocol.RpcError `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&env)
		if env.Error != nil {
			t.Fatalf("%s: %+v", method, env.Error)
		}
		return env.Result
	}
	post := func(path string, v any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(v)
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	var list struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(rpc("bot.list", map[string]any{"auto_bootstrap": true}), &list)
	chief := list.Bots[0]
	rpc("channel.feishu.configure", map[string]any{"app_id": "cli_fq", "app_secret": "s", "api_base_url": feishuAPI.URL})
	var bind struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rpc("channel.feishu.bind_code", map[string]any{}), &bind)
	feishuText := func(id, text string) {
		content, _ := json.Marshal(map[string]string{"text": text})
		post("/webhooks/feishu/events", map[string]any{
			"header": map[string]any{"event_id": id, "event_type": "im.message.receive_v1", "app_id": "cli_fq"},
			"event": map[string]any{
				"sender":  map[string]any{"sender_id": map[string]any{"open_id": "ou_fq"}},
				"message": map[string]any{"chat_type": "p2p", "message_type": "text", "content": string(content)},
			},
		})
	}
	feishuText("ev_bind", "绑定 "+bind.Code)
	feishuText("ev_ask", "帮我定上线时间")

	var actionID string
	waitFor(t, "the question card", func() bool {
		acts, _ := cp.Agent.Store().PendingActions(context.Background(), chief.SessionID)
		mu.Lock()
		defer mu.Unlock()
		if len(acts) == 1 && len(pushed) > 0 {
			actionID = acts[0].ActionID
			return true
		}
		return false
	})
	mu.Lock()
	card := pushed[len(pushed)-1]
	mu.Unlock()
	if !strings.Contains(card, `"schema":"2.0"`) || !strings.Contains(card, `"date_picker"`) || !strings.Contains(card, `"select_static"`) {
		t.Fatalf("question card %s", card)
	}

	submit := func(form map[string]any) map[string]any {
		return post("/webhooks/feishu/card", map[string]any{
			"schema": "2.0",
			"header": map[string]any{"event_type": "card.action.trigger"},
			"event": map[string]any{"action": map[string]any{
				"value":      map[string]any{"question_id": actionID, "session_id": chief.SessionID},
				"form_value": form,
			}},
		})
	}
	toast := func(out map[string]any) string {
		raw, _ := json.Marshal(out["toast"])
		return string(raw)
	}
	// A required question left empty is refused and the action stays pending.
	if got := toast(submit(map[string]any{"q0": "1"})); !strings.Contains(got, "warning") || !strings.Contains(got, "哪天上线") {
		t.Fatalf("incomplete form: %s", got)
	}
	if got := toast(submit(map[string]any{"q0": "1", "q1": "2026-12-15 +0800"})); !strings.Contains(got, "success") {
		t.Fatalf("submit: %s", got)
	}
	waitFor(t, "the employee to get the answers", func() bool {
		answeredMu.Lock()
		defer answeredMu.Unlock()
		return answered != ""
	})
	if !strings.Contains(answered, "先上哪个环境？ → 生产") || !strings.Contains(answered, "哪天上线？ → 2026-12-15") {
		t.Fatalf("answers %q", answered)
	}
	mu.Lock()
	closed := len(patched) == 1 && strings.Contains(patched[0], `"schema":"2.0"`) && strings.Contains(patched[0], "已在飞书端处理（已回答）")
	mu.Unlock()
	if !closed {
		t.Fatalf("card not closed: %v", patched)
	}
	if got := toast(submit(map[string]any{"q0": "0", "q1": "2026-12-16 +0800"})); !strings.Contains(got, "info") {
		t.Fatalf("second submission: %s", got)
	}
	var answeredEv api.QuestionAnswered
	evs, _ := cp.Agent.Store().ListEventsSince(context.Background(), chief.SessionID, 0)
	for _, e := range evs {
		if e.Kind == api.EventQuestionAnswered {
			_ = json.Unmarshal(e.Payload, &answeredEv)
		}
	}
	if answeredEv.Via != api.ViaFeishu || answeredEv.Answers["env"] != "生产" {
		t.Fatalf("question_answered %+v", answeredEv)
	}
}
