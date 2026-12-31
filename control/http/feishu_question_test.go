package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/channel"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
)

// An AskUserQuestion reaches the registered channel adapter via HMAC-signed
// /v1/outbound/push_question, an inbound /channel-gateway/:channel/inbound/question
// submission answers it by question id, and controld closes the card via
// /v1/outbound/resolve_card; a second submission is a safe no-op.
func TestFeishuQuestionFormCard(t *testing.T) {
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
	authn := auth.NewAuthenticator("")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("feishu-question-key"))
	useTestHub(t, cp, resolveTestHubDir(t))
	adapter := newMockChannelAdapter("feishu", "飞书")
	adapter.attach(t, cp)

	handler := cp.Handler()
	apiCall := func(method, path string, body any) []byte {
		t.Helper()
		res := doAPI(t, handler, userToken(t, cp, "fq-user"), method, path, body)
		if !res.OK() {
			t.Fatalf("%s %s: status=%d body=%s", method, path, res.Status, string(res.Body))
		}
		return res.Body
	}

	var list struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(apiCall(http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil), &list)
	chief := list.Bots[0]
	apiCall(http.MethodPut, "/api/v1/channels/feishu", map[string]any{"app_id": "cli_fq", "app_secret": "s"})
	var bind struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(apiCall(http.MethodPost, "/api/v1/channels/feishu/bind-code", nil), &bind)

	if rec := adapter.postInbound(handler, "redeem-bind-code", channel.InboundRedeemBindCodeRequest{
		InstallID:      "cli_fq",
		ExternalUserID: "ou_fq",
		Code:           bind.Code,
	}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("redeem bind code: %d %s", rec.Code, rec.Body.String())
	}
	if rec := adapter.postInbound(handler, "message", channel.InboundMessageRequest{
		InstallID:       "cli_fq",
		ExternalEventID: "ev_ask",
		ExternalUserID:  "ou_fq",
		Text:            "帮我定上线时间",
	}); rec.Code != http.StatusOK {
		t.Fatalf("inbound message: %d %s", rec.Code, rec.Body.String())
	}

	var actionID string
	waitFor(t, "the question card pushed to adapter", func() bool {
		acts, _ := cp.Agent.Store().PendingActions(context.Background(), chief.SessionID)
		if len(acts) == 1 && adapter.questionCount() > 0 {
			actionID = acts[0].ActionID
			return true
		}
		return false
	})

	qs := adapter.snapshotQuestions()
	lastQ := qs[len(qs)-1]
	if lastQ.ActionID != actionID || len(lastQ.Questions) != 2 ||
		lastQ.Questions[0].InputType != api.InputSingleSelect ||
		lastQ.Questions[1].InputType != api.InputDate {
		t.Fatalf("unexpected pushed question payload: %+v", lastQ)
	}

	// A required question left empty is refused (400) and the action stays pending.
	if rec := adapter.postInbound(handler, "question", channel.InboundQuestionRequest{
		InstallID:      "cli_fq",
		ExternalUserID: "ou_fq",
		ActionID:       actionID,
		SessionID:      chief.SessionID,
		Answers:        map[string]string{"env": "生产"},
	}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "day") {
		t.Fatalf("incomplete answers = %d %s", rec.Code, rec.Body.String())
	}

	// Complete answers resolve the question and wake the employee.
	if rec := adapter.postInbound(handler, "question", channel.InboundQuestionRequest{
		InstallID:      "cli_fq",
		ExternalUserID: "ou_fq",
		ActionID:       actionID,
		SessionID:      chief.SessionID,
		Answers:        map[string]string{"env": "生产", "day": "2026-12-15"},
	}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"answered"`) {
		t.Fatalf("complete answers = %d %s", rec.Code, rec.Body.String())
	}

	waitFor(t, "the employee to get the answers", func() bool {
		answeredMu.Lock()
		defer answeredMu.Unlock()
		return answered != ""
	})
	if !strings.Contains(answered, "先上哪个环境？ → 生产") || !strings.Contains(answered, "哪天上线？ → 2026-12-15") {
		t.Fatalf("answers %q", answered)
	}

	resolved := adapter.snapshotResolved()
	if len(resolved) != 1 || resolved[0].ActionID != actionID || !strings.Contains(resolved[0].Note, "已在飞书端处理（已回答）") {
		t.Fatalf("card not closed via /v1/outbound/resolve_card: %+v", resolved)
	}

	// Second submission is a safe no-op.
	if rec := adapter.postInbound(handler, "question", channel.InboundQuestionRequest{
		InstallID:      "cli_fq",
		ExternalUserID: "ou_fq",
		ActionID:       actionID,
		SessionID:      chief.SessionID,
		Answers:        map[string]string{"env": "预发", "day": "2026-12-16"},
	}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"already_handled":true`) {
		t.Fatalf("second submission: %d %s", rec.Code, rec.Body.String())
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
