package transport

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

// modelRecordingProvider records the model of every call. It answers a fresh
// inbox batch with a send to the user and ends the run after the tool result.
type modelRecordingProvider struct {
	mu     sync.Mutex
	models []string
}

func (m *modelRecordingProvider) StreamTurn(_ context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	m.mu.Lock()
	m.models = append(m.models, req.Model)
	m.mu.Unlock()
	if n := len(req.Messages); n > 0 {
		for _, b := range req.Messages[n-1].Blocks {
			if b.Type == "tool_result" {
				return llm.StreamResult{Text: "ok"}, nil
			}
		}
	}
	args, _ := json.Marshal(map[string]string{"to": "user", "text": "ok"})
	return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "c_send_ok", Name: agent.ToolSend, Arguments: args}}}, nil
}

func (m *modelRecordingProvider) recordedModels() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.models))
	copy(out, m.models)
	return out
}

func TestAccountModelIgnoresLegacySessionAndBotOverrides(t *testing.T) {
	authn := tenant.NewAuthenticator("model-sync-secret")
	exp := time.Now().Add(time.Hour).Unix()
	aliceTok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: exp})

	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	prov := &modelRecordingProvider{}
	cp := newTestCP(t, prov, hub, nil, authn)
	cp.SetVault(vault.New("model-sync-vault-key"))
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(context.Background(), true); err != nil {
		t.Fatalf("SyncHub failed: %v", err)
	}
	handler := cp.Handler()

	// 1. Bootstrap primary Bot (model starts empty: use system/user default).
	listResp := callRPC(t, handler, aliceTok, "bot.list", map[string]any{"auto_bootstrap": true})
	if listResp.Error != nil {
		t.Fatalf("bot.list failed: %+v", listResp.Error)
	}
	var listOut struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(listResp.Result, &listOut)
	if len(listOut.Bots) == 0 {
		t.Fatalf("expected bootstrapped bot")
	}
	primary := listOut.Bots[0]
	var wire struct {
		Bots []map[string]any `json:"bots"`
	}
	if err := json.Unmarshal(listResp.Result, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire.Bots[0]["model"]; ok {
		t.Fatal("bot.list exposed legacy model")
	}
	waitSessionIdle(t, cp, primary.SessionID)

	// submit sends a message and returns the models of the calls it caused.
	submit := func(prompt string) []string {
		t.Helper()
		before := len(prov.recordedModels())
		sent := len(sentToUser(t, cp, primary.SessionID))
		resp := callRPC(t, handler, aliceTok, "turn.submit", map[string]any{"session_id": primary.SessionID, "prompt": prompt})
		if resp.Error != nil {
			t.Fatalf("turn.submit %q failed: %+v", prompt, resp.Error)
		}
		waitFor(t, "reply to "+prompt, func() bool { return len(sentToUser(t, cp, primary.SessionID)) > sent })
		waitSessionIdle(t, cp, primary.SessionID)
		models := prov.recordedModels()[before:]
		if len(models) == 0 {
			t.Fatalf("no model call for %q", prompt)
		}
		return models
	}
	assertModel := func(models []string, want string) {
		t.Helper()
		for _, m := range models {
			if m != want {
				t.Fatalf("expected every call to use %q, got %v", want, models)
			}
		}
	}

	// 2. Save user default_model WITHOUT enabling custom BYOK provider. On the
	// platform gateway it is stored under its catalogue ID.
	saveResp := callRPC(t, handler, aliceTok, "user.llm.save", map[string]any{
		"provider_kind": "openai",
		"default_model": "claude-sonnet-5-5",
		"enabled":       false,
	})
	if saveResp.Error != nil {
		t.Fatalf("user.llm.save failed: %+v", saveResp.Error)
	}
	assertModel(submit("hello with user default model"), "claude-sonnet-5.5")

	// 3. The chat cannot pick a model any more (session.set_model is removed);
	// stale values in upgraded databases cannot override the account route.
	if resp := callRPC(t, handler, aliceTok, "session.set_model", map[string]any{"session_id": primary.SessionID, "model": "claude-opus-5.5"}); resp.Error == nil || resp.Error.Code != api.CodeMethodNotFound {
		t.Fatalf("expected session.set_model to be removed (-32601), got %+v", resp.Error)
	}
	if resp := callRPC(t, handler, aliceTok, "bot.update", map[string]any{"bot_id": primary.BotID, "model": "claude-opus-5.5"}); resp.Error == nil || resp.Error.Code != api.CodeInvalidParams {
		t.Fatalf("bot model override accepted: %+v", resp)
	}
	gdb := cp.Agent.Store().GORM()
	for _, table := range []string{"bots", "agent_sessions"} {
		if err := gdb.Table(table).Where("session_id = ?", primary.SessionID).Update("model", "old-gateway-only").Error; err != nil {
			t.Fatal(err)
		}
	}
	assertModel(submit("hello after legacy import"), "claude-sonnet-5.5")
}
