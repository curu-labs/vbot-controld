package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/api"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/runner/protocol"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestLLMReadinessForDesktop(t *testing.T) {
	for _, platform := range []bool{false, true} {
		h := newM6Harness(t)
		key := ""
		if platform {
			key = "platform-test-key"
		}
		h.cp.Provider = llm.NewOpenAI("", key)
		check := func(method string, args map[string]any, want bool) {
			t.Helper()
			res := callRPC(t, h.handler, h.aliceTok, method, args)
			var cfg struct {
				Ready *bool `json:"llm_ready"`
			}
			if res.Error != nil || json.Unmarshal(res.Result, &cfg) != nil || cfg.Ready == nil || *cfg.Ready != want {
				t.Fatalf("platform=%v %s: expected llm_ready=%v, got %s (%v)", platform, method, want, res.Result, res.Error)
			}
		}
		check("user.llm.get", nil, platform)
		check("user.llm.save", map[string]any{"enabled": true, "provider_kind": "openai", "api_key": "own-test-key"}, false)
		check("user.llm.save", map[string]any{"enabled": true, "provider_kind": "openai", "default_model": "user-model"}, true)
		check("user.llm.get", nil, true)
		check("user.llm.save", map[string]any{"enabled": false, "provider_kind": "openai"}, platform)
		check("user.llm.get", nil, platform)
	}
}

// Only the account gateway accepts a model. Legacy bot overrides are rejected.
func TestPlatformModelCatalogue(t *testing.T) {
	authn := tenant.NewAuthenticator("catalogue-secret")
	tok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: time.Now().Add(time.Hour).Unix()})
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, &modelRecordingProvider{}, hub, nil, authn)
	cp.SetVault(vault.New("catalogue-vault-key"))
	cp.AllowPrivateEndpoints = true // the user's gateway below is an httptest server
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	h := cp.Handler()
	call := func(method string, params map[string]any) protocol.RawFrame {
		t.Helper()
		return callRPC(t, h, tok, method, params)
	}
	refused := func(what string, resp protocol.RawFrame) {
		t.Helper()
		if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams || resp.Error.Message == "" {
			t.Fatalf("%s: want an invalid-params error, got %+v", what, resp.Error)
		}
	}

	var cat ModelCatalogResult
	resp := call("llm.models", nil)
	if resp.Error != nil || json.Unmarshal(resp.Result, &cat) != nil {
		t.Fatalf("llm.models = %+v", resp)
	}
	if cat.DefaultModel != DefaultPlatformModel || len(cat.Models) != len(DefaultPlatformModels()) || cat.Models[0].ContextWindow == 0 || cat.Models[0].Tier == "" {
		t.Fatalf("llm.models = %+v", cat)
	}

	var list struct {
		Bots []bot.Bot `json:"bots"`
	}
	_ = json.Unmarshal(call("bot.list", map[string]any{"auto_bootstrap": true}).Result, &list)
	primary := list.Bots[0]

	if resp := call("session.set_model", map[string]any{"session_id": primary.SessionID, "model": "claude-haiku-5.5"}); resp.Error == nil || resp.Error.Code != api.CodeMethodNotFound {
		t.Fatalf("session.set_model: want -32601, got %+v", resp.Error)
	}
	refused("bot.create", call("bot.create", map[string]any{"name": "B", "model": "default"}))
	refused("bot.update", call("bot.update", map[string]any{"bot_id": primary.BotID, "model": "gpt-4.1"}))
	refused("user.llm.save", call("user.llm.save", map[string]any{"provider_kind": "openai", "default_model": "gpt-4.1", "enabled": false}))

	refused("bot.update catalog model", call("bot.update", map[string]any{"bot_id": primary.BotID, "model": "Claude-Opus-5-5"}))

	// On the user's own gateway any model goes.
	byok := httptest.NewServer(http.NotFoundHandler())
	defer byok.Close()
	if resp := call("user.llm.save", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "api_key": "sk-own", "context_window": 32768, "default_model": "deepseek-v4.1-flash", "enabled": true}); resp.Error != nil {
		t.Fatalf("user.llm.save with an own gateway: %+v", resp.Error)
	}
	refused("bot.update own model", call("bot.update", map[string]any{"bot_id": primary.BotID, "model": "deepseek-v4.1-flash"}))
	meta, err := cp.Agent.Store().GetSession(t.Context(), primary.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := cp.gateway(t.Context(), meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []llm.Purpose{llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory} {
		if got := gateway.models[purpose]; got.ID != "deepseek-v4.1-flash" || got.ContextWindow != 32768 {
			t.Fatalf("%s routed to %+v", purpose, got)
		}
	}
	// Turning the own gateway off with a model only it serves is refused.
	refused("user.llm.save disabling", call("user.llm.save", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "default_model": "deepseek-v4.1-flash", "enabled": false}))
}
