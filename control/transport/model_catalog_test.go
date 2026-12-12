package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
		check("user.llm.save", map[string]any{"enabled": true, "provider_kind": "openai", "api_key": "own-test-key"}, true)
		check("user.llm.get", nil, true)
		check("user.llm.save", map[string]any{"enabled": false, "provider_kind": "openai"}, platform)
		check("user.llm.get", nil, platform)
	}
}

// Clients list the platform's models with llm.models, and a model the platform
// gateway does not serve is refused where it is chosen (bot.create, bot.update,
// user.llm.save) instead of failing every turn later. A user on their own
// gateway picks any model. The chat no longer picks a model (session.set_model
// is removed, contract C2 §2.1).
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
		if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams || !strings.Contains(resp.Error.Message, "claude-haiku-5.5") {
			t.Fatalf("%s: want an invalid-params error listing the catalogue, got %+v", what, resp.Error)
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

	var updated bot.Bot
	if resp := call("bot.update", map[string]any{"bot_id": primary.BotID, "model": "Claude-Opus-5-5"}); resp.Error != nil || json.Unmarshal(resp.Result, &updated) != nil {
		t.Fatalf("bot.update with a catalogue alias: %+v", resp.Error)
	}
	if updated.Model != "claude-opus-5.5" {
		t.Fatalf("bot model = %q, want the catalogue ID", updated.Model)
	}
	if meta, _ := cp.Agent.Store().GetSession(context.Background(), primary.SessionID); meta.Model != "claude-opus-5.5" {
		t.Fatalf("session model = %q, want the catalogue ID", meta.Model)
	}

	// On the user's own gateway any model goes.
	byok := httptest.NewServer(http.NotFoundHandler())
	defer byok.Close()
	if resp := call("user.llm.save", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "api_key": "sk-own", "default_model": "deepseek-v4.1-flash", "enabled": true}); resp.Error != nil {
		t.Fatalf("user.llm.save with an own gateway: %+v", resp.Error)
	}
	if resp := call("bot.update", map[string]any{"bot_id": primary.BotID, "model": "deepseek-v4.1-flash"}); resp.Error != nil {
		t.Fatalf("bot.update on an own gateway: %+v", resp.Error)
	}
	if meta, _ := cp.Agent.Store().GetSession(context.Background(), primary.SessionID); meta.Model != "deepseek-v4.1-flash" {
		t.Fatalf("session model = %q, want the own gateway's model", meta.Model)
	}
	// Turning the own gateway off with a model only it serves is refused.
	refused("user.llm.save disabling", call("user.llm.save", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "default_model": "deepseek-v4.1-flash", "enabled": false}))
}
