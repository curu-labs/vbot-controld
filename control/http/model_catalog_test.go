package controlhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/control/runner"
	"github.com/curu-labs/vbot-controld/control/service"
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
		check := func(method, path string, args map[string]any, want bool) {
			t.Helper()
			res := doAPI(t, h.handler, h.aliceTok, method, path, args)
			var cfg struct {
				Ready *bool `json:"llm_ready"`
			}
			if !res.OK() || json.Unmarshal(res.Body, &cfg) != nil || cfg.Ready == nil || *cfg.Ready != want {
				t.Fatalf("platform=%v %s %s: expected llm_ready=%v, got status=%d body=%s", platform, method, path, want, res.Status, string(res.Body))
			}
		}
		check(http.MethodGet, "/api/v1/user/llm", nil, platform)
		check(http.MethodPut, "/api/v1/user/llm", map[string]any{"enabled": true, "provider_kind": "openai", "api_key": "own-test-key"}, false)
		check(http.MethodPut, "/api/v1/user/llm", map[string]any{"enabled": true, "provider_kind": "openai", "default_model": "user-model"}, true)
		check(http.MethodGet, "/api/v1/user/llm", nil, true)
		check(http.MethodPut, "/api/v1/user/llm", map[string]any{"enabled": false, "provider_kind": "openai"}, platform)
		check(http.MethodGet, "/api/v1/user/llm", nil, platform)
	}
}

// Only the account gateway accepts a model. Legacy bot overrides are rejected.
func TestPlatformModelCatalogue(t *testing.T) {
	authn := tenant.NewAuthenticator("catalogue-secret")
	tok, _ := authn.SignToken(tenant.Principal{OrgID: "org_acme", UserID: "user_alice", ExpUnix: time.Now().Add(time.Hour).Unix()})
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	cp := newTestCP(t, &modelRecordingProvider{}, hub, nil, authn)
	cp.AllowPrivateEndpoints = true // the user's gateway below is an httptest server
	cp.SetVault(vault.New("catalogue-vault-key"))
	cp.HubDir = resolveTestHubDir(t)
	if _, err := cp.SyncHub(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	h := cp.Handler()
	call := func(method, path string, params map[string]any) apiResponse {
		t.Helper()
		return doAPI(t, h, tok, method, path, params)
	}
	refused := func(what string, resp apiResponse) {
		t.Helper()
		if resp.Status != http.StatusBadRequest || resp.ErrMsg() == "" {
			t.Fatalf("%s: want 400 error, got status=%d body=%s", what, resp.Status, string(resp.Body))
		}
	}

	var cat service.ModelCatalogResult
	call(http.MethodGet, "/api/v1/llm/models", nil).Decode(t, &cat)
	if cat.DefaultModel != service.DefaultPlatformModel || len(cat.Models) != len(service.DefaultPlatformModels()) || cat.Models[0].ContextWindow == 0 || cat.Models[0].Tier == "" {
		t.Fatalf("llm.models = %+v", cat)
	}

	var list struct {
		Bots []bot.Bot `json:"bots"`
	}
	call(http.MethodGet, "/api/v1/bots?auto_bootstrap=true", nil).Decode(t, &list)
	primary := list.Bots[0]

	refused("bot.create", call(http.MethodPost, "/api/v1/bots", map[string]any{"name": "B", "model": "default"}))
	refused("bot.update", call(http.MethodPatch, "/api/v1/bots/"+primary.BotID, map[string]any{"model": "gpt-4.1"}))
	refused("user.llm.save", call(http.MethodPut, "/api/v1/user/llm", map[string]any{"provider_kind": "openai", "default_model": "gpt-4.1", "enabled": false}))

	refused("bot.update catalog model", call(http.MethodPatch, "/api/v1/bots/"+primary.BotID, map[string]any{"model": "Claude-Opus-5-5"}))

	// On the user's own gateway any model goes.
	byok := httptest.NewServer(http.NotFoundHandler())
	defer byok.Close()
	if resp := call(http.MethodPut, "/api/v1/user/llm", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "api_key": "sk-own", "context_window": 32768, "default_model": "deepseek-v4.1-flash", "enabled": true}); !resp.OK() {
		t.Fatalf("user.llm.save with an own gateway: status=%d body=%s", resp.Status, string(resp.Body))
	}
	refused("bot.update own model", call(http.MethodPatch, "/api/v1/bots/"+primary.BotID, map[string]any{"model": "deepseek-v4.1-flash"}))
	meta, err := cp.Agent.Store().GetSession(t.Context(), primary.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := cp.Gateway(t.Context(), meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []llm.Purpose{llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory} {
		if got := gateway.ModelFor(purpose); got.ID != "deepseek-v4.1-flash" || got.ContextWindow != 32768 {
			t.Fatalf("%s routed to %+v", purpose, got)
		}
	}
	// Turning the own gateway off with a model only it serves is refused.
	refused("user.llm.save disabling", call(http.MethodPut, "/api/v1/user/llm", map[string]any{"provider_kind": "openai", "base_url": byok.URL, "default_model": "deepseek-v4.1-flash", "enabled": false}))
}
