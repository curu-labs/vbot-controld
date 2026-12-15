package models

import (
	"context"
	"strings"
	"testing"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestStore_SaveResolveAndBuildProvider(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	st, err := NewStore(gdb, vault.New(strings.Repeat("k", 32)), true)
	if err != nil {
		t.Fatal(err)
	}
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// Empty default state
	cfg, apiKey, ok, err := st.ResolveUserLLMSecret(ctx, alice)
	if err != nil || ok || apiKey != "" || cfg.Enabled {
		t.Fatalf("unexpected initial BYOK state: cfg=%+v ok=%v err=%v", cfg, ok, err)
	}

	// Save encrypted OpenAI-compatible BYOK config
	key := "sk-alice-byok-secret-1234"
	cw := 128000
	saved, err := st.SaveUserLLMConfig(ctx, alice, SaveUserLLMInput{
		ProviderKind:  "openai",
		BaseURL:       "https://gateway.alice.example/v1",
		APIKey:        &key,
		DefaultModel:  "gpt-5-mini",
		ContextWindow: &cw,
	})
	if err != nil {
		t.Fatalf("SaveUserLLMConfig: %v", err)
	}
	if !saved.Enabled || !saved.HasAPIKey || saved.ContextWindow != 128000 || strings.Contains(saved.KeyMask, "alice-byok") {
		t.Fatalf("unexpected saved config: %+v", saved)
	}

	prov, resolvedCfg, err := st.BuildUserLLMProvider(ctx, alice)
	if err != nil || prov == nil || resolvedCfg.DefaultModel != "gpt-5-mini" {
		t.Fatalf("BuildUserLLMProvider: prov=%v cfg=%+v err=%v", prov, resolvedCfg, err)
	}
}
