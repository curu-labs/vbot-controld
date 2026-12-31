package controlhttp

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/bot"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/service"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestVaultBoundary_NoExportedMasterKeyAndZeroDecryptMetadataLookup(t *testing.T) {
	// 1. Guardrail: ControlPlane must never expose raw master key fields on its exported struct type.
	cpType := reflect.TypeOf(service.ControlPlane{})
	for i := 0; i < cpType.NumField(); i++ {
		f := cpType.Field(i)
		if !f.IsExported() {
			continue
		}
		lower := strings.ToLower(f.Name)
		if strings.Contains(lower, "masterkey") || strings.Contains(lower, "vaultkey") {
			t.Fatalf("ControlPlane must not expose raw vault master key field %q", f.Name)
		}
	}

	// 2. Verify metadata lookup (`LookupGrantedConnectionByCapability`) does not decrypt ciphertext,
	// whereas outbound `WithGrantedCapabilitySecret` scopes decryption strictly to the execution callback.
	rt := newTestRuntime(t, nil)
	cpA := NewControlPlane(rt, nil, nil)
	cpA.AllowPrivateEndpoints = true
	cpA.SetVault(vault.New("master-key-alpha"))

	ctx := context.Background()
	alice := auth.Principal{UserID: "alice"}
	_, _ = cpA.Bots.SyncTemplatesFromDir(ctx, filepath.Join(resolveTestHubDir(t), "bots"))

	b, err := cpA.CreateBotWithPrimarySession(ctx, alice, bot.CreateBotInput{
		TemplateID: "swe-engineer",
	})
	if err != nil {
		t.Fatal(err)
	}

	appsA := cpA.Apps
	// Sync declarative MCP catalog from vbot-hub/mcp first so `github` carries `provides: ["code_host"]`.
	hubMcpDir := filepath.Join(resolveTestHubDir(t), "mcp")
	if n, serr := appsA.SyncCatalogFromDir(context.Background(), hubMcpDir); serr != nil {
		t.Fatalf("SyncCatalogFromDir: %v", serr)
	} else if n < 9 {
		t.Fatalf("expected at least 9 declarative MCP entries from vbot-hub/mcp, got %d", n)
	}
	secret := "ghp_super_secret_pat_1234567890"
	conn, err := appsA.SaveConnection(ctx, alice, ecosystem.SaveConnectionInput{
		Kind:        ecosystem.ConnKindMCPHTTP,
		Slug:        "github",
		Name:        "Curu GitHub",
		EndpointURL: "https://api.githubcopilot.com/mcp/",
		Secret:      &secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appsA.SaveBotGrant(ctx, alice, ecosystem.BotConnectionGrant{
		BotID:        b.BotID,
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}

	// Spin up a second ControlPlane with a DIFFERENT vault key against the same DB:
	// metadata-only lookup must succeed without touching AES-GCM Open(), while secret callback must fail decryption!
	cpB := NewControlPlane(rt, nil, nil)
	cpB.AllowPrivateEndpoints = true
	cpB.SetVault(vault.New("master-key-beta-mismatch"))
	appsB := cpB.Apps

	meta, err := appsB.LookupGrantedConnectionByCapability(ctx, alice, b.BotID, ecosystem.CapabilityCodeHost, "")
	if err != nil {
		t.Fatalf("expected metadata-only LookupGrantedConnectionByCapability to succeed without decrypting: %v", err)
	}
	if meta.ConnectionID != conn.ConnectionID || meta.Name != "Curu GitHub" {
		t.Fatalf("unexpected connection metadata: %+v", meta)
	}

	if err := appsB.WithGrantedCapabilitySecret(ctx, alice, b.BotID, ecosystem.CapabilityCodeHost, "", func(_ ecosystem.AppConnection, _ string) error {
		t.Fatal("callback must not execute when vault key mismatches")
		return nil
	}); err == nil {
		t.Fatal("expected WithGrantedCapabilitySecret to fail under mismatched vault key")
	}

	var resolved string
	if err := appsA.WithGrantedCapabilitySecret(ctx, alice, b.BotID, ecosystem.CapabilityCodeHost, "", func(_ ecosystem.AppConnection, tok string) error {
		resolved = tok
		return nil
	}); err != nil || resolved != secret {
		t.Fatalf("expected WithGrantedCapabilitySecret with matching vault to yield secret, got err=%v", err)
	}
}
