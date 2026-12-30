package ecosystem

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/vault"
)

func TestDiscoverToolsCacheHitDoesNotDecryptVault(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "mcp_cache_boundary.sqlite") + "?_pragma=busy_timeout(5000)"
	gdb, sqlDB, _, err := controldb.Open(ctx, controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	alice := auth.Principal{UserID: "alice"}
	storeA, err := NewAppStore(gdb, vault.New("vault-key-alpha-32-bytes-minimum"), true)
	if err != nil {
		t.Fatal(err)
	}
	secret := "tok_secret_value"
	conn, err := storeA.SaveConnection(ctx, alice, SaveConnectionInput{
		Kind:        ConnKindMCPHTTP,
		Name:        "Inventory MCP",
		Slug:        "inventory",
		EndpointURL: "https://inventory.example.com/mcp",
		Secret:      &secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.SaveBotGrant(ctx, alice, BotConnectionGrant{
		BotID:        "bot-1",
		ConnectionID: conn.ConnectionID,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}
	storeA.saveMcpToolsCache(ctx, conn.ConnectionID, conn.EndpointURL, "sess-1", []RemoteMcpTool{
		{
			Name:         "stock_get",
			ExposedName:  ExposedMcpToolName(conn.Slug, "stock_get"),
			Description:  "Check stock count",
			InputSchema:  json.RawMessage(`{"type":"object"}`),
			ReadOnlyHint: true,
		},
	})

	// Second store uses a mismatched Vault key against the same DB.
	storeB, err := NewAppStore(gdb, vault.New("vault-key-beta-mismatch-32-bytes"), true)
	if err != nil {
		t.Fatal(err)
	}

	tools, err := storeB.DiscoverTools(ctx, alice, conn.ConnectionID, false)
	if err != nil {
		t.Fatalf("expected warm-cache DiscoverTools to succeed without decrypting vault, got: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "stock_get" {
		t.Fatalf("unexpected cached tools: %+v", tools)
	}

	specs, routes := storeB.ResolveBotMcpTools(ctx, alice, "bot-1")
	if len(specs) != 1 || len(routes) != 1 {
		t.Fatalf("expected ResolveBotMcpTools to serve warm cache without decrypting vault, got specs=%d routes=%d", len(specs), len(routes))
	}

	if _, err := storeB.DiscoverTools(ctx, alice, conn.ConnectionID, true); err == nil {
		t.Fatal("expected forceRefresh DiscoverTools to attempt decryption and fail under mismatched vault key")
	}
}
