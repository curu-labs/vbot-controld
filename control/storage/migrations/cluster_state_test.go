package migrations_test

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/channel"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/vault"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestClusterStateTablesAcrossSQLiteAndPostgres(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			db := database(t, pg)
			if err := migrations.Apply(db, pg); err != nil {
				t.Fatal(err)
			}

			v := vault.New(strings.Repeat("k", 32))
			alice := tenant.Principal{OrgID: "org_pg", UserID: "alice"}

			// 1. Feishu bind code generated on podA, redeemed atomically on podB (replay rejected).
			fbA, err := channel.NewFeishuBridge(db, pg, v, nil)
			if err != nil {
				t.Fatal(err)
			}
			fbB, err := channel.NewFeishuBridge(db, pg, v, nil)
			if err != nil {
				t.Fatal(err)
			}
			sec := "feishu_sec"
			if _, err := fbA.SaveConfig(ctx, alice, channel.SaveFeishuConfigInput{AppID: "cli_pg", AppSecret: &sec}); err != nil {
				t.Fatal(err)
			}
			code := fbA.GenerateBindCode(alice)
			var redeemWins atomic.Int32
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					br := fbA
					if idx%2 == 1 {
						br = fbB
					}
					if _, ok := br.RedeemBindCode(ctx, code, fmt.Sprintf("ou_%d", idx)); ok {
						redeemWins.Add(1)
					}
				}(i)
			}
			wg.Wait()
			if redeemWins.Load() != 1 {
				t.Fatalf("expected exactly 1 atomic bind-code redemption, got %d", redeemWins.Load())
			}

			// 2. OAuth state ticket persisted on podA (encrypted), consumed once across replicas.
			appA, err := ecosystem.NewAppStore(db, pg, v, true)
			if err != nil {
				t.Fatal(err)
			}
			appB, err := ecosystem.NewAppStore(db, pg, v, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := appA.SaveCatalogAppAdmin(ctx, ecosystem.SaveCatalogAppInput{
				Slug:              "feishu",
				Title:             "Feishu",
				Kind:              ecosystem.ConnKindMCPHTTP,
				AuthType:          "oauth",
				EndpointURL:       "https://mcp.feishu.example/mcp",
				OAuthAuthorizeURL: "https://accounts.feishu.example/auth",
				OAuthTokenURL:     "https://accounts.feishu.example/token",
			}); err != nil {
				t.Fatal(err)
			}
			authURL, err := appA.BeginOAuthFlow(ctx, alice, "feishu", "cid", "csec", "https://cb.example", "https://ui.example")
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(authURL)
			state := u.Query().Get("state")
			if _, _, err := appB.CompleteOAuthCallback(ctx, state, ""); err == nil || !strings.Contains(err.Error(), "missing authorization code") {
				t.Fatalf("expected podB to consume state and reject empty code, got %v", err)
			}
			if _, _, err := appA.CompleteOAuthCallback(ctx, state, "code"); err == nil || !strings.Contains(err.Error(), "invalid or expired") {
				t.Fatalf("expected second consume of state to fail closed, got %v", err)
			}

			// 3. Sandbox distributed lock contention & atomic TakeExpiredSandboxes.
			sbStore, err := providerdb.NewSQLMetadataStore(db, pg)
			if err != nil {
				t.Fatal(err)
			}
			nowMs := time.Now().UnixMilli()
			var lockWins atomic.Int32
			var winnerLease string
			var mu sync.Mutex
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					lid := fmt.Sprintf("lease_%d", idx)
					ok, lerr := sbStore.TryAcquireLock(ctx, "sandbox:vm-user-1", lid, nowMs, 30_000)
					if lerr != nil {
						t.Errorf("TryAcquireLock: %v", lerr)
						return
					}
					if ok {
						lockWins.Add(1)
						mu.Lock()
						winnerLease = lid
						mu.Unlock()
					}
				}(i)
			}
			wg.Wait()
			if lockWins.Load() != 1 {
				t.Fatalf("expected strictly 1 distributed sandbox lock owner, got %d", lockWins.Load())
			}
			if err := sbStore.ReleaseLock(ctx, "sandbox:vm-user-1", winnerLease); err != nil {
				t.Fatal(err)
			}
			if ok, err := sbStore.TryAcquireLock(ctx, "sandbox:vm-user-1", "lease_next", nowMs, 30_000); err != nil || !ok {
				t.Fatalf("expected re-acquire after release to succeed, ok=%v err=%v", ok, err)
			}

			// Expired ephemeral sandbox claimed atomically by exactly one pod.
			if err := sbStore.SaveSandbox(ctx, providermodel.SandboxInstance{
				SandboxID:    "vm-ephemeral-1",
				OrgID:        alice.OrgID,
				OwnerUserID:  alice.UserID,
				Driver:       "docker-remote",
				Status:       providermodel.StatusReady,
				Persistent:   false,
				WorkspaceDir: "/workspace",
				CreatedAtMs:  nowMs - 60_000,
				LastActiveMs: nowMs - 60_000,
				ExpiresAtMs:  nowMs - 1_000,
			}); err != nil {
				t.Fatal(err)
			}
			var takenCount atomic.Int32
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ids, terr := sbStore.TakeExpiredSandboxes(ctx, nowMs)
					if terr != nil {
						t.Errorf("TakeExpiredSandboxes: %v", terr)
						return
					}
					takenCount.Add(int32(len(ids)))
				}()
			}
			wg.Wait()
			if takenCount.Load() != 1 {
				t.Fatalf("expected TakeExpiredSandboxes to claim expired VM once across concurrent pods, got %d", takenCount.Load())
			}
		})
	}
}
