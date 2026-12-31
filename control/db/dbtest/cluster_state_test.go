package dbtest_test

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	"github.com/curu-labs/vbot-controld/control/channel"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/remotetask"
	"github.com/curu-labs/vbot-controld/control/vault"
	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	providermodel "github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

func TestClusterStateTablesAcrossSQLiteAndPostgres(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			gdb := database(t, pg)
			if err := controldb.Migrate(ctx, gdb); err != nil {
				t.Fatal(err)
			}

			v := vault.New(strings.Repeat("k", 32))
			alice := auth.Principal{UserID: "alice"}

			// 1. Generic Channel Gateway: live adapter registry, atomic bind code redemption,
			// composite transactional event dedup, and action delivery claim across replicas.
			gwA, err := channel.NewGateway(gdb, v, nil)
			if err != nil {
				t.Fatal(err)
			}
			gwB, err := channel.NewGateway(gdb, v, nil)
			if err != nil {
				t.Fatal(err)
			}
			adSec := "cluster-channel-secret-0123456789"
			if _, err := gwA.SaveAdapterAdmin(ctx, channel.SaveAdapterInput{
				ChannelID:   "chat",
				Title:       "Cluster Chat",
				EndpointURL: "http://channel-chat.internal:8796",
				AuthSecret:  &adSec,
			}); err != nil {
				t.Fatal(err)
			}
			if _, gotSec, err := gwB.AdapterSecret(ctx, "chat"); err != nil || gotSec != adSec {
				t.Fatalf("expected podB to decrypt adapter secret saved on podA, got err=%v", err)
			}
			if _, err := gwA.SaveBindingFromAdapter(ctx, alice, "chat", true, "inst_pg", "", map[string]any{"app_id": "inst_pg"}); err != nil {
				t.Fatal(err)
			}
			code := gwA.GenerateBindCode(ctx, alice, "chat")
			var redeemWins atomic.Int32
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					gw := gwA
					if idx%2 == 1 {
						gw = gwB
					}
					if _, ok := gw.RedeemBindCode(ctx, "chat", code, "inst_pg", fmt.Sprintf("ext_%d", idx)); ok {
						redeemWins.Add(1)
					}
				}(i)
			}
			wg.Wait()
			if redeemWins.Load() != 1 {
				t.Fatalf("expected exactly 1 atomic bind-code redemption, got %d", redeemWins.Load())
			}

			// Composite inbound event dedup across replicas (retryable until delivered, deduplicated after).
			if dup, err := gwA.BeginInboundEvent(ctx, "chat", "inst_pg", "ev_cluster_1"); err != nil || dup {
				t.Fatalf("first BeginInboundEvent: dup=%v err=%v", dup, err)
			}
			if dup, err := gwB.BeginInboundEvent(ctx, "chat", "inst_pg", "ev_cluster_1"); err != nil || dup {
				t.Fatalf("retry before delivery committed must not dedup: dup=%v err=%v", dup, err)
			}
			if err := gwB.MarkInboundEventDelivered(ctx, "chat", "inst_pg", "ev_cluster_1", alice.UserID, "sess_1"); err != nil {
				t.Fatal(err)
			}
			if dup, err := gwA.BeginInboundEvent(ctx, "chat", "inst_pg", "ev_cluster_1"); err != nil || !dup {
				t.Fatalf("retry after durable delivery must dedup across pods: dup=%v err=%v", dup, err)
			}
			if dup, err := gwA.BeginInboundEvent(ctx, "chat", "inst_other", "ev_cluster_1"); err != nil || dup {
				t.Fatalf("different install_id must not collide: dup=%v err=%v", dup, err)
			}

			// Multi-replica Remote Task Engine registry (DB-backed + Vault encrypted).
			rtA, err := remotetask.NewStore(gdb, v, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			rtB, err := remotetask.NewStore(gdb, v, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			rtTok := "remote-engine-service-token"
			rtWH := strings.Repeat("w", 32)
			if _, err := rtA.SaveEngineAdmin(ctx, remotetask.SaveEngineInput{
				Slug:          "cluster-eng",
				Title:         "Cluster Remote Engine",
				BaseURL:       "http://engine.internal:8788",
				ServiceToken:  &rtTok,
				WebhookURL:    "https://office.example/webhooks/remote-task/cluster-eng",
				WebhookSecret: &rtWH,
			}); err != nil {
				t.Fatal(err)
			}
			if cli, eng, err := rtB.ResolveClient(ctx, "cluster-eng"); err != nil || cli == nil || eng.Slug != "cluster-eng" {
				t.Fatalf("expected podB to resolve live remote task engine from DB: eng=%+v err=%v", eng, err)
			}

			// 2. OAuth state ticket persisted on podA (encrypted), consumed once across replicas.
			appA, err := ecosystem.NewAppStore(gdb, v, true)
			if err != nil {
				t.Fatal(err)
			}
			appB, err := ecosystem.NewAppStore(gdb, v, true)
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
			sbStore, err := providerdb.NewFromGORM(ctx, gdb)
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
