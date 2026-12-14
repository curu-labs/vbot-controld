package service_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	_ "modernc.org/sqlite"
)

func TestPersistentUserMachine_HibernateWakeAndActivityExemption(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	baseDir := t.TempDir()
	driver := newMemWorkspaceDriver(baseDir)
	mgr := service.NewManager(driver, tenant.NewAuthenticator("secret"), nil, service.ManagerConfig{
		IdleTTL: 5 * time.Minute,
	})
	st, err := providerdb.NewSQLMetadataStore(db, false)
	if err != nil {
		t.Fatalf("NewSQLMetadataStore: %v", err)
	}
	mgr.AttachMetadataStore(st)

	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// 1. EnsureUserMachine creates Alice's deterministic persistent Machine
	m1, err := mgr.EnsureUserMachine(context.Background(), alice)
	if err != nil {
		t.Fatalf("EnsureUserMachine: %v", err)
	}
	if !m1.Persistent || m1.Status != model.StatusReady {
		t.Fatalf("expected ready persistent machine, got %+v", m1)
	}

	// Write a marker file inside Alice's persistent `/workspace`
	markerPath := filepath.Join(m1.WorkspaceDir, "yesterday_notes.md")
	if err := os.WriteFile(markerPath, []byte("keep-across-sleep"), 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}

	// 2. When ActivityGuard or desktop `View` reports active usage, ReapExpired MUST NOT hibernate
	releaseView := mgr.View(m1.SandboxID)
	if reaped := mgr.ReapExpired(context.Background(), time.Now().Add(10*time.Minute)); reaped != 0 {
		t.Fatalf("expected 0 hibernated while viewer is attached, got %d", reaped)
	}
	releaseView()

	exempt := true
	mgr.SetActivityGuard(func(_ context.Context, sandboxID string) bool {
		return exempt && sandboxID == m1.SandboxID
	})
	reaped := mgr.ReapExpired(context.Background(), time.Now().Add(10*time.Minute))
	if reaped != 0 {
		t.Fatalf("expected 0 hibernated while exempted by ActivityGuard, got %d", reaped)
	}

	// 3. Once wakeup finishes (`exempt = false`), ReapExpired hibernates (`stopped`) WITHOUT deleting files!
	exempt = false
	reaped = mgr.ReapExpired(context.Background(), time.Now().Add(20*time.Minute))
	if reaped != 1 {
		t.Fatalf("expected 1 machine hibernated, got %d", reaped)
	}
	list := mgr.ListForUser(alice)
	if len(list) != 1 || list[0].Status != model.StatusStopped {
		t.Fatalf("expected machine in stopped state, got %+v", list)
	}
	if raw, err := os.ReadFile(markerPath); err != nil || string(raw) != "keep-across-sleep" {
		t.Fatalf("persistent workspace file lost during hibernation! err=%v", err)
	}

	// 4. WakeIfStopped (or EnsureUserMachine) wakes the exact same Machine with files intact
	woken, didWake, err := mgr.WakeIfStopped(context.Background(), m1.SandboxID)
	if err != nil || !didWake || woken.Status != model.StatusReady || woken.SandboxID != m1.SandboxID {
		t.Fatalf("WakeIfStopped failed: woken=%+v didWake=%v err=%v", woken, didWake, err)
	}
	if raw, err := os.ReadFile(markerPath); err != nil || string(raw) != "keep-across-sleep" {
		t.Fatalf("persistent workspace file lost after wakeup! err=%v", err)
	}
}
