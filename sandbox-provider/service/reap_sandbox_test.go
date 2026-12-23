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

func TestReapExpired_HibernatesOutdatedIdlePersistentSandboxesWithBatchLimit(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	st, err := providerdb.NewSQLMetadataStore(db, false)
	if err != nil {
		t.Fatalf("NewSQLMetadataStore: %v", err)
	}

	driver := newMemWorkspaceDriver(t.TempDir())
	mgrV1 := service.NewManager(driver, tenant.NewAuthenticator("secret"), nil, service.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v1",
		IdleTTL:            30 * time.Minute,
	})
	mgrV1.AttachMetadataStore(st)

	// Provision 9 persistent sandboxes on v1 (2 busy + 7 idle to exercise the per-tick batch limit of 5).
	users := []tenant.Principal{
		{OrgID: "org_acme", UserID: "u1"},
		{OrgID: "org_acme", UserID: "u2"},
		{OrgID: "org_acme", UserID: "u3"},
		{OrgID: "org_acme", UserID: "u4"},
		{OrgID: "org_acme", UserID: "u5"},
		{OrgID: "org_acme", UserID: "u6"},
		{OrgID: "org_acme", UserID: "u7"},
		{OrgID: "org_acme", UserID: "u8"},
		{OrgID: "org_acme", UserID: "u9"},
	}
	var ids []string
	for _, u := range users {
		inst, err := mgrV1.EnsureUserMachine(context.Background(), u)
		if err != nil {
			t.Fatalf("EnsureUserMachine(%s): %v", u.UserID, err)
		}
		if inst.Image != "registry.example.com/vbot-sandbox:v1" {
			t.Fatalf("expected v1 image, got %q", inst.Image)
		}
		ids = append(ids, inst.SandboxID)
	}

	// Simulate control plane rolled out with v2 image.
	mgrV2 := service.NewManager(driver, tenant.NewAuthenticator("secret"), nil, service.ManagerConfig{
		DefaultRunnerImage: "registry.example.com/vbot-sandbox:v2",
		IdleTTL:            30 * time.Minute,
	})
	mgrV2.AttachMetadataStore(st)

	// Provision 1 fresh machine already on v2 (must stay ready).
	freshUser := tenant.Principal{OrgID: "org_acme", UserID: "u10"}
	freshInst, err := mgrV2.EnsureUserMachine(context.Background(), freshUser)
	if err != nil {
		t.Fatalf("EnsureUserMachine(u10): %v", err)
	}

	// Keep u1 busy with a viewer and u2 busy with ActivityGuard.
	releaseView := mgrV2.View(ids[0])
	defer releaseView()
	mgrV2.SetActivityGuard(func(_ context.Context, sandboxID string) bool {
		return sandboxID == ids[1]
	})

	// Within the 3m idle grace window, recently active outdated sandboxes must NOT be hibernated.
	if reaped := mgrV2.ReapExpired(context.Background(), time.Now().Add(time.Minute)); reaped != 0 {
		t.Fatalf("within idle grace: expected 0 hibernated, got %d", reaped)
	}

	// Round 1 (past 3m idle grace, still well before 30m IdleTTL): batch limit caps hibernation at 5 of the 7 idle outdated sandboxes.
	now := time.Now().Add(4 * time.Minute)
	if reaped := mgrV2.ReapExpired(context.Background(), now); reaped != 5 {
		t.Fatalf("round 1: expected 5 outdated idle sandboxes hibernated, got %d", reaped)
	}

	// Round 2: hibernates the remaining 2 idle outdated sandboxes.
	if reaped := mgrV2.ReapExpired(context.Background(), now.Add(time.Minute)); reaped != 2 {
		t.Fatalf("round 2: expected 2 remaining outdated idle sandboxes hibernated, got %d", reaped)
	}

	for i, id := range ids {
		inst, found, err := st.GetSandbox(context.Background(), id)
		if err != nil || !found {
			t.Fatalf("GetSandbox(%s): found=%v err=%v", id, found, err)
		}
		if i < 2 {
			if inst.Status != model.StatusReady {
				t.Fatalf("expected busy outdated sandbox %s to remain ready, got %s", id, inst.Status)
			}
		} else {
			if inst.Status != model.StatusStopped || inst.TokenID != "" {
				t.Fatalf("expected idle outdated sandbox %s stopped with empty TokenID, got status=%s token=%q", id, inst.Status, inst.TokenID)
			}
		}
	}
	gotFresh, _, _ := st.GetSandbox(context.Background(), freshInst.SandboxID)
	if gotFresh.Status != model.StatusReady || gotFresh.Image != "registry.example.com/vbot-sandbox:v2" {
		t.Fatalf("expected v2 sandbox untouched, got %+v", gotFresh)
	}
}
