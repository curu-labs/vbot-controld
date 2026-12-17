package service_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	_ "modernc.org/sqlite"
)

type countingDriver struct {
	*memWorkspaceDriver
	delay   time.Duration
	creates atomic.Int32
	starts  atomic.Int32
	stops   atomic.Int32
}

func (d *countingDriver) CreateSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	d.creates.Add(1)
	return d.memWorkspaceDriver.CreateSandbox(ctx, spec)
}

func (d *countingDriver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	d.starts.Add(1)
	return d.memWorkspaceDriver.StartSandbox(ctx, spec)
}

func (d *countingDriver) StopSandbox(ctx context.Context, sandboxID string) error {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	d.stops.Add(1)
	return d.memWorkspaceDriver.StopSandbox(ctx, sandboxID)
}

func openSharedManagers(t *testing.T, drv model.Driver, maxPerUser int) (*service.Manager, *service.Manager) {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "cluster_sandbox.sqlite") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db1, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db1.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db1.Close() })

	db2, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db2.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db2.Close() })

	st1, err := providerdb.NewSQLMetadataStore(db1, false)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := providerdb.NewSQLMetadataStore(db2, false)
	if err != nil {
		t.Fatal(err)
	}

	cfg := service.ManagerConfig{
		IdleTTL: 5 * time.Minute,
	}
	authn := tenant.NewAuthenticator("cluster-sandbox-secret-32-bytes!!")
	podA := service.NewManager(drv, authn, nil, cfg)
	podA.AttachMetadataStore(st1)
	podB := service.NewManager(drv, authn, nil, cfg)
	podB.AttachMetadataStore(st2)
	return podA, podB
}

func TestMultiReplica_ConcurrentEnsureWakeReapAndQuota(t *testing.T) {
	drv := &countingDriver{
		memWorkspaceDriver: newMemWorkspaceDriver(t.TempDir()),
		delay:              25 * time.Millisecond,
	}
	podA, podB := openSharedManagers(t, drv, 1)
	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	// 1. 6 concurrent EnsureUserMachine calls across Pod A and Pod B -> CreateSandbox runs ONCE.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	ids := make(chan string, 6)
	for i := 0; i < 6; i++ {
		mgr := podA
		if i%2 == 1 {
			mgr = podB
		}
		wg.Add(1)
		go func(m *service.Manager) {
			defer wg.Done()
			inst, err := m.EnsureUserMachine(ctx, alice)
			errs <- err
			ids <- inst.SandboxID
		}(mgr)
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		if err != nil {
			t.Fatalf("EnsureUserMachine failed: %v", err)
		}
	}
	var machineID string
	for id := range ids {
		if machineID == "" {
			machineID = id
		} else if id != machineID {
			t.Fatalf("divergent machine IDs across replicas: %q vs %q", machineID, id)
		}
	}
	if drv.creates.Load() != 1 {
		t.Fatalf("expected exactly 1 CreateSandbox across concurrent replicas, got %d", drv.creates.Load())
	}

	// 2. Concurrent ReapExpired across Pod A and Pod B -> StopSandbox runs ONCE.
	future := time.Now().Add(10 * time.Minute)
	var reapedTotal atomic.Int32
	for i := 0; i < 6; i++ {
		mgr := podA
		if i%2 == 1 {
			mgr = podB
		}
		wg.Add(1)
		go func(m *service.Manager) {
			defer wg.Done()
			reapedTotal.Add(int32(m.ReapExpired(ctx, future)))
		}(mgr)
	}
	wg.Wait()
	if drv.stops.Load() != 1 || reapedTotal.Load() != 1 {
		t.Fatalf("expected exactly 1 StopSandbox across concurrent reapers, got stops=%d reaped=%d", drv.stops.Load(), reapedTotal.Load())
	}

	// 3. Concurrent WakeIfStopped across Pod A and Pod B -> StartSandbox runs ONCE.
	var wokeCount atomic.Int32
	for i := 0; i < 6; i++ {
		mgr := podA
		if i%2 == 1 {
			mgr = podB
		}
		wg.Add(1)
		go func(m *service.Manager) {
			defer wg.Done()
			inst, didWake, err := m.WakeIfStopped(ctx, machineID)
			if err != nil || inst.Status != model.StatusReady {
				t.Errorf("WakeIfStopped: inst=%+v err=%v", inst, err)
			}
			if didWake {
				wokeCount.Add(1)
			}
		}(mgr)
	}
	wg.Wait()
	if drv.starts.Load() != 1 || wokeCount.Load() != 1 {
		t.Fatalf("expected exactly 1 StartSandbox across concurrent wakeups, got starts=%d woke=%d", drv.starts.Load(), wokeCount.Load())
	}

	// 4. Concurrent Provision across Pod A & Pod B converges to a single per-user sandbox.
	bob := tenant.Principal{OrgID: "org_acme", UserID: "bob", Username: "bob"}
	bobIDs := make([]string, 4)
	for i := 0; i < 4; i++ {
		mgr := podA
		if i%2 == 1 {
			mgr = podB
		}
		wg.Add(1)
		go func(idx int, m *service.Manager) {
			defer wg.Done()
			inst, err := m.Provision(ctx, bob, model.ProvisionRequest{})
			if err != nil {
				t.Errorf("unexpected Provision error: %v", err)
				return
			}
			bobIDs[idx] = inst.SandboxID
		}(i, mgr)
	}
	wg.Wait()
	for i, id := range bobIDs {
		if id != "vbot-sandbox-bob" {
			t.Fatalf("bob[%d] expected single per-user sandbox vbot-sandbox-bob, got %q", i, id)
		}
	}
}
