package service_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/sandbox-provider/service"
	"github.com/curu-labs/vbot-controld/tenant"
	_ "modernc.org/sqlite"
)

// memWorkspaceDriver is a pure in-memory + temp-directory test stub implementing
// `Driver`, `HibernatableDriver`, `StatusProvider`, and `StoragePreservingDestroyer`
// without spawning local OS processes.
type memWorkspaceDriver struct {
	baseDir string
	mu      sync.Mutex
	states  map[string]model.RuntimeState
}

func newMemWorkspaceDriver(baseDir string) *memWorkspaceDriver {
	return &memWorkspaceDriver{
		baseDir: baseDir,
		states:  make(map[string]model.RuntimeState),
	}
}

func (d *memWorkspaceDriver) Name() string { return "mem-test" }

func (d *memWorkspaceDriver) wsDir(id string) string {
	return filepath.Join(d.baseDir, id)
}

func (d *memWorkspaceDriver) CreateSandbox(_ context.Context, spec model.SandboxSpec) (string, error) {
	if err := model.ValidateGitCloneInputs(spec.RepoURL, spec.GitBranch); err != nil {
		return "", err
	}
	dir := d.wsDir(spec.SandboxID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	d.mu.Lock()
	d.states[spec.SandboxID] = model.RuntimeStateRunning
	d.mu.Unlock()
	return dir, nil
}

func (d *memWorkspaceDriver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	return d.CreateSandbox(ctx, spec)
}

func (d *memWorkspaceDriver) StopSandbox(_ context.Context, sandboxID string) error {
	d.mu.Lock()
	d.states[sandboxID] = model.RuntimeStateStopped
	d.mu.Unlock()
	return nil
}

func (d *memWorkspaceDriver) DestroySandbox(ctx context.Context, sandboxID string) error {
	return d.DestroySandboxWithOptions(ctx, sandboxID, true)
}

func (d *memWorkspaceDriver) DestroySandboxWithOptions(_ context.Context, sandboxID string, purgeStorage bool) error {
	d.mu.Lock()
	if purgeStorage {
		delete(d.states, sandboxID)
		_ = os.RemoveAll(d.wsDir(sandboxID))
	} else {
		d.states[sandboxID] = model.RuntimeStateStopped
	}
	d.mu.Unlock()
	return nil
}

func (d *memWorkspaceDriver) StatusSandbox(_ context.Context, sandboxID string) (model.RuntimeStatus, error) {
	d.mu.Lock()
	st, ok := d.states[sandboxID]
	d.mu.Unlock()
	if !ok {
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateAbsent}, nil
	}
	return model.RuntimeStatus{
		SandboxID:    sandboxID,
		State:        st,
		WorkspaceDir: d.wsDir(sandboxID),
	}, nil
}

// presence is a RunnerWaiter whose runners come online when the machine starts
// and can be taken offline, as when a runner process dies.
type presence struct {
	mu     sync.Mutex
	online map[string]bool
}

func (p *presence) set(id string, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.online[id] = on
}

func (p *presence) WaitForRunner(ctx context.Context, id string) error {
	for {
		p.mu.Lock()
		on := p.online[id]
		p.mu.Unlock()
		if on {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("runner offline")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// startingDriver brings a machine's runner online whenever it starts one.
type startingDriver struct {
	*memWorkspaceDriver
	mu     sync.Mutex
	p      *presence
	starts int
	delay  time.Duration
}

func (d *startingDriver) CreateSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	d.mu.Lock()
	d.starts++
	d.mu.Unlock()
	d.p.set(spec.SandboxID, true)
	return d.memWorkspaceDriver.CreateSandbox(ctx, spec)
}

func (d *startingDriver) StartSandbox(ctx context.Context, spec model.SandboxSpec) (string, error) {
	if d.delay > 0 {
		time.Sleep(d.delay)
	}
	d.mu.Lock()
	d.starts++
	d.mu.Unlock()
	d.p.set(spec.SandboxID, true)
	return d.memWorkspaceDriver.StartSandbox(ctx, spec)
}

func (d *startingDriver) startCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.starts
}

// A machine recorded ready whose runner went away is started again on the next
// turn; one whose runner is connected is left alone.
func TestWakeRestartsAReadyMachineWithoutARunner(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := &presence{online: map[string]bool{}}
	drv := &startingDriver{memWorkspaceDriver: newMemWorkspaceDriver(t.TempDir()), p: p}
	mgr := service.NewManager(drv, tenant.NewAuthenticator("secret"), p, service.ManagerConfig{
		WaitForRunnerOnline: true,
		ReconnectGrace:      30 * time.Millisecond,
	})
	st, err := providerdb.NewSQLMetadataStore(db, false)
	if err != nil {
		t.Fatal(err)
	}
	mgr.AttachMetadataStore(st)

	m, err := mgr.EnsureUserMachine(context.Background(), tenant.Principal{OrgID: "org", UserID: "alice"})
	if err != nil || m.Status != model.StatusReady || drv.startCount() != 1 {
		t.Fatalf("EnsureUserMachine = %+v, %v (starts %d)", m, err, drv.startCount())
	}

	if _, woke, err := mgr.WakeIfStopped(context.Background(), m.SandboxID); woke || err != nil || drv.startCount() != 1 {
		t.Fatalf("connected machine: woke=%v err=%v starts=%d", woke, err, drv.startCount())
	}

	p.set(m.SandboxID, false)
	got, woke, err := mgr.WakeIfStopped(context.Background(), m.SandboxID)
	if !woke || err != nil || got.Status != model.StatusReady || drv.startCount() != 2 {
		t.Fatalf("machine without a runner: got=%+v woke=%v err=%v starts=%d", got, woke, err, drv.startCount())
	}
}

func TestSingleflightWakeDeduplication(t *testing.T) {
	p := &presence{online: map[string]bool{}}
	drv := &startingDriver{
		memWorkspaceDriver: newMemWorkspaceDriver(t.TempDir()),
		p:                  p,
		delay:              40 * time.Millisecond,
	}
	mgr := service.NewManager(drv, tenant.NewAuthenticator("secret"), p, service.ManagerConfig{
		IdleTTL:             time.Minute,
		WaitForRunnerOnline: true,
		ReconnectGrace:      10 * time.Millisecond,
	})

	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	var wg sync.WaitGroup
	errs := make([]error, 8)
	ids := make([]string, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			inst, err := mgr.EnsureUserMachine(context.Background(), alice)
			errs[idx] = err
			ids[idx] = inst.SandboxID
		}(i)
	}
	wg.Wait()

	for i := range 8 {
		if errs[i] != nil || ids[i] != ids[0] {
			t.Fatalf("concurrent EnsureUserMachine[%d] err=%v id=%q (want %q)", i, errs[i], ids[i], ids[0])
		}
	}
	if got := drv.startCount(); got != 1 {
		t.Fatalf("expected singleflight to invoke backend start once, got %d", got)
	}
}

func TestOutdatedImage_HibernateWhenIdleThenWakeOnNewImage(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()
	st, err := providerdb.NewSQLMetadataStore(db, false)
	if err != nil {
		t.Fatalf("NewSQLMetadataStore: %v", err)
	}

	p := &presence{online: map[string]bool{}}
	drv := &startingDriver{memWorkspaceDriver: newMemWorkspaceDriver(t.TempDir()), p: p}
	alice := tenant.Principal{OrgID: "org_acme", UserID: "alice"}

	mgrV1 := service.NewManager(drv, tenant.NewAuthenticator("secret"), p, service.ManagerConfig{
		DefaultRunnerImage:  "registry.example.com/vbot-sandbox:v1",
		IdleTTL:             30 * time.Minute,
		WaitForRunnerOnline: true,
		ReconnectGrace:      10 * time.Millisecond,
	})
	mgrV1.AttachMetadataStore(st)

	m1, err := mgrV1.EnsureUserMachine(context.Background(), alice)
	if err != nil {
		t.Fatalf("EnsureUserMachine v1: %v", err)
	}
	if m1.Image != "registry.example.com/vbot-sandbox:v1" || drv.startCount() != 1 {
		t.Fatalf("expected v1 machine with 1 start, got %+v starts=%d", m1, drv.startCount())
	}

	// Roll out control plane with v2 image.
	mgrV2 := service.NewManager(drv, tenant.NewAuthenticator("secret"), p, service.ManagerConfig{
		DefaultRunnerImage:  "registry.example.com/vbot-sandbox:v2",
		IdleTTL:             30 * time.Minute,
		WaitForRunnerOnline: true,
		ReconnectGrace:      10 * time.Millisecond,
	})
	mgrV2.AttachMetadataStore(st)

	// While online, WakeIfStopped does not interrupt an active runner mid-session.
	gotOnline, wokeOnline, err := mgrV2.WakeIfStopped(context.Background(), m1.SandboxID)
	if err != nil || wokeOnline || gotOnline.Image != "registry.example.com/vbot-sandbox:v1" || drv.startCount() != 1 {
		t.Fatalf("online outdated machine should not rebuild mid-session: got=%+v woke=%v err=%v starts=%d", gotOnline, wokeOnline, err, drv.startCount())
	}

	// Once past the 3m idle grace window (still before 30m IdleTTL), ReapExpired hibernates the outdated machine.
	if reaped := mgrV2.ReapExpired(context.Background(), time.Now().Add(4*time.Minute)); reaped != 1 {
		t.Fatalf("expected 1 outdated machine hibernated, got %d", reaped)
	}
	p.set(m1.SandboxID, false)

	// Next user trigger wakes the hibernated machine on v2.
	gotV2, wokeV2, err := mgrV2.WakeIfStopped(context.Background(), m1.SandboxID)
	if err != nil || !wokeV2 || gotV2.Image != "registry.example.com/vbot-sandbox:v2" || drv.startCount() != 2 {
		t.Fatalf("hibernated outdated machine should wake on v2: got=%+v woke=%v err=%v starts=%d", gotV2, wokeV2, err, drv.startCount())
	}

	// Subsequent WakeIfStopped on up-to-date v2 machine does not rebuild again.
	gotAgain, wokeAgain, err := mgrV2.WakeIfStopped(context.Background(), m1.SandboxID)
	if err != nil || wokeAgain || gotAgain.Image != "registry.example.com/vbot-sandbox:v2" || drv.startCount() != 2 {
		t.Fatalf("up-to-date machine should not rebuild: got=%+v woke=%v err=%v starts=%d", gotAgain, wokeAgain, err, drv.startCount())
	}
}
