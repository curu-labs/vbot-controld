package sandboxprovider_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	sandboxprovider "github.com/curu-labs/vbot-controld/sandbox-provider"
	"github.com/curu-labs/vbot-controld/sandbox-provider/local"
	"github.com/curu-labs/vbot-controld/tenant"
	_ "modernc.org/sqlite"
)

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
	*local.Driver
	p      *presence
	starts int
}

func (d *startingDriver) CreateSandbox(ctx context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	d.starts++
	d.p.set(spec.SandboxID, true)
	return d.Driver.CreateSandbox(ctx, spec)
}

func (d *startingDriver) StartSandbox(ctx context.Context, spec sandboxprovider.SandboxSpec) (string, error) {
	d.starts++
	d.p.set(spec.SandboxID, true)
	return d.Driver.StartSandbox(ctx, spec)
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
	drv := &startingDriver{Driver: local.NewDriver("", t.TempDir()), p: p}
	mgr := sandboxprovider.NewManager(drv, tenant.NewAuthenticator("secret"), p, sandboxprovider.ManagerConfig{
		WaitForRunnerOnline: true,
		ReconnectGrace:      30 * time.Millisecond,
	})
	mgr.AttachSQLStore(db, false)

	m, err := mgr.EnsureUserMachine(context.Background(), tenant.Principal{OrgID: "org", UserID: "alice"})
	if err != nil || m.Status != sandboxprovider.StatusReady || drv.starts != 1 {
		t.Fatalf("EnsureUserMachine = %+v, %v (starts %d)", m, err, drv.starts)
	}

	if _, woke, err := mgr.WakeIfStopped(context.Background(), m.SandboxID); woke || err != nil || drv.starts != 1 {
		t.Fatalf("connected machine: woke=%v err=%v starts=%d", woke, err, drv.starts)
	}

	p.set(m.SandboxID, false)
	got, woke, err := mgr.WakeIfStopped(context.Background(), m.SandboxID)
	if !woke || err != nil || got.Status != sandboxprovider.StatusReady || drv.starts != 2 {
		t.Fatalf("machine without a runner: got=%+v woke=%v err=%v starts=%d", got, woke, err, drv.starts)
	}

	// An explicit machine.wake or an administrator's start uses EnsureUserMachine.
	p.set(m.SandboxID, false)
	got, err = mgr.EnsureUserMachine(context.Background(), tenant.Principal{OrgID: "org", UserID: "alice"})
	if err != nil || got.SandboxID != m.SandboxID || got.Status != sandboxprovider.StatusReady || drv.starts != 3 {
		t.Fatalf("explicit wake of an offline machine: got=%+v err=%v starts=%d", got, err, drv.starts)
	}
}
