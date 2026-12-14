package service

import (
	"context"
	"sync"
	"time"

	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
)

// ActivityGuard lets the Bot Scheduler / Engine exempt a persistent Machine from idle hibernation
// while a background `process_exit` wakeup or active turn is pending on it.
type ActivityGuard func(ctx context.Context, sandboxID string) bool

type RunnerWaiter interface {
	WaitForRunner(ctx context.Context, runnerID string) error
}

// RunnerOwnerLookup is optionally implemented by cluster `runner.Hub` so peer pods can verify
// online VM ownership via the shared `RunnerDirectory` even when `MetadataStore` is not attached.
type RunnerOwnerLookup interface {
	LookupRunnerOwner(ctx context.Context, runnerID string) (orgID string, ownerUserID string, found bool)
}

type ManagerConfig struct {
	ControlPlaneWSURL   string
	DefaultRunnerImage  string
	DefaultCPULimit     string
	DefaultMemoryLimit  string
	MaxSandboxesPerUser int
	IdleTTL             time.Duration
	ReadyTimeout        time.Duration
	WaitForRunnerOnline bool
	// ReconnectGrace is how long WakeIfStopped lets the runner of a machine
	// recorded ready reconnect before starting the machine again. It applies only
	// with WaitForRunnerOnline, which is how the manager learns runner presence.
	ReconnectGrace time.Duration
	MetadataStore  model.MetadataStore
}

type wakeFlight struct {
	done chan struct{}
	inst model.SandboxInstance
	woke bool
	err  error
}

// Manager orchestrates dynamic Cloud Sandbox allocation, tenant quotas, singleflight wakeups,
// desktop viewer exemptions, and idle TTL reaping across enterprise Web Bot & Desktop users.
type Manager struct {
	driver model.Driver
	authn  *tenant.Authenticator
	waiter RunnerWaiter
	cfg    ManagerConfig

	mu            sync.Mutex
	metaStore     model.MetadataStore
	activityGuard ActivityGuard
	sandboxes     map[string]*model.SandboxInstance
	flights       map[string]*wakeFlight
	viewers       map[string]int
}

func NewManager(driver model.Driver, authn *tenant.Authenticator, waiter RunnerWaiter, cfg ManagerConfig) *Manager {
	if cfg.DefaultRunnerImage == "" {
		cfg.DefaultRunnerImage = "ghcr.io/curu-labs/vbot-runner:latest"
	}
	if cfg.DefaultCPULimit == "" {
		cfg.DefaultCPULimit = "2000m"
	}
	if cfg.DefaultMemoryLimit == "" {
		cfg.DefaultMemoryLimit = "4Gi"
	}
	if cfg.MaxSandboxesPerUser <= 0 {
		cfg.MaxSandboxesPerUser = 3
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 30 * time.Minute
	}
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = 20 * time.Second
	}
	if cfg.ReconnectGrace <= 0 {
		cfg.ReconnectGrace = 3 * time.Second
	}
	return &Manager{
		driver:    driver,
		authn:     authn,
		waiter:    waiter,
		cfg:       cfg,
		metaStore: cfg.MetadataStore,
		sandboxes: make(map[string]*model.SandboxInstance),
		flights:   make(map[string]*wakeFlight),
		viewers:   make(map[string]int),
	}
}

// HasMetadataStore reports whether a persistent MetadataStore has been attached to the Manager.
func (m *Manager) HasMetadataStore() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.metaStore != nil
}

// AttachMetadataStore binds shared metadata persistence (e.g. `sandbox-provider/db.SQLMetadataStore`)
// idempotently so sandbox ownership, quotas, and warm reuse survive pod failover and process restarts.
func (m *Manager) AttachMetadataStore(st model.MetadataStore) {
	if m == nil || st == nil {
		return
	}
	m.mu.Lock()
	if m.metaStore == nil {
		m.metaStore = st
		for _, inst := range m.sandboxes {
			_ = st.SaveSandbox(context.Background(), *inst)
		}
	}
	m.mu.Unlock()
}

func (m *Manager) getMetaStore() model.MetadataStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.metaStore
}

// SetActivityGuard registers an exemption callback so persistent user Machines with active
// background `process_exit` wakeups or running turns are not hibernated prematurely.
func (m *Manager) SetActivityGuard(guard ActivityGuard) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.activityGuard = guard
	m.mu.Unlock()
}
