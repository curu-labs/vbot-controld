package sandboxprovider

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

var (
	ErrSandboxNotFound      = errors.New("cloud sandbox vm not found")
	ErrSandboxQuotaExceeded = errors.New("per-user cloud sandbox vm quota exceeded")
	// ErrWorkspaceRetained marks a failed start after the driver has confirmed
	// persistent storage exists. Keep its owner and lifecycle record for retry.
	ErrWorkspaceRetained = errors.New("persistent workspace retained")
)

type SandboxStatus string

const (
	StatusProvisioning SandboxStatus = "provisioning"
	StatusReady        SandboxStatus = "ready"
	StatusStopped      SandboxStatus = "stopped"
	StatusTerminated   SandboxStatus = "terminated"
)

type ProvisionRequest struct {
	RepoURL    string `json:"repo_url,omitempty"`
	GitBranch  string `json:"git_branch,omitempty"`
	ForceNew   bool   `json:"force_new,omitempty"`
	Persistent bool   `json:"persistent,omitempty"`
}

type SandboxSpec struct {
	SandboxID         string
	OrgID             string
	OwnerUserID       string
	Persistent        bool
	RepoURL           string
	GitBranch         string
	Image             string
	ControlPlaneWSURL string
	DeviceToken       string
	CPULimit          string
	MemoryLimit       string
}

type SandboxInstance struct {
	SandboxID    string        `json:"sandbox_id"`
	OrgID        string        `json:"org_id"`
	OwnerUserID  string        `json:"owner_user_id"`
	Driver       string        `json:"driver"`
	Status       SandboxStatus `json:"status"`
	Persistent   bool          `json:"persistent"`
	RepoURL      string        `json:"repo_url,omitempty"`
	GitBranch    string        `json:"git_branch,omitempty"`
	WorkspaceDir string        `json:"workspace_dir"`
	CreatedAtMs  int64         `json:"created_at_ms"`
	LastActiveMs int64         `json:"last_active_ms"`
	ExpiresAtMs  int64         `json:"expires_at_ms"`
}

// Driver abstracts cloud compute backends (Kubernetes Kata/gVisor Pods, Firecracker VMs, or local processes).
type Driver interface {
	Name() string
	CreateSandbox(ctx context.Context, spec SandboxSpec) (workspaceDir string, err error)
	DestroySandbox(ctx context.Context, sandboxID string) error
}

// HibernatableDriver is optionally implemented by Drivers that support stopping compute while
// keeping `/workspace` storage intact (`StopSandbox`) and waking it back up (`StartSandbox`).
type HibernatableDriver interface {
	StopSandbox(ctx context.Context, sandboxID string) error
	StartSandbox(ctx context.Context, spec SandboxSpec) (workspaceDir string, err error)
}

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
	MetadataStore  MetadataStore
}

// Manager orchestrates dynamic Cloud Sandbox VM allocation, tenant quotas, and idle TTL reaping
// across 1,000+ enterprise Web Bot & Desktop users.
type Manager struct {
	driver Driver
	authn  *tenant.Authenticator
	waiter RunnerWaiter
	cfg    ManagerConfig

	mu            sync.Mutex
	metaStore     MetadataStore
	activityGuard ActivityGuard
	sandboxes     map[string]*SandboxInstance
	localLocks    map[string]chan struct{}
}

func NewManager(driver Driver, authn *tenant.Authenticator, waiter RunnerWaiter, cfg ManagerConfig) *Manager {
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
		driver:     driver,
		authn:      authn,
		waiter:     waiter,
		cfg:        cfg,
		metaStore:  cfg.MetadataStore,
		sandboxes:  make(map[string]*SandboxInstance),
		localLocks: make(map[string]chan struct{}),
	}
}

func (m *Manager) lockTTLMs() int64 {
	ttl := m.cfg.ReadyTimeout + 30*time.Second
	if ttl < time.Minute {
		ttl = time.Minute
	}
	return ttl.Milliseconds()
}

func (m *Manager) localLockChan(key string) chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.localLocks == nil {
		m.localLocks = make(map[string]chan struct{})
	}
	ch, ok := m.localLocks[key]
	if !ok {
		ch = make(chan struct{}, 1)
		m.localLocks[key] = ch
	}
	return ch
}

// acquireKeyLock serializes sandbox operations for `key` within this process and,
// when a SQL DistributedLocker is attached, across all Control Plane pods.
func (m *Manager) acquireKeyLock(ctx context.Context, key string) (func(), error) {
	ch := m.localLockChan(key)
	select {
	case ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	locker, hasDist := m.getMetaStore().(DistributedLocker)
	if !hasDist {
		return func() { <-ch }, nil
	}

	leaseID := uuid.NewString()
	ttlMs := m.lockTTLMs()
	for {
		ok, err := locker.TryAcquireLock(ctx, key, leaseID, time.Now().UnixMilli(), ttlMs)
		if err != nil {
			<-ch
			return nil, err
		}
		if ok {
			return func() {
				_ = locker.ReleaseLock(context.Background(), key, leaseID)
				<-ch
			}, nil
		}
		select {
		case <-ctx.Done():
			<-ch
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

// tryAcquireKeyLock attempts a non-blocking local + distributed lock acquisition.
func (m *Manager) tryAcquireKeyLock(ctx context.Context, key string) (func(), bool, error) {
	ch := m.localLockChan(key)
	select {
	case ch <- struct{}{}:
	default:
		return nil, false, nil
	}

	locker, hasDist := m.getMetaStore().(DistributedLocker)
	if !hasDist {
		return func() { <-ch }, true, nil
	}

	leaseID := uuid.NewString()
	ok, err := locker.TryAcquireLock(ctx, key, leaseID, time.Now().UnixMilli(), m.lockTTLMs())
	if err != nil || !ok {
		<-ch
		return nil, false, err
	}
	return func() {
		_ = locker.ReleaseLock(context.Background(), key, leaseID)
		<-ch
	}, true, nil
}

// AttachSQLStore binds shared SQL persistence (`cloud_sandboxes`) idempotently so sandbox
// ownership, quotas, and warm reuse survive pod failover and process restarts.
func (m *Manager) AttachSQLStore(db *sql.DB, postgres bool) {
	if m == nil || db == nil {
		return
	}
	m.mu.Lock()
	alreadySet := m.metaStore != nil
	m.mu.Unlock()
	if alreadySet {
		return
	}
	st, err := NewSQLMetadataStore(db, postgres)
	if err != nil {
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

func (m *Manager) getMetaStore() MetadataStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.metaStore
}

// Provision allocates (or reuses an active warm instance for the same user & repo) an isolated Cloud VM Runner.
func (m *Manager) Provision(ctx context.Context, caller tenant.Principal, req ProvisionRequest) (SandboxInstance, error) {
	if m == nil || m.driver == nil {
		return SandboxInstance{}, errors.New("cloud sandbox pool is not configured")
	}
	nowMs := time.Now().UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	normRepo := strings.TrimSpace(req.RepoURL)
	normBranch := strings.TrimSpace(req.GitBranch)
	if err := ValidateGitCloneInputs(normRepo, normBranch); err != nil {
		return SandboxInstance{}, err
	}

	metaStore := m.getMetaStore()
	userLockKey := "user:" + caller.OrgID + ":" + caller.UserID
	releaseUser, err := m.acquireKeyLock(ctx, userLockKey)
	if err != nil {
		return SandboxInstance{}, err
	}
	userLocked := true
	unlockUser := func() {
		if userLocked {
			userLocked = false
			releaseUser()
		}
	}
	defer unlockUser()

	if metaStore != nil {
		if existingList, err := metaStore.ListSandboxesForUser(ctx, caller.OrgID, caller.UserID); err == nil {
			for _, inst := range existingList {
				if !req.ForceNew && inst.RepoURL == normRepo && inst.GitBranch == normBranch {
					if inst.Status == StatusProvisioning {
						// Wait for the peer pod currently provisioning this warm VM.
						unlockUser()
						relSB, lerr := m.acquireKeyLock(ctx, "sandbox:"+inst.SandboxID)
						if lerr != nil {
							return SandboxInstance{}, lerr
						}
						fresh, found, ferr := metaStore.GetSandbox(ctx, inst.SandboxID)
						relSB()
						if ferr == nil && found && fresh.Status == StatusReady {
							fresh.LastActiveMs = time.Now().UnixMilli()
							fresh.ExpiresAtMs = fresh.LastActiveMs + ttlMs
							_ = metaStore.TouchSandbox(ctx, fresh.SandboxID, fresh.LastActiveMs, fresh.ExpiresAtMs)
							m.mu.Lock()
							cp := fresh
							m.sandboxes[fresh.SandboxID] = &cp
							m.mu.Unlock()
							return fresh, nil
						}
						return m.Provision(ctx, caller, req)
					}
					inst.LastActiveMs = nowMs
					inst.ExpiresAtMs = nowMs + ttlMs
					_ = metaStore.TouchSandbox(ctx, inst.SandboxID, inst.LastActiveMs, inst.ExpiresAtMs)
					m.mu.Lock()
					cp := inst
					m.sandboxes[inst.SandboxID] = &cp
					m.mu.Unlock()
					return inst, nil
				}
			}
			if len(existingList) >= m.cfg.MaxSandboxesPerUser {
				return SandboxInstance{}, fmt.Errorf(
					"%w: %w (limit=%d)",
					tenant.ErrQuotaExceeded,
					ErrSandboxQuotaExceeded,
					m.cfg.MaxSandboxesPerUser,
				)
			}
		}
	}

	m.mu.Lock()
	var userActiveCount int
	for _, inst := range m.sandboxes {
		if inst.OrgID == caller.OrgID && inst.OwnerUserID == caller.UserID && inst.Status != StatusTerminated {
			userActiveCount++
			if metaStore == nil && !req.ForceNew && inst.RepoURL == normRepo && inst.GitBranch == normBranch {
				inst.LastActiveMs = nowMs
				inst.ExpiresAtMs = nowMs + ttlMs
				reused := *inst
				m.mu.Unlock()
				return reused, nil
			}
		}
	}
	if metaStore == nil && userActiveCount >= m.cfg.MaxSandboxesPerUser {
		m.mu.Unlock()
		return SandboxInstance{}, fmt.Errorf(
			"%w: %w (limit=%d)",
			tenant.ErrQuotaExceeded,
			ErrSandboxQuotaExceeded,
			m.cfg.MaxSandboxesPerUser,
		)
	}

	sandboxID := "vm-" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	placeholder := &SandboxInstance{
		SandboxID:    sandboxID,
		OrgID:        caller.OrgID,
		OwnerUserID:  caller.UserID,
		Driver:       m.driver.Name(),
		Status:       StatusProvisioning,
		RepoURL:      normRepo,
		GitBranch:    normBranch,
		WorkspaceDir: "/workspace",
		CreatedAtMs:  nowMs,
		LastActiveMs: nowMs,
		ExpiresAtMs:  nowMs + ttlMs,
	}
	m.sandboxes[sandboxID] = placeholder
	placeholderCopy := *placeholder
	m.mu.Unlock()

	releaseSandbox, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		m.removeSandboxRecord(sandboxID)
		return SandboxInstance{}, err
	}
	defer releaseSandbox()

	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, placeholderCopy)
	}
	// Quota placeholder is committed; release per-user lock before slow container/pod creation.
	unlockUser()

	deviceTok, err := m.signMachineToken(caller.OrgID, caller.UserID, sandboxID)
	if err != nil {
		m.removeSandboxRecord(sandboxID)
		return SandboxInstance{}, err
	}

	wsDir, err := m.driver.CreateSandbox(ctx, SandboxSpec{
		SandboxID:         sandboxID,
		OrgID:             caller.OrgID,
		OwnerUserID:       caller.UserID,
		RepoURL:           normRepo,
		GitBranch:         normBranch,
		Image:             m.cfg.DefaultRunnerImage,
		ControlPlaneWSURL: m.cfg.ControlPlaneWSURL,
		DeviceToken:       deviceTok,
		CPULimit:          m.cfg.DefaultCPULimit,
		MemoryLimit:       m.cfg.DefaultMemoryLimit,
	})
	if err != nil {
		m.removeSandboxRecord(sandboxID)
		return SandboxInstance{}, fmt.Errorf("create cloud sandbox: %w", err)
	}

	if m.cfg.WaitForRunnerOnline && m.waiter != nil {
		waitCtx, cancel := context.WithTimeout(ctx, m.cfg.ReadyTimeout)
		waitErr := m.waiter.WaitForRunner(waitCtx, sandboxID)
		cancel()
		if waitErr != nil {
			_ = m.driver.DestroySandbox(context.Background(), sandboxID)
			m.removeSandboxRecord(sandboxID)
			return SandboxInstance{}, fmt.Errorf("sandbox runner %s did not register in time: %w", sandboxID, waitErr)
		}
	}

	m.mu.Lock()
	inst, ok := m.sandboxes[sandboxID]
	if !ok {
		m.mu.Unlock()
		return SandboxInstance{}, ErrSandboxNotFound
	}
	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Status = StatusReady
	readyCopy := *inst
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, readyCopy)
	}

	return readyCopy, nil
}

func (m *Manager) ListForUser(caller tenant.Principal) []SandboxInstance {
	if m == nil {
		return nil
	}
	if metaStore := m.getMetaStore(); metaStore != nil {
		if list, err := metaStore.ListSandboxesForUser(context.Background(), caller.OrgID, caller.UserID); err == nil {
			return list
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]SandboxInstance, 0)
	for _, inst := range m.sandboxes {
		if inst.OrgID == caller.OrgID && inst.OwnerUserID == caller.UserID && inst.Status != StatusTerminated {
			out = append(out, *inst)
		}
	}
	return out
}

// Touch refreshes the idle TTL lease whenever a turn runs against `runnerID`.
func (m *Manager) Touch(runnerID string) {
	if m == nil || !strings.HasPrefix(runnerID, "vm-") {
		return
	}
	nowMs := time.Now().UnixMilli()
	expMs := nowMs + m.cfg.IdleTTL.Milliseconds()
	m.mu.Lock()
	if inst := m.sandboxes[runnerID]; inst != nil {
		inst.LastActiveMs = nowMs
		inst.ExpiresAtMs = expMs
	}
	metaStore := m.metaStore
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.TouchSandbox(context.Background(), runnerID, nowMs, expMs)
	}
}

// AuthorizeSandbox verifies that a `vm-*` sandbox belongs to `(caller.OrgID, caller.UserID)`
// across shared SQL (`MetadataStore`), local cache, and shared cluster `RunnerDirectory`.
func (m *Manager) AuthorizeSandbox(ctx context.Context, caller tenant.Principal, runnerID string) error {
	if m == nil || !strings.HasPrefix(runnerID, "vm-") {
		return nil
	}
	if metaStore := m.getMetaStore(); metaStore != nil {
		if inst, found, err := metaStore.GetSandbox(ctx, runnerID); err == nil && found {
			if inst.Status == StatusTerminated {
				return fmt.Errorf("%w: terminated cloud sandbox %q", tenant.ErrForbidden, runnerID)
			}
			if inst.OrgID != caller.OrgID || inst.OwnerUserID != caller.UserID {
				return fmt.Errorf("%w: cloud sandbox belongs to another user", tenant.ErrForbidden)
			}
			return nil
		}
	}

	m.mu.Lock()
	localInst, localExists := m.sandboxes[runnerID]
	var localCopy SandboxInstance
	if localExists && localInst != nil {
		localCopy = *localInst
	}
	m.mu.Unlock()
	if localExists {
		if localCopy.Status == StatusTerminated {
			return fmt.Errorf("%w: terminated cloud sandbox %q", tenant.ErrForbidden, runnerID)
		}
		if localCopy.OrgID != caller.OrgID || localCopy.OwnerUserID != caller.UserID {
			return fmt.Errorf("%w: cloud sandbox belongs to another user", tenant.ErrForbidden)
		}
		return nil
	}

	if lookup, ok := m.waiter.(RunnerOwnerLookup); ok {
		if orgID, ownerUserID, found := lookup.LookupRunnerOwner(ctx, runnerID); found {
			if orgID != caller.OrgID || (ownerUserID != "" && ownerUserID != caller.UserID) {
				return fmt.Errorf("%w: cloud sandbox belongs to another user", tenant.ErrForbidden)
			}
			return nil
		}
	}

	return fmt.Errorf("%w: unknown or terminated cloud sandbox %q", tenant.ErrForbidden, runnerID)
}

// ValidateGitCloneInputs rejects option injection (`--upload-pack=...`), unsafe git protocols
// (`ext::`, `file://`), and malformed ref names before constructing init containers or subprocesses.
func ValidateGitCloneInputs(repoURL, gitBranch string) error {
	if repoURL != "" {
		if strings.HasPrefix(repoURL, "-") || strings.ContainsAny(repoURL, " \t\r\n\x00") {
			return fmt.Errorf("invalid repo_url: leading dash or whitespace is forbidden")
		}
		lower := strings.ToLower(repoURL)
		allowedScheme := strings.HasPrefix(lower, "https://") ||
			strings.HasPrefix(lower, "http://") ||
			strings.HasPrefix(lower, "ssh://") ||
			(strings.HasPrefix(lower, "git@") && strings.Contains(repoURL, ":") && !strings.Contains(lower, "::"))
		if !allowedScheme {
			return fmt.Errorf("unsupported repo_url scheme (only https://, http://, ssh://, or git@host:path are permitted)")
		}
	}
	if gitBranch != "" {
		if strings.HasPrefix(gitBranch, "-") ||
			strings.Contains(gitBranch, "..") ||
			strings.ContainsAny(gitBranch, " \t\r\n\x00~^:\\?*[]@{") ||
			strings.HasSuffix(gitBranch, ".lock") ||
			strings.HasSuffix(gitBranch, "/") {
			return fmt.Errorf("invalid git_branch %q", gitBranch)
		}
	}
	return nil
}

// Release destroys a Cloud Sandbox VM after strictly verifying `(org_id, user_id)` ownership.
func (m *Manager) Release(ctx context.Context, caller tenant.Principal, sandboxID string) error {
	if m == nil || m.driver == nil {
		return ErrSandboxNotFound
	}
	releaseLock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return err
	}
	defer releaseLock()

	metaStore := m.getMetaStore()
	if metaStore != nil {
		inst, found, err := metaStore.GetSandbox(ctx, sandboxID)
		if err != nil {
			return err
		}
		if found {
			if inst.OrgID != caller.OrgID || inst.OwnerUserID != caller.UserID {
				return tenant.ErrForbidden
			}
			return m.destroyAndForget(ctx, sandboxID)
		}
	}
	m.mu.Lock()
	inst, exists := m.sandboxes[sandboxID]
	if !exists {
		m.mu.Unlock()
		return ErrSandboxNotFound
	}
	if inst.OrgID != caller.OrgID || inst.OwnerUserID != caller.UserID {
		m.mu.Unlock()
		return tenant.ErrForbidden
	}
	m.mu.Unlock()
	return m.destroyAndForget(ctx, sandboxID)
}

func (m *Manager) destroyAndForget(ctx context.Context, sandboxID string) error {
	// Keep ownership and the ability to retry if Pod or volume deletion fails.
	if err := m.driver.DestroySandbox(ctx, sandboxID); err != nil {
		return err
	}
	m.removeSandboxRecord(sandboxID)
	return nil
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

// UserMachineID derives the deterministic persistent Cloud Machine ID (`vm-user-<12hex>`) for `(org_id, user_id)`.
func UserMachineID(caller tenant.Principal) string {
	raw := strings.TrimSpace(caller.OrgID) + "::" + strings.TrimSpace(caller.UserID)
	sum := sha256.Sum256([]byte(raw))
	return "vm-user-" + hex.EncodeToString(sum[:6])
}

// EnsureUserMachine allocates or wakes the caller's dedicated persistent Cloud Machine (`G1: 电脑是持久的`).
func (m *Manager) EnsureUserMachine(ctx context.Context, caller tenant.Principal) (SandboxInstance, error) {
	if m == nil || m.driver == nil {
		return SandboxInstance{}, errors.New("cloud machine pool is not configured")
	}
	machineID := UserMachineID(caller)
	releaseLock, err := m.acquireKeyLock(ctx, "sandbox:"+machineID)
	if err != nil {
		return SandboxInstance{}, err
	}
	defer releaseLock()

	nowMs := time.Now().UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	metaStore := m.getMetaStore()

	var existing *SandboxInstance
	if metaStore != nil {
		if dbInst, found, err := metaStore.GetSandbox(ctx, machineID); err == nil && found && dbInst.Status != StatusTerminated {
			existing = &dbInst
		}
	}
	if existing == nil && metaStore == nil {
		m.mu.Lock()
		if memInst, ok := m.sandboxes[machineID]; ok && memInst != nil && memInst.Status != StatusTerminated {
			cp := *memInst
			existing = &cp
		}
		m.mu.Unlock()
	}

	if existing != nil {
		if existing.Status == StatusStopped || m.runnerGone(ctx, *existing) {
			return m.wakeInstance(ctx, *existing)
		}
		if existing.Status == StatusReady {
			existing.LastActiveMs = nowMs
			existing.ExpiresAtMs = nowMs + ttlMs
			if metaStore != nil {
				_ = metaStore.TouchSandbox(ctx, machineID, existing.LastActiveMs, existing.ExpiresAtMs)
			}
			m.mu.Lock()
			cp := *existing
			m.sandboxes[machineID] = &cp
			m.mu.Unlock()
			return *existing, nil
		}
	}

	// First-time creation of user's persistent Machine
	inst := SandboxInstance{
		SandboxID:    machineID,
		OrgID:        caller.OrgID,
		OwnerUserID:  caller.UserID,
		Driver:       m.driver.Name(),
		Status:       StatusProvisioning,
		Persistent:   true,
		WorkspaceDir: "/workspace",
		CreatedAtMs:  nowMs,
		LastActiveMs: nowMs,
		ExpiresAtMs:  nowMs + ttlMs,
	}
	m.saveMachine(ctx, inst)

	deviceTok, err := m.signMachineToken(caller.OrgID, caller.UserID, machineID)
	if err != nil {
		m.removeSandboxRecord(machineID)
		return SandboxInstance{}, err
	}
	wsDir, err := m.driver.CreateSandbox(ctx, SandboxSpec{
		SandboxID:         machineID,
		OrgID:             caller.OrgID,
		OwnerUserID:       caller.UserID,
		Persistent:        true,
		Image:             m.cfg.DefaultRunnerImage,
		ControlPlaneWSURL: m.cfg.ControlPlaneWSURL,
		DeviceToken:       deviceTok,
		CPULimit:          m.cfg.DefaultCPULimit,
		MemoryLimit:       m.cfg.DefaultMemoryLimit,
	})
	if err != nil {
		return SandboxInstance{}, fmt.Errorf("create persistent machine: %w", m.machineStartFailed(ctx, inst, err))
	}
	if err := m.waitForMachine(ctx, inst); err != nil {
		return SandboxInstance{}, err
	}

	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Status = StatusReady
	m.saveMachine(ctx, inst)
	return inst, nil
}

func (m *Manager) machineStartFailed(ctx context.Context, inst SandboxInstance, cause error) error {
	if inst.Persistent && errors.Is(cause, ErrWorkspaceRetained) {
		// The initiating HTTP or WebSocket request may already be cancelled.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		inst.Status = StatusStopped
		if err := m.saveMachine(cleanup, inst); err != nil {
			return errors.Join(cause, fmt.Errorf("record stopped machine: %w", err))
		}
	} else if inst.Status == StatusProvisioning {
		m.removeSandboxRecord(inst.SandboxID)
	}
	return cause
}

func (m *Manager) saveMachine(ctx context.Context, inst SandboxInstance) error {
	m.mu.Lock()
	snapshot := inst
	m.sandboxes[inst.SandboxID] = &snapshot
	metaStore := m.metaStore
	m.mu.Unlock()
	if metaStore != nil {
		return metaStore.SaveSandbox(ctx, inst)
	}
	return nil
}

// WakeIfStopped wakes a hibernated (`stopped`) persistent Machine before dispatching a Turn.
// A Machine recorded `ready` whose runner stays offline past ReconnectGrace (its
// process or pod died, or the control plane restarted without it) is started
// again too; otherwise every turn on it would fail with the runner offline.
func (m *Manager) WakeIfStopped(ctx context.Context, sandboxID string) (SandboxInstance, bool, error) {
	if m == nil || m.driver == nil || !strings.HasPrefix(sandboxID, "vm-") {
		return SandboxInstance{}, false, nil
	}
	releaseLock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return SandboxInstance{}, false, err
	}
	defer releaseLock()

	metaStore := m.getMetaStore()
	if metaStore != nil {
		if inst, found, err := metaStore.GetSandbox(ctx, sandboxID); err == nil && found {
			if inst.Status == StatusStopped || m.runnerGone(ctx, inst) {
				woken, werr := m.wakeInstance(ctx, inst)
				return woken, true, werr
			}
			m.Touch(sandboxID)
			return inst, false, nil
		}
	}
	m.mu.Lock()
	memInst := m.sandboxes[sandboxID]
	var snap SandboxInstance
	if memInst != nil {
		snap = *memInst
	}
	m.mu.Unlock()
	if snap.SandboxID != "" && (snap.Status == StatusStopped || m.runnerGone(ctx, snap)) {
		woken, werr := m.wakeInstance(ctx, snap)
		return woken, true, werr
	}
	m.Touch(sandboxID)
	return snap, false, nil
}

// runnerGone reports whether a Machine recorded ready has no runner connected
// after ReconnectGrace. Without WaitForRunnerOnline presence is unknown, so it
// reports false.
func (m *Manager) runnerGone(ctx context.Context, inst SandboxInstance) bool {
	if inst.Status != StatusReady || !m.cfg.WaitForRunnerOnline || m.waiter == nil {
		return false
	}
	waitCtx, cancel := context.WithTimeout(ctx, m.cfg.ReconnectGrace)
	defer cancel()
	return m.waiter.WaitForRunner(waitCtx, inst.SandboxID) != nil && ctx.Err() == nil
}

func (m *Manager) wakeInstance(ctx context.Context, inst SandboxInstance) (SandboxInstance, error) {
	deviceTok, err := m.signMachineToken(inst.OrgID, inst.OwnerUserID, inst.SandboxID)
	if err != nil {
		return SandboxInstance{}, err
	}
	spec := SandboxSpec{
		SandboxID:         inst.SandboxID,
		OrgID:             inst.OrgID,
		OwnerUserID:       inst.OwnerUserID,
		Persistent:        inst.Persistent,
		RepoURL:           inst.RepoURL,
		GitBranch:         inst.GitBranch,
		Image:             m.cfg.DefaultRunnerImage,
		ControlPlaneWSURL: m.cfg.ControlPlaneWSURL,
		DeviceToken:       deviceTok,
		CPULimit:          m.cfg.DefaultCPULimit,
		MemoryLimit:       m.cfg.DefaultMemoryLimit,
	}

	var wsDir string
	if hib, ok := m.driver.(HibernatableDriver); ok {
		wsDir, err = hib.StartSandbox(ctx, spec)
	} else {
		wsDir, err = m.driver.CreateSandbox(ctx, spec)
	}
	if err != nil {
		return SandboxInstance{}, fmt.Errorf("wake persistent machine %s: %w", inst.SandboxID, m.machineStartFailed(ctx, inst, err))
	}
	if err := m.waitForMachine(ctx, inst); err != nil {
		return SandboxInstance{}, err
	}

	nowMs := time.Now().UnixMilli()
	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Status = StatusReady
	inst.LastActiveMs = nowMs
	inst.ExpiresAtMs = nowMs + m.cfg.IdleTTL.Milliseconds()

	m.saveMachine(ctx, inst)
	return inst, nil
}

func (m *Manager) signMachineToken(orgID, userID, sandboxID string) (string, error) {
	if m.authn == nil || !m.authn.Enabled() {
		if orgID != "" && userID != "" {
			return orgID + ":" + userID, nil
		}
		return "", nil
	}
	return m.authn.SignToken(tenant.Principal{
		OrgID:    orgID,
		UserID:   userID,
		RunnerID: sandboxID,
		ExpUnix:  time.Now().Add(24 * time.Hour).Unix(),
	})
}

func (m *Manager) waitForMachine(ctx context.Context, inst SandboxInstance) error {
	if !m.cfg.WaitForRunnerOnline || m.waiter == nil {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, m.cfg.ReadyTimeout)
	defer cancel()
	err := m.waiter.WaitForRunner(waitCtx, inst.SandboxID)
	if err == nil {
		return nil
	}
	waitErr := fmt.Errorf("sandbox runner %s did not register in time: %w", inst.SandboxID, err)
	// Even on first registration the deterministic PVC may contain existing
	// work. Stop only compute and retain the machine for a subsequent wake.
	if hib, ok := m.driver.(HibernatableDriver); ok && inst.Persistent {
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer done()
		if stopErr := hib.StopSandbox(cleanup, inst.SandboxID); stopErr != nil {
			return errors.Join(waitErr, fmt.Errorf("stop unregistered runner: %w", stopErr))
		}
		inst.Status = StatusStopped
		m.saveMachine(cleanup, inst)
	}
	return waitErr
}

// Hibernate stops a persistent Machine while preserving its `/workspace` storage (`StatusStopped`).
func (m *Manager) Hibernate(ctx context.Context, sandboxID string) error {
	if m == nil || m.driver == nil || strings.TrimSpace(sandboxID) == "" {
		return nil
	}
	releaseLock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return err
	}
	defer releaseLock()

	metaStore := m.getMetaStore()
	var inst SandboxInstance
	found := false
	if metaStore != nil {
		if dbInst, ok, err := metaStore.GetSandbox(ctx, sandboxID); err == nil && ok {
			inst = dbInst
			found = true
		}
	}
	if !found && metaStore == nil {
		m.mu.Lock()
		if mem := m.sandboxes[sandboxID]; mem != nil {
			inst = *mem
			found = true
		}
		m.mu.Unlock()
	}
	if found && inst.Status == StatusStopped {
		return nil
	}
	if hib, ok := m.driver.(HibernatableDriver); ok {
		if err := hib.StopSandbox(ctx, sandboxID); err != nil {
			return err
		}
	} else {
		_ = m.driver.DestroySandbox(ctx, sandboxID)
	}
	if found {
		inst.Status = StatusStopped
		m.saveMachine(ctx, inst)
	}
	return nil
}

// ReapExpired destroys expired ephemeral VMs and hibernates (`Stop`) expired persistent Machines
// while preserving their `/workspace` storage (unless exempted by `ActivityGuard`).
func (m *Manager) ReapExpired(ctx context.Context, now time.Time) int {
	if m == nil || m.driver == nil {
		return 0
	}
	nowMs := now.UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	seen := make(map[string]bool)
	var expiredEphemeralIDs []string
	var candidatePersistent []SandboxInstance

	m.mu.Lock()
	guard := m.activityGuard
	metaStore := m.metaStore
	m.mu.Unlock()

	if metaStore != nil {
		if dbExpired, err := metaStore.TakeExpiredSandboxes(ctx, nowMs); err == nil {
			for _, id := range dbExpired {
				if !seen[id] {
					seen[id] = true
					expiredEphemeralIDs = append(expiredEphemeralIDs, id)
				}
			}
		}
		if dbPers, err := metaStore.ListExpiredPersistentSandboxes(ctx, nowMs); err == nil {
			candidatePersistent = append(candidatePersistent, dbPers...)
		}
	}

	m.mu.Lock()
	for id, inst := range m.sandboxes {
		if seen[id] {
			delete(m.sandboxes, id)
			continue
		}
		if inst.Persistent {
			if metaStore == nil && inst.Status == StatusReady && nowMs >= inst.ExpiresAtMs {
				candidatePersistent = append(candidatePersistent, *inst)
			}
			continue
		}
		if nowMs >= inst.ExpiresAtMs {
			seen[id] = true
			expiredEphemeralIDs = append(expiredEphemeralIDs, id)
			delete(m.sandboxes, id)
		}
	}
	m.mu.Unlock()

	for _, id := range expiredEphemeralIDs {
		_ = m.driver.DestroySandbox(ctx, id)
	}

	hibernated := 0
	hibDriver, canHib := m.driver.(HibernatableDriver)
	for _, inst := range candidatePersistent {
		releaseLock, acquired, lerr := m.tryAcquireKeyLock(ctx, "sandbox:"+inst.SandboxID)
		if lerr != nil || !acquired {
			continue
		}
		// Re-check authoritative state inside the distributed lock so a concurrent wake/touch
		// or peer reaper cannot be clobbered.
		current := inst
		if metaStore != nil {
			fresh, ok, gerr := metaStore.GetSandbox(ctx, inst.SandboxID)
			if gerr != nil || !ok || fresh.Status != StatusReady || nowMs < fresh.ExpiresAtMs {
				releaseLock()
				continue
			}
			current = fresh
		}
		if guard != nil && guard(ctx, current.SandboxID) {
			// Active process_exit wakeup or turn keeps Machine awake; extend lease
			newExp := nowMs + ttlMs
			m.mu.Lock()
			if mem := m.sandboxes[current.SandboxID]; mem != nil {
				mem.LastActiveMs = nowMs
				mem.ExpiresAtMs = newExp
			}
			m.mu.Unlock()
			if metaStore != nil {
				_ = metaStore.TouchSandbox(ctx, current.SandboxID, nowMs, newExp)
			}
			releaseLock()
			continue
		}

		if canHib {
			if err := hibDriver.StopSandbox(ctx, current.SandboxID); err != nil {
				releaseLock()
				continue
			}
		} else {
			_ = m.driver.DestroySandbox(ctx, current.SandboxID)
		}
		current.Status = StatusStopped
		m.saveMachine(ctx, current)
		releaseLock()
		hibernated++
	}

	return len(expiredEphemeralIDs) + hibernated
}

func (m *Manager) StartReaper(ctx context.Context, interval time.Duration) {
	if m == nil || interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				m.ReapExpired(ctx, now)
			}
		}
	}()
}

func (m *Manager) removeSandboxRecord(sandboxID string) {
	m.mu.Lock()
	metaStore := m.metaStore
	delete(m.sandboxes, sandboxID)
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.DeleteSandbox(context.Background(), sandboxID)
	}
}
