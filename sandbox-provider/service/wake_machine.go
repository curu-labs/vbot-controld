package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

const (
	sandboxIDPrefix  = "vbot-sandbox-"
	maxK8sObjectName = 63
)

func sanitizeDNSLabelPart(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(lower))
	prevDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// UserMachineID derives the deterministic per-user Cloud Sandbox ID (`vbot-sandbox-<username>-<userid>`)
// compliant with Kubernetes DNS-1123 label naming (lowercase a-z0-9-, <= 63 chars).
func UserMachineID(caller tenant.Principal) string {
	userPart := sanitizeDNSLabelPart(caller.Username)
	idPart := sanitizeDNSLabelPart(caller.UserID)

	var body string
	switch {
	case userPart != "" && idPart != "" && userPart != idPart:
		body = userPart + "-" + idPart
	case idPart != "":
		body = idPart
	case userPart != "":
		body = userPart
	default:
		body = "user"
	}

	full := sandboxIDPrefix + body
	if len(full) <= maxK8sObjectName {
		return full
	}

	maxBody := maxK8sObjectName - len(sandboxIDPrefix)
	if userPart != "" && idPart != "" && userPart != idPart && len(idPart)+2 <= maxBody {
		keepUser := strings.TrimRight(userPart[:maxBody-len(idPart)-1], "-")
		if keepUser != "" {
			return sandboxIDPrefix + keepUser + "-" + idPart
		}
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(caller.Username) + ":" + strings.TrimSpace(caller.UserID)))
	hashSuffix := hex.EncodeToString(sum[:3])
	trimmed := strings.TrimRight(body[:maxBody-len(hashSuffix)-1], "-")
	if trimmed == "" {
		return sandboxIDPrefix + hashSuffix
	}
	return sandboxIDPrefix + trimmed + "-" + hashSuffix
}

// EnsureUserMachine allocates or wakes the caller's dedicated persistent Cloud Machine (`G1: 电脑是持久的`),
// coordinating concurrent wake/create requests across goroutines and Control Plane pods.
func (m *Manager) EnsureUserMachine(ctx context.Context, caller tenant.Principal) (model.SandboxInstance, error) {
	if m == nil || m.driver == nil {
		return model.SandboxInstance{}, errors.New("cloud machine pool is not configured")
	}
	machineID := UserMachineID(caller)
	unlock, err := m.acquireKeyLock(ctx, "sandbox:"+machineID)
	if err != nil {
		return model.SandboxInstance{}, err
	}
	defer unlock()
	bgCtx := context.WithoutCancel(ctx)
	return m.ensureUserMachineOnce(bgCtx, caller, machineID)
}

func (m *Manager) ensureUserMachineOnce(ctx context.Context, caller tenant.Principal, machineID string) (model.SandboxInstance, error) {
	nowMs := time.Now().UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	metaStore := m.getMetaStore()

	var existing *model.SandboxInstance
	if metaStore != nil {
		if dbInst, found, err := metaStore.GetSandbox(ctx, machineID); err == nil && found && dbInst.Status != model.StatusTerminated {
			existing = &dbInst
		}
	}
	if existing == nil {
		m.mu.Lock()
		if memInst, ok := m.sandboxes[machineID]; ok && memInst != nil && memInst.Status != model.StatusTerminated {
			cp := *memInst
			existing = &cp
		}
		m.mu.Unlock()
	}

	if existing != nil {
		if existing.Status == model.StatusReady && !m.runnerGone(ctx, *existing) {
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
		if existing.Status == model.StatusStopped || existing.Status == model.StatusReady {
			return m.wakeInstance(ctx, *existing)
		}
	}

	// First-time creation of user's persistent Machine
	tokenID := uuid.NewString()
	inst := model.SandboxInstance{
		SandboxID:    machineID,
		OrgID:        caller.OrgID,
		OwnerUserID:  caller.UserID,
		Username:     caller.Username,
		Driver:       m.driver.Name(),
		Status:       model.StatusProvisioning,
		Persistent:   true,
		WorkspaceDir: "/workspace",
		TokenID:      tokenID,
		CreatedAtMs:  nowMs,
		LastActiveMs: nowMs,
		ExpiresAtMs:  nowMs + ttlMs,
	}
	m.mu.Lock()
	m.sandboxes[machineID] = &inst
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, inst)
	}

	deviceTok, err := m.signMachineToken(caller.OrgID, caller.UserID, machineID, tokenID)
	if err != nil {
		m.removeSandboxRecord(machineID)
		return model.SandboxInstance{}, err
	}
	startTime := time.Now()
	wsDir, err := m.driver.CreateSandbox(ctx, model.SandboxSpec{
		SandboxID:         machineID,
		OrgID:             caller.OrgID,
		OwnerUserID:       caller.UserID,
		Username:          caller.Username,
		Persistent:        true,
		Image:             m.cfg.DefaultRunnerImage,
		ControlPlaneWSURL: m.cfg.ControlPlaneWSURL,
		DeviceToken:       deviceTok,
		CPULimit:          m.cfg.DefaultCPULimit,
		MemoryLimit:       m.cfg.DefaultMemoryLimit,
	})
	if err != nil {
		m.removeSandboxRecord(machineID)
		slog.ErrorContext(ctx, "persistent machine create failed",
			"sandbox_id", machineID,
			"org_id", caller.OrgID,
			"user_id", caller.UserID,
			"driver", m.driver.Name(),
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, fmt.Errorf("create persistent machine: %w", err)
	}
	if err := m.waitIfRequired(ctx, machineID); err != nil {
		// Preserve persistent PVC/volume even if runner failed to connect in time
		_ = model.DestroyWithStoragePolicy(context.Background(), m.driver, machineID, false)
		m.removeSandboxRecord(machineID)
		slog.ErrorContext(ctx, "persistent machine runner wait timed out",
			"sandbox_id", machineID,
			"driver", m.driver.Name(),
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, err
	}

	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Image = m.DefaultRunnerImage()
	inst.Status = model.StatusReady
	m.mu.Lock()
	cp := inst
	m.sandboxes[machineID] = &cp
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, inst)
	}
	slog.InfoContext(ctx, "persistent machine created",
		"sandbox_id", machineID,
		"org_id", caller.OrgID,
		"user_id", caller.UserID,
		"driver", m.driver.Name(),
		"image", inst.Image,
		"duration_ms", time.Since(startTime).Milliseconds(),
	)
	return inst, nil
}

// WakeIfStopped wakes a hibernated (`stopped`) persistent Machine before dispatching a Turn.
// Concurrent wake calls on the same `sandboxID` across pods are serialized via distributed lock.
func (m *Manager) WakeIfStopped(ctx context.Context, sandboxID string) (model.SandboxInstance, bool, error) {
	if m == nil || m.driver == nil || !model.IsCloudSandboxID(sandboxID) {
		return model.SandboxInstance{}, false, nil
	}
	unlock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return model.SandboxInstance{}, false, err
	}
	defer unlock()

	bgCtx := context.WithoutCancel(ctx)
	metaStore := m.getMetaStore()
	if metaStore != nil {
		if inst, found, err := metaStore.GetSandbox(bgCtx, sandboxID); err == nil && found {
			if inst.Status == model.StatusStopped || m.runnerGone(bgCtx, inst) {
				woken, werr := m.wakeInstance(bgCtx, inst)
				return woken, true, werr
			}
			m.Touch(sandboxID)
			return inst, false, nil
		}
	}
	m.mu.Lock()
	memInst := m.sandboxes[sandboxID]
	var snap model.SandboxInstance
	if memInst != nil {
		snap = *memInst
	}
	m.mu.Unlock()
	if snap.SandboxID != "" && (snap.Status == model.StatusStopped || m.runnerGone(bgCtx, snap)) {
		woken, werr := m.wakeInstance(bgCtx, snap)
		return woken, true, werr
	}
	m.Touch(sandboxID)
	return snap, false, nil
}

// runnerGone reports whether a Machine recorded ready has no runner connected
// after ReconnectGrace. Without WaitForRunnerOnline presence is unknown, so it
// reports false.
func (m *Manager) runnerGone(ctx context.Context, inst model.SandboxInstance) bool {
	if inst.Status != model.StatusReady || !m.cfg.WaitForRunnerOnline || m.waiter == nil {
		return false
	}
	waitCtx, cancel := context.WithTimeout(ctx, m.cfg.ReconnectGrace)
	defer cancel()
	return m.waiter.WaitForRunner(waitCtx, inst.SandboxID) != nil && ctx.Err() == nil
}

func (m *Manager) wakeInstance(ctx context.Context, inst model.SandboxInstance) (model.SandboxInstance, error) {
	tokenID := uuid.NewString()
	inst.TokenID = tokenID
	inst.Status = model.StatusProvisioning
	m.mu.Lock()
	cpStart := inst
	m.sandboxes[inst.SandboxID] = &cpStart
	metaStore := m.metaStore
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, inst)
	}

	rollbackWake := func() {
		inst.Status = model.StatusStopped
		inst.TokenID = ""
		m.mu.Lock()
		cpStop := inst
		m.sandboxes[inst.SandboxID] = &cpStop
		m.mu.Unlock()
		if metaStore != nil {
			_ = metaStore.SaveSandbox(ctx, inst)
		}
	}

	deviceTok, err := m.signMachineToken(inst.OrgID, inst.OwnerUserID, inst.SandboxID, tokenID)
	if err != nil {
		rollbackWake()
		return model.SandboxInstance{}, err
	}
	spec := model.SandboxSpec{
		SandboxID:         inst.SandboxID,
		OrgID:             inst.OrgID,
		OwnerUserID:       inst.OwnerUserID,
		Username:          inst.Username,
		Persistent:        inst.Persistent,
		RepoURL:           inst.RepoURL,
		GitBranch:         inst.GitBranch,
		Image:             m.cfg.DefaultRunnerImage,
		ControlPlaneWSURL: m.cfg.ControlPlaneWSURL,
		DeviceToken:       deviceTok,
		CPULimit:          m.cfg.DefaultCPULimit,
		MemoryLimit:       m.cfg.DefaultMemoryLimit,
	}

	startTime := time.Now()
	var wsDir string
	if hib, ok := m.driver.(model.HibernatableDriver); ok {
		wsDir, err = hib.StartSandbox(ctx, spec)
	} else {
		wsDir, err = m.driver.CreateSandbox(ctx, spec)
	}
	if err != nil {
		rollbackWake()
		slog.ErrorContext(ctx, "persistent machine wake failed",
			"sandbox_id", inst.SandboxID,
			"driver", m.driver.Name(),
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, fmt.Errorf("wake persistent machine %s: %w", inst.SandboxID, err)
	}
	if err := m.waitIfRequired(ctx, inst.SandboxID); err != nil {
		rollbackWake()
		slog.ErrorContext(ctx, "persistent machine wake runner wait timed out",
			"sandbox_id", inst.SandboxID,
			"driver", m.driver.Name(),
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, err
	}

	nowMs := time.Now().UnixMilli()
	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Image = m.DefaultRunnerImage()
	inst.Status = model.StatusReady
	inst.LastActiveMs = nowMs
	inst.ExpiresAtMs = nowMs + m.cfg.IdleTTL.Milliseconds()

	m.mu.Lock()
	cp := inst
	m.sandboxes[inst.SandboxID] = &cp
	metaStore = m.metaStore
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, inst)
	}
	slog.InfoContext(ctx, "persistent machine woken",
		"sandbox_id", inst.SandboxID,
		"org_id", inst.OrgID,
		"user_id", inst.OwnerUserID,
		"driver", m.driver.Name(),
		"image", inst.Image,
		"duration_ms", time.Since(startTime).Milliseconds(),
	)
	return inst, nil
}
