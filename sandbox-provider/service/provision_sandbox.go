package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

// Provision allocates (or reuses an active warm instance for the same user & repo) an isolated Cloud VM Runner.
func (m *Manager) Provision(ctx context.Context, caller tenant.Principal, req model.ProvisionRequest) (model.SandboxInstance, error) {
	if m == nil || m.driver == nil {
		return model.SandboxInstance{}, errors.New("cloud sandbox pool is not configured")
	}
	normRepo := strings.TrimSpace(req.RepoURL)
	normBranch := strings.TrimSpace(req.GitBranch)
	if err := model.ValidateGitCloneInputs(normRepo, normBranch); err != nil {
		return model.SandboxInstance{}, err
	}

	userLockKey := "user:" + strings.TrimSpace(caller.OrgID) + ":" + strings.TrimSpace(caller.UserID)
	unlockUser, err := m.acquireKeyLock(ctx, userLockKey)
	if err != nil {
		return model.SandboxInstance{}, err
	}
	userUnlocked := false
	releaseUserLock := func() {
		if !userUnlocked {
			userUnlocked = true
			unlockUser()
		}
	}
	defer releaseUserLock()

	nowMs := time.Now().UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	metaStore := m.getMetaStore()
	if metaStore != nil {
		if existingList, err := metaStore.ListSandboxesForUser(ctx, caller.OrgID, caller.UserID); err == nil {
			for _, inst := range existingList {
				if !req.ForceNew && inst.RepoURL == normRepo && inst.GitBranch == normBranch {
					if inst.Status == model.StatusProvisioning {
						releaseUserLock()
						unlockSb, lerr := m.acquireKeyLock(ctx, "sandbox:"+inst.SandboxID)
						if lerr != nil {
							return model.SandboxInstance{}, lerr
						}
						fresh, found, gerr := metaStore.GetSandbox(ctx, inst.SandboxID)
						unlockSb()
						if gerr == nil && found && fresh.Status != model.StatusTerminated {
							return fresh, nil
						}
						continue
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
				slog.WarnContext(ctx, "sandbox quota exceeded",
					"org_id", caller.OrgID,
					"user_id", caller.UserID,
					"active_count", len(existingList),
					"limit", m.cfg.MaxSandboxesPerUser,
				)
				return model.SandboxInstance{}, fmt.Errorf(
					"%w: %w (limit=%d)",
					tenant.ErrQuotaExceeded,
					model.ErrSandboxQuotaExceeded,
					m.cfg.MaxSandboxesPerUser,
				)
			}
		}
	}

	m.mu.Lock()
	var userActiveCount int
	for _, inst := range m.sandboxes {
		if inst.OrgID == caller.OrgID && inst.OwnerUserID == caller.UserID && inst.Status != model.StatusTerminated {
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
		slog.WarnContext(ctx, "sandbox quota exceeded",
			"org_id", caller.OrgID,
			"user_id", caller.UserID,
			"active_count", userActiveCount,
			"limit", m.cfg.MaxSandboxesPerUser,
		)
		return model.SandboxInstance{}, fmt.Errorf(
			"%w: %w (limit=%d)",
			tenant.ErrQuotaExceeded,
			model.ErrSandboxQuotaExceeded,
			m.cfg.MaxSandboxesPerUser,
		)
	}

	sandboxID := "vm-" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	placeholder := &model.SandboxInstance{
		SandboxID:    sandboxID,
		OrgID:        caller.OrgID,
		OwnerUserID:  caller.UserID,
		Driver:       m.driver.Name(),
		Status:       model.StatusProvisioning,
		Persistent:   req.Persistent,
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
	if metaStore != nil {
		if err := metaStore.SaveSandbox(ctx, placeholderCopy); err != nil {
			m.removeSandboxRecord(sandboxID)
			return model.SandboxInstance{}, fmt.Errorf("persist sandbox placeholder: %w", err)
		}
	}

	unlockSb, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		m.removeSandboxRecord(sandboxID)
		return model.SandboxInstance{}, err
	}
	defer unlockSb()
	releaseUserLock()

	deviceTok, err := m.signMachineToken(caller.OrgID, caller.UserID, sandboxID)
	if err != nil {
		m.removeSandboxRecord(sandboxID)
		return model.SandboxInstance{}, err
	}

	startTime := time.Now()
	wsDir, err := m.driver.CreateSandbox(ctx, model.SandboxSpec{
		SandboxID:         sandboxID,
		OrgID:             caller.OrgID,
		OwnerUserID:       caller.UserID,
		Persistent:        req.Persistent,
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
		slog.ErrorContext(ctx, "sandbox create failed",
			"sandbox_id", sandboxID,
			"driver", m.driver.Name(),
			"persistent", req.Persistent,
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, fmt.Errorf("create cloud sandbox: %w", err)
	}

	if err := m.waitIfRequired(ctx, sandboxID); err != nil {
		_ = model.DestroyWithStoragePolicy(context.Background(), m.driver, sandboxID, !req.Persistent)
		m.removeSandboxRecord(sandboxID)
		slog.ErrorContext(ctx, "sandbox runner wait timed out",
			"sandbox_id", sandboxID,
			"driver", m.driver.Name(),
			"duration_ms", time.Since(startTime).Milliseconds(),
			"error", err,
		)
		return model.SandboxInstance{}, err
	}

	m.mu.Lock()
	inst, ok := m.sandboxes[sandboxID]
	if !ok {
		m.mu.Unlock()
		return model.SandboxInstance{}, model.ErrSandboxNotFound
	}
	if wsDir != "" {
		inst.WorkspaceDir = wsDir
	}
	inst.Status = model.StatusReady
	readyCopy := *inst
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, readyCopy)
	}
	slog.InfoContext(ctx, "sandbox provisioned",
		"sandbox_id", sandboxID,
		"org_id", caller.OrgID,
		"user_id", caller.UserID,
		"driver", m.driver.Name(),
		"persistent", req.Persistent,
		"duration_ms", time.Since(startTime).Milliseconds(),
	)

	return readyCopy, nil
}

// Release destroys a Cloud Sandbox VM after strictly verifying `(org_id, user_id)` ownership.
// Persistent user Machines preserve their `/workspace` PVC/Docker volume (`purgeStorage=false`),
// whereas ephemeral sandboxes purge their temporary storage (`purgeStorage=true`).
func (m *Manager) Release(ctx context.Context, caller tenant.Principal, sandboxID string) error {
	if m == nil || m.driver == nil {
		return model.ErrSandboxNotFound
	}
	unlock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return err
	}
	defer unlock()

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
			_ = metaStore.DeleteSandbox(ctx, sandboxID)
			m.removeSandboxRecord(sandboxID)
			return model.DestroyWithStoragePolicy(ctx, m.driver, sandboxID, !inst.Persistent)
		}
	}
	m.mu.Lock()
	inst, exists := m.sandboxes[sandboxID]
	if !exists {
		m.mu.Unlock()
		return model.ErrSandboxNotFound
	}
	if inst.OrgID != caller.OrgID || inst.OwnerUserID != caller.UserID {
		m.mu.Unlock()
		return tenant.ErrForbidden
	}
	persistent := inst.Persistent
	delete(m.sandboxes, sandboxID)
	delete(m.viewers, sandboxID)
	m.mu.Unlock()

	return model.DestroyWithStoragePolicy(ctx, m.driver, sandboxID, !persistent)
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

func (m *Manager) waitIfRequired(ctx context.Context, sandboxID string) error {
	if !m.cfg.WaitForRunnerOnline || m.waiter == nil {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, m.cfg.ReadyTimeout)
	defer cancel()
	if err := m.waiter.WaitForRunner(waitCtx, sandboxID); err != nil {
		return fmt.Errorf("sandbox runner %s did not register in time: %w", sandboxID, err)
	}
	return nil
}

func (m *Manager) removeSandboxRecord(sandboxID string) {
	m.mu.Lock()
	metaStore := m.metaStore
	delete(m.sandboxes, sandboxID)
	delete(m.viewers, sandboxID)
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.DeleteSandbox(context.Background(), sandboxID)
	}
}
