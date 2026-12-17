package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
)

// Provision converges onto the caller's single dedicated persistent Cloud Sandbox (`EnsureUserMachine`).
func (m *Manager) Provision(ctx context.Context, caller tenant.Principal, req model.ProvisionRequest) (model.SandboxInstance, error) {
	if m == nil || m.driver == nil {
		return model.SandboxInstance{}, errors.New("cloud sandbox pool is not configured")
	}
	if err := model.ValidateGitCloneInputs(strings.TrimSpace(req.RepoURL), strings.TrimSpace(req.GitBranch)); err != nil {
		return model.SandboxInstance{}, err
	}
	return m.EnsureUserMachine(ctx, caller)
}

// Release destroys a Cloud Sandbox VM after strictly verifying ownership.
// Persistent user Machines preserve their `/workspace` PVC/Docker volume (`purgeStorage=false`).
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
