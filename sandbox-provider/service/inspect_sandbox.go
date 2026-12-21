package service

import (
	"context"
	"fmt"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/tenant"
)

// View registers an active desktop viewer for `sandboxID`, exempting it from idle hibernation
// until the returned release callback is invoked.
func (m *Manager) View(sandboxID string) func() {
	if m == nil || sandboxID == "" {
		return func() {}
	}
	m.mu.Lock()
	m.viewers[sandboxID]++
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		if m.viewers[sandboxID] <= 1 {
			delete(m.viewers, sandboxID)
		} else {
			m.viewers[sandboxID]--
		}
		m.mu.Unlock()
		m.Touch(sandboxID)
	}
}

// Status queries the live runtime state of `sandboxID` when the underlying Driver implements `StatusProvider`.
func (m *Manager) Status(ctx context.Context, sandboxID string) (model.RuntimeStatus, error) {
	if m == nil || m.driver == nil {
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateAbsent}, nil
	}
	if sp, ok := m.driver.(model.StatusProvider); ok {
		return sp.StatusSandbox(ctx, sandboxID)
	}
	m.mu.Lock()
	inst := m.sandboxes[sandboxID]
	var snap model.SandboxInstance
	if inst != nil {
		snap = *inst
	}
	m.mu.Unlock()
	if snap.SandboxID == "" {
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateAbsent}, nil
	}
	switch snap.Status {
	case model.StatusReady:
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateRunning, WorkspaceDir: snap.WorkspaceDir}, nil
	case model.StatusProvisioning:
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateStarting, WorkspaceDir: snap.WorkspaceDir}, nil
	case model.StatusStopped:
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateStopped, WorkspaceDir: snap.WorkspaceDir}, nil
	default:
		return model.RuntimeStatus{SandboxID: sandboxID, State: model.RuntimeStateAbsent}, nil
	}
}

func (m *Manager) ListForUser(caller tenant.Principal) []model.SandboxInstance {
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

	out := make([]model.SandboxInstance, 0)
	for _, inst := range m.sandboxes {
		if inst.OrgID == caller.OrgID && inst.OwnerUserID == caller.UserID && inst.Status != model.StatusTerminated {
			out = append(out, *inst)
		}
	}
	return out
}

// ListForOrg returns all non-terminated sandboxes belonging to `orgID` (or all orgs if `orgID == ""`).
func (m *Manager) ListForOrg(orgID string) []model.SandboxInstance {
	if m == nil {
		return []model.SandboxInstance{}
	}
	if metaStore := m.getMetaStore(); metaStore != nil {
		if list, err := metaStore.ListSandboxesForOrg(context.Background(), orgID); err == nil {
			return list
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]model.SandboxInstance, 0)
	for _, inst := range m.sandboxes {
		if inst.Status == model.StatusTerminated {
			continue
		}
		if orgID != "" && inst.OrgID != orgID {
			continue
		}
		out = append(out, *inst)
	}
	return out
}

// DriverName returns the active compute driver name, or empty string when unconfigured.
func (m *Manager) DriverName() string {
	if m == nil || m.driver == nil {
		return ""
	}
	return m.driver.Name()
}

// IdleTTL returns the configured idle hibernation TTL.
func (m *Manager) IdleTTL() time.Duration {
	if m == nil {
		return 0
	}
	return m.cfg.IdleTTL
}

// Touch refreshes the idle TTL lease whenever a turn runs against `runnerID`.
func (m *Manager) Touch(runnerID string) {
	if m == nil || !model.IsCloudSandboxID(runnerID) {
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

// AuthorizeSandbox verifies that a cloud sandbox belongs to `(caller.OrgID, caller.UserID)`
// across shared SQL (`MetadataStore`), local cache, and shared cluster `RunnerDirectory`.
func (m *Manager) AuthorizeSandbox(ctx context.Context, caller tenant.Principal, runnerID string) error {
	if m == nil || !model.IsCloudSandboxID(runnerID) {
		return nil
	}
	if metaStore := m.getMetaStore(); metaStore != nil {
		if inst, found, err := metaStore.GetSandbox(ctx, runnerID); err == nil && found {
			if inst.Status == model.StatusTerminated {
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
	var localCopy model.SandboxInstance
	if localExists && localInst != nil {
		localCopy = *localInst
	}
	m.mu.Unlock()
	if localExists {
		if localCopy.Status == model.StatusTerminated {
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
