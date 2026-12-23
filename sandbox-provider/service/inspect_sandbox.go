package service

import (
	"context"
	"fmt"
	"strings"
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

// DefaultRunnerImage returns the desired sandbox container image configured on the Manager.
func (m *Manager) DefaultRunnerImage() string {
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m.cfg.DefaultRunnerImage)
}

// IsImageOutdated reports whether `inst` was started with an image different from `DefaultRunnerImage`.
func (m *Manager) IsImageOutdated(inst model.SandboxInstance) bool {
	desired := m.DefaultRunnerImage()
	if desired == "" {
		return false
	}
	return strings.TrimSpace(inst.Image) != desired
}

func (m *Manager) isSandboxBusy(ctx context.Context, sandboxID string) bool {
	if m == nil || sandboxID == "" {
		return false
	}
	m.mu.Lock()
	hasViewer := m.viewers[sandboxID] > 0
	guard := m.activityGuard
	m.mu.Unlock()
	return hasViewer || (guard != nil && guard(ctx, sandboxID))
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
