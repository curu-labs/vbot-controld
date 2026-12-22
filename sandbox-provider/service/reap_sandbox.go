package service

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Hibernate stops a persistent Machine while preserving its `/workspace` storage (`StatusStopped`).
func (m *Manager) Hibernate(ctx context.Context, sandboxID string) error {
	if m == nil || m.driver == nil || strings.TrimSpace(sandboxID) == "" {
		return nil
	}
	unlock, err := m.acquireKeyLock(ctx, "sandbox:"+sandboxID)
	if err != nil {
		return err
	}
	defer unlock()

	metaStore := m.getMetaStore()
	var inst model.SandboxInstance
	found := false
	if metaStore != nil {
		if dbInst, ok, err := metaStore.GetSandbox(ctx, sandboxID); err == nil && ok {
			inst = dbInst
			found = true
		}
	}
	if !found {
		m.mu.Lock()
		if mem := m.sandboxes[sandboxID]; mem != nil {
			inst = *mem
			found = true
		}
		m.mu.Unlock()
	}
	if found && inst.Status == model.StatusStopped {
		return nil
	}
	if hib, ok := m.driver.(model.HibernatableDriver); ok {
		if err := hib.StopSandbox(ctx, sandboxID); err != nil {
			slog.ErrorContext(ctx, "sandbox hibernate failed", "sandbox_id", sandboxID, "error", err)
			return err
		}
	} else {
		_ = model.DestroyWithStoragePolicy(ctx, m.driver, sandboxID, false)
	}
	if found {
		inst.Status = model.StatusStopped
		inst.TokenID = ""
		m.mu.Lock()
		cp := inst
		m.sandboxes[sandboxID] = &cp
		m.mu.Unlock()
		if metaStore != nil {
			_ = metaStore.SaveSandbox(ctx, inst)
		}
	}
	slog.InfoContext(ctx, "sandbox hibernated", "sandbox_id", sandboxID)
	return nil
}

// ReapExpired destroys expired ephemeral VMs (including temporary storage) and hibernates (`Stop`)
// expired persistent Machines while preserving their `/workspace` storage (unless exempted by `ActivityGuard` or active desktop `View`).
func (m *Manager) ReapExpired(ctx context.Context, now time.Time) int {
	if m == nil || m.driver == nil {
		return 0
	}
	ctx, span := telemetry.Tracer("sandbox-provider/service").Start(ctx, "job.sandbox_reaper", trace.WithNewRoot())
	defer span.End()

	nowMs := now.UnixMilli()
	ttlMs := m.cfg.IdleTTL.Milliseconds()
	seen := make(map[string]bool)
	var expiredEphemeralIDs []string
	var candidatePersistent []model.SandboxInstance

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
			if metaStore == nil && inst.Status == model.StatusReady && nowMs >= inst.ExpiresAtMs {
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
		if err := model.DestroyWithStoragePolicy(ctx, m.driver, id, true); err != nil {
			slog.WarnContext(ctx, "reap expired ephemeral sandbox failed", "sandbox_id", id, "error", err)
		} else {
			slog.InfoContext(ctx, "reaped expired ephemeral sandbox", "sandbox_id", id)
		}
	}

	hibernated := 0
	hibDriver, canHib := m.driver.(model.HibernatableDriver)
	for _, inst := range candidatePersistent {
		unlock, acquired := m.tryAcquireKeyLock(ctx, "sandbox:"+inst.SandboxID)
		if !acquired {
			// Another pod or goroutine is currently waking/hibernating this Machine.
			continue
		}
		if metaStore != nil {
			fresh, found, err := metaStore.GetSandbox(ctx, inst.SandboxID)
			if err != nil || !found || fresh.Status != model.StatusReady || fresh.ExpiresAtMs > nowMs {
				unlock()
				continue
			}
			inst = fresh
		}

		m.mu.Lock()
		hasViewer := m.viewers[inst.SandboxID] > 0
		m.mu.Unlock()
		if hasViewer || (guard != nil && guard(ctx, inst.SandboxID)) {
			// Active desktop viewer, process_exit wakeup, or turn keeps Machine awake; extend lease
			newExp := nowMs + ttlMs
			m.mu.Lock()
			if mem := m.sandboxes[inst.SandboxID]; mem != nil {
				mem.LastActiveMs = nowMs
				mem.ExpiresAtMs = newExp
			}
			m.mu.Unlock()
			if metaStore != nil {
				_ = metaStore.TouchSandbox(ctx, inst.SandboxID, nowMs, newExp)
			}
			unlock()
			continue
		}

		var stopErr error
		if canHib {
			stopErr = hibDriver.StopSandbox(ctx, inst.SandboxID)
		} else {
			stopErr = model.DestroyWithStoragePolicy(ctx, m.driver, inst.SandboxID, false)
		}
		if stopErr != nil {
			slog.WarnContext(ctx, "reap hibernate persistent sandbox failed", "sandbox_id", inst.SandboxID, "error", stopErr)
		}
		inst.Status = model.StatusStopped
		m.mu.Lock()
		cp := inst
		m.sandboxes[inst.SandboxID] = &cp
		m.mu.Unlock()
		if metaStore != nil {
			_ = metaStore.SaveSandbox(ctx, inst)
		}
		unlock()
		hibernated++
		slog.InfoContext(ctx, "hibernated expired persistent sandbox", "sandbox_id", inst.SandboxID, "org_id", inst.OrgID, "user_id", inst.OwnerUserID)
	}

	span.SetAttributes(
		attribute.Int("reaped_ephemeral", len(expiredEphemeralIDs)),
		attribute.Int("hibernated_persistent", hibernated),
	)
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
