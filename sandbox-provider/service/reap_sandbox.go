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

const (
	defaultOutdatedHibernateBatch = 5
	defaultOutdatedIdleGrace      = 3 * time.Minute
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
	inst, found := m.loadSandboxSnapshot(ctx, metaStore, sandboxID)
	if found && inst.Status == model.StatusStopped {
		return nil
	}
	if err := m.stopPersistentCompute(ctx, sandboxID); err != nil {
		slog.ErrorContext(ctx, "sandbox hibernate failed", "sandbox_id", sandboxID, "error", err)
		return err
	}
	if found {
		m.markSandboxStopped(ctx, metaStore, inst)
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

	metaStore := m.getMetaStore()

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
	hibernatedIDs := make(map[string]bool)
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

		if m.isSandboxBusy(ctx, inst.SandboxID) {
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

		if stopErr := m.stopPersistentCompute(ctx, inst.SandboxID); stopErr != nil {
			slog.WarnContext(ctx, "reap hibernate persistent sandbox failed", "sandbox_id", inst.SandboxID, "error", stopErr)
		}
		m.markSandboxStopped(ctx, metaStore, inst)
		unlock()
		hibernatedIDs[inst.SandboxID] = true
		hibernated++
		slog.InfoContext(ctx, "hibernated expired persistent sandbox", "sandbox_id", inst.SandboxID, "org_id", inst.OrgID, "user_id", inst.OwnerUserID)
	}

	outdatedHibernated := m.hibernateOutdatedPersistent(ctx, metaStore, nowMs, hibernatedIDs)

	span.SetAttributes(
		attribute.Int("reaped_ephemeral", len(expiredEphemeralIDs)),
		attribute.Int("hibernated_persistent", hibernated),
		attribute.Int("hibernated_outdated", outdatedHibernated),
	)
	return len(expiredEphemeralIDs) + hibernated + outdatedHibernated
}

func (m *Manager) stopPersistentCompute(ctx context.Context, sandboxID string) error {
	if hib, ok := m.driver.(model.HibernatableDriver); ok {
		return hib.StopSandbox(ctx, sandboxID)
	}
	return model.DestroyWithStoragePolicy(ctx, m.driver, sandboxID, false)
}

func (m *Manager) markSandboxStopped(ctx context.Context, metaStore model.MetadataStore, inst model.SandboxInstance) {
	inst.Status = model.StatusStopped
	inst.TokenID = ""
	m.mu.Lock()
	cp := inst
	m.sandboxes[inst.SandboxID] = &cp
	m.mu.Unlock()
	if metaStore != nil {
		_ = metaStore.SaveSandbox(ctx, inst)
	}
}

func (m *Manager) loadSandboxSnapshot(ctx context.Context, metaStore model.MetadataStore, sandboxID string) (model.SandboxInstance, bool) {
	if metaStore != nil {
		inst, ok, err := metaStore.GetSandbox(ctx, sandboxID)
		if err == nil && ok {
			return inst, true
		}
		return model.SandboxInstance{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if mem := m.sandboxes[sandboxID]; mem != nil {
		return *mem, true
	}
	return model.SandboxInstance{}, false
}

func (m *Manager) isOutdatedIdleCandidate(inst model.SandboxInstance, idleCutoffMs int64) bool {
	return inst.Persistent && inst.Status == model.StatusReady && m.IsImageOutdated(inst) && inst.LastActiveMs <= idleCutoffMs
}

func (m *Manager) outdatedIdleGrace() time.Duration {
	grace := defaultOutdatedIdleGrace
	if m != nil && m.cfg.IdleTTL > 0 && m.cfg.IdleTTL < grace {
		grace = m.cfg.IdleTTL
	}
	return grace
}

func (m *Manager) hibernateOutdatedPersistent(ctx context.Context, metaStore model.MetadataStore, nowMs int64, skipIDs map[string]bool) int {
	desiredImage := m.DefaultRunnerImage()
	if desiredImage == "" {
		return 0
	}
	idleCutoffMs := nowMs - m.outdatedIdleGrace().Milliseconds()

	var candidates []model.SandboxInstance
	if metaStore != nil {
		dbOutdated, err := metaStore.ListOutdatedPersistentSandboxes(ctx, desiredImage)
		if err != nil {
			slog.WarnContext(ctx, "list outdated persistent sandboxes failed", "desired_image", desiredImage, "error", err)
		} else {
			for _, inst := range dbOutdated {
				if inst.LastActiveMs <= idleCutoffMs {
					candidates = append(candidates, inst)
				}
			}
		}
	} else {
		m.mu.Lock()
		for _, inst := range m.sandboxes {
			if inst != nil && inst.Persistent && inst.Status == model.StatusReady &&
				strings.TrimSpace(inst.Image) != desiredImage && inst.LastActiveMs <= idleCutoffMs {
				candidates = append(candidates, *inst)
			}
		}
		m.mu.Unlock()
	}

	hibernated := 0
	for _, inst := range candidates {
		if hibernated >= defaultOutdatedHibernateBatch {
			break
		}
		if skipIDs[inst.SandboxID] {
			continue
		}
		unlock, acquired := m.tryAcquireKeyLock(ctx, "sandbox:"+inst.SandboxID)
		if !acquired {
			continue
		}
		fresh, found := m.loadSandboxSnapshot(ctx, metaStore, inst.SandboxID)
		if !found || !m.isOutdatedIdleCandidate(fresh, idleCutoffMs) {
			unlock()
			continue
		}
		inst = fresh
		if m.isSandboxBusy(ctx, inst.SandboxID) {
			unlock()
			continue
		}

		if stopErr := m.stopPersistentCompute(ctx, inst.SandboxID); stopErr != nil {
			slog.WarnContext(ctx, "reap hibernate outdated persistent sandbox failed", "sandbox_id", inst.SandboxID, "error", stopErr)
			unlock()
			continue
		}
		m.markSandboxStopped(ctx, metaStore, inst)
		unlock()
		hibernated++
		slog.InfoContext(ctx, "hibernated outdated persistent sandbox",
			"sandbox_id", inst.SandboxID,
			"org_id", inst.OrgID,
			"user_id", inst.OwnerUserID,
			"current_image", inst.Image,
			"desired_image", desiredImage,
		)
	}
	return hibernated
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
