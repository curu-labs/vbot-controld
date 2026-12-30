package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	// hubPollFloor is the shortest wait between two automatic downloads (docs/design/hub-remote-sync.md §6.1).
	hubPollFloor = time.Duration(minHubPollIntervalSec) * time.Second
	// hubPollTick is how often the loop re-reads the settings to see whether a download is due.
	hubPollTick = 15 * time.Second
)

// ErrHubSyncBusy is returned to a manual sync when another sync holds the job.
var ErrHubSyncBusy = errors.New("hub 同步进行中，请稍后再试")

// HubSyncStatus reports the remote `vbot-hub` sync state.
type HubSyncStatus struct {
	Configured bool `json:"configured"`
	// 最近一次同步（存在任务记录里）。
	Repo             string `json:"repo,omitempty"`
	Ref              string `json:"ref,omitempty"`
	Commit           string `json:"commit,omitempty"`
	LastSyncedAtMs   int64  `json:"last_synced_at_ms,omitempty"`
	TemplatesUpdated int    `json:"templates_updated"`
	SkillsUpdated    int    `json:"skills_updated"`
	AppsUpdated      int    `json:"apps_updated"`
	PluginsUpdated   int    `json:"plugins_updated,omitempty"`
	TemplatesRemoved int    `json:"templates_removed,omitempty"`
	SkillsRemoved    int    `json:"skills_removed,omitempty"`
	AppsRemoved      int    `json:"apps_removed,omitempty"`
	PluginsRemoved   int    `json:"plugins_removed,omitempty"`
	Digest           string `json:"digest,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	// 线上当前版本：最近一次成功的同步，失败时从上次结果里带过来。
	SyncedRepo   string `json:"synced_repo,omitempty"`
	SyncedRef    string `json:"synced_ref,omitempty"`
	SyncedCommit string `json:"synced_commit,omitempty"`
	SyncedAtMs   int64  `json:"synced_at_ms,omitempty"`
	// 最近一次检查：记在当前 controld 的内存里，包括下载失败。
	LastCheckAtMs  int64  `json:"last_check_at_ms,omitempty"`
	LastCheckError string `json:"last_check_error,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
}

type hubCheckState struct {
	mu             sync.Mutex
	atMs           int64
	err            string
	tokenExpiresAt string
	autoAt         time.Time // 最近一次自动下载的开始时间
}

func (h *hubCheckState) record(err error, tokenExpiresAt string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.atMs = time.Now().UnixMilli()
	h.err = ""
	if err != nil {
		h.err = err.Error()
	}
	h.tokenExpiresAt = tokenExpiresAt
}

// autoDue reports whether the interval has passed since this replica's last automatic download (never: due now),
// and if so starts a new interval. Manual syncs do not move it.
func (h *hubCheckState) autoDue(interval time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.autoAt.IsZero() && time.Since(h.autoAt) < interval {
		return false
	}
	h.autoAt = time.Now()
	return true
}

func (h *hubCheckState) fill(st *HubSyncStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st.LastCheckAtMs, st.LastCheckError, st.TokenExpiresAt = h.atMs, h.err, h.tokenExpiresAt
}

// computeHubDigest fingerprints the extracted content; it is the job revision, so commits that only
// touch other files (README etc.) do not trigger a write.
func computeHubDigest(root string) string {
	h := sha256.New()
	hashDir := func(label, dir, ext string) {
		h.Write([]byte(label + ":"))
		names, _ := listHubFiles(dir, ext)
		sort.Strings(names)
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			h.Write([]byte(name + "=" + sha256Hex(raw) + ";"))
		}
		h.Write([]byte("\n"))
	}
	hashDir("bots", filepath.Join(root, "bots"), ".json")
	hashDir("skills", filepath.Join(root, "skills"), ".md")
	hashDir("mcp", filepath.Join(root, "mcp"), ".json")
	hashDir("mcp-icons", filepath.Join(root, "mcp", "icons"), ".svg")
	hashDir("plugins", filepath.Join(root, "plugins"), ".json")
	raw, _ := os.ReadFile(filepath.Join(root, "catalog.json"))
	h.Write([]byte("catalog:" + sha256Hex(raw) + "\n"))
	return hex.EncodeToString(h.Sum(nil))
}

// GetHubSyncStatus returns the latest sync result plus this replica's last check.
func (cp *ControlPlane) GetHubSyncStatus() HubSyncStatus {
	ctx := context.Background()
	var st HubSyncStatus
	if cp.Agent != nil {
		raw, err := cp.jobQueue().Result(ctx, jobs.Hub, "catalog")
		if err != nil {
			st.LastError = err.Error()
		} else if raw != "" {
			if err := json.Unmarshal([]byte(raw), &st); err != nil {
				st.LastError = err.Error()
			}
		}
	}
	rec, err := cp.hubSettingsRecord(ctx)
	st.Configured = err == nil && rec.HubRepo != ""
	cp.hubCheck.fill(&st)
	return st
}

// ErrHubSettingsChanged is returned when an admin changed the repo or ref while a sync was running:
// what was downloaded belongs to the old settings and is thrown away instead of written.
var ErrHubSettingsChanged = errors.New("hub 设置在同步期间被修改，已放弃本次下载的内容，请重试")

// SyncHub downloads the configured `vbot-hub` repo, validates the whole batch, and writes changed
// templates, public skills and MCP catalog entries without overwriting `source='admin'` edits.
// A manual sync runs even when the content is unchanged.
func (cp *ControlPlane) SyncHub(ctx context.Context, manual bool) (HubSyncStatus, error) {
	s, err := cp.loadHubSettings(ctx)
	if err != nil {
		return HubSyncStatus{}, err
	}
	return cp.syncHub(ctx, s, manual)
}

// syncHub runs one sync with the given settings snapshot. The snapshot is used for the download, the status and
// the final check inside the write transaction, so a settings change in between can never be mixed with old content.
func (cp *ControlPlane) syncHub(ctx context.Context, s hubSettings, manual bool) (_ HubSyncStatus, retErr error) {
	if s.Repo == "" {
		return HubSyncStatus{Configured: false}, nil
	}
	ctx, span := telemetry.Tracer("control/service").Start(ctx, "job.hub_sync",
		trace.WithNewRoot(),
		trace.WithAttributes(attribute.Bool("manual", manual), attribute.String("repo", s.Repo), attribute.String("ref", s.Ref)),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	snap, err := cp.downloadHub(ctx, s)
	cp.hubCheck.record(err, snap.TokenExpiresAt)
	if err != nil {
		return cp.GetHubSyncStatus(), err
	}
	defer os.RemoveAll(snap.Dir)
	st, err := cp.syncHubDir(ctx, s, snap, manual)
	cp.hubCheck.fill(&st)
	return st, err
}

func (cp *ControlPlane) syncHubDir(ctx context.Context, s hubSettings, snap hubSnapshot, manual bool) (HubSyncStatus, error) {
	if cp.Agent == nil {
		return HubSyncStatus{}, errors.New("missing job database")
	}
	q := cp.jobQueue()
	digest := computeHubDigest(snap.Dir)
	now := time.Now()
	if err := q.Schedule(ctx, jobs.Hub, "catalog", digest, now, manual); err != nil {
		return HubSyncStatus{}, err
	}
	j, ok, err := q.Claim(ctx, jobs.Hub, "catalog", now)
	if err != nil {
		return HubSyncStatus{}, err
	}
	if !ok {
		st := cp.GetHubSyncStatus()
		if manual {
			return st, ErrHubSyncBusy
		}
		st.TemplatesUpdated, st.SkillsUpdated, st.AppsUpdated = 0, 0, 0
		st.TemplatesRemoved, st.SkillsRemoved, st.AppsRemoved = 0, 0, 0
		return st, nil
	}
	// 释放租约的 5 秒超时要在下载、校验、写库都结束以后才开始计时：写库可能花很久，提前创建的超时会在收尾前就过期。
	finish := func(result string, failed bool) error {
		fctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		return q.Finish(fctx, j, time.Now(), result, failed)
	}
	// 让 Finish 的"版本一致才改下次执行时间"条件不成立：任务保持原样（仍待执行），只释放租约、写回旧结果。
	putBack := func(result string) error {
		j.Revision = ""
		return finish(result, false)
	}

	prevRaw, err := q.Result(ctx, jobs.Hub, "catalog")
	var prev HubSyncStatus
	if err == nil && prevRaw != "" {
		err = json.Unmarshal([]byte(prevRaw), &prev)
	}
	if err != nil {
		// 读不到上次结果就不写库，免得把"线上当前版本"弄丢。
		return prev, errors.Join(err, finish(prevRaw, true))
	}
	if j.Revision != digest {
		// 另一个 controld 已经把任务换成了更新的内容：原样放回，留给下一轮处理那一版。
		ferr := putBack(prevRaw)
		if manual {
			return prev, errors.Join(ErrHubSyncBusy, ferr)
		}
		return prev, ferr
	}

	st := HubSyncStatus{
		Configured:   true,
		Repo:         s.Repo,
		Ref:          s.Ref,
		Commit:       snap.Commit,
		Digest:       digest,
		SyncedRepo:   prev.SyncedRepo,
		SyncedRef:    prev.SyncedRef,
		SyncedCommit: prev.SyncedCommit,
		SyncedAtMs:   prev.SyncedAtMs,
	}
	writeCtx, cancel := context.WithTimeout(ctx, jobs.Timeout)
	defer cancel()
	var syncErr error
	if removed, verr := validateHubDir(snap.Dir); verr != nil {
		syncErr = errors.New("校验未通过: " + verr.Error())
	} else {
		syncErr = cp.applyHubDir(writeCtx, s, snap.Dir, removed, &st)
	}
	if errors.Is(syncErr, ErrHubSettingsChanged) {
		// 不是内容有问题，不记失败、不退避；上次结果原样保留。
		return prev, errors.Join(syncErr, putBack(prevRaw))
	}
	st.LastSyncedAtMs = time.Now().UnixMilli()
	if syncErr != nil {
		st.LastError = syncErr.Error()
	} else {
		st.SyncedRepo, st.SyncedRef, st.SyncedCommit, st.SyncedAtMs = s.Repo, s.Ref, snap.Commit, st.LastSyncedAtMs
	}
	raw, _ := json.Marshal(st)
	return st, errors.Join(syncErr, finish(string(raw), syncErr != nil))
}

// applyHubDir writes one validated hub snapshot as a single transaction: templates, skills, MCP entries and
// tombstones all land together or not at all. Inside the transaction it re-reads the settings row (locked until
// commit) and refuses to write when the repo or ref no longer matches what was downloaded.
func (cp *ControlPlane) applyHubDir(ctx context.Context, s hubSettings, root string, removed hubRemovedManifest, st *HubSyncStatus) error {
	gdb, ok := cp.GORMDatabase()
	if !ok {
		return errors.New("missing database")
	}
	var counts HubSyncStatus
	err := gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec controldb.PlatformSettingRecord
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ?", controldb.PlatformSettingsSingletonID).Limit(1).Find(&rec).Error; err != nil {
			return err
		}
		if rec.HubRepo != s.Repo || firstNonEmpty(rec.HubRef, defaultHubRef) != s.Ref {
			return ErrHubSettingsChanged
		}
		type step struct {
			label string
			n     *int
			run   func() (int, error)
		}
		var steps []step
		if cp.Bots != nil {
			bots := cp.Bots.WithTx(tx)
			steps = append(steps,
				step{"bots", &counts.TemplatesUpdated, func() (int, error) { return bots.SyncTemplatesFromDir(ctx, filepath.Join(root, "bots")) }},
				step{"skills", &counts.SkillsUpdated, func() (int, error) { return bots.SyncPublicSkillsFromDir(ctx, filepath.Join(root, "skills")) }},
				step{"bots-remove", &counts.TemplatesRemoved, func() (int, error) { return bots.RemoveHubTemplates(ctx, removed.Bots) }},
				step{"skills-remove", &counts.SkillsRemoved, func() (int, error) { return bots.RemoveHubPublicSkills(ctx, removed.Skills) }},
			)
		}
		if cp.Apps != nil {
			apps := cp.Apps.WithTx(tx)
			steps = append(steps,
				step{"mcp", &counts.AppsUpdated, func() (int, error) { return apps.SyncCatalogFromDir(ctx, filepath.Join(root, "mcp")) }},
				step{"mcp-remove", &counts.AppsRemoved, func() (int, error) { return apps.RemoveHubCatalogApps(ctx, removed.MCP) }},
				step{"plugins", &counts.PluginsUpdated, func() (int, error) { return apps.SyncPluginsFromDir(ctx, filepath.Join(root, "plugins")) }},
				step{"plugins-remove", &counts.PluginsRemoved, func() (int, error) { return apps.RemoveHubPlugins(ctx, removed.Plugins) }},
			)
		}
		for _, step := range steps {
			n, err := step.run()
			if err != nil {
				return fmt.Errorf("%s: %w", step.label, err)
			}
			*step.n = n
		}
		return nil
	})
	if err != nil {
		return err // 事务已回滚：什么都没写，状态里的计数保持 0
	}
	st.TemplatesUpdated, st.SkillsUpdated, st.AppsUpdated = counts.TemplatesUpdated, counts.SkillsUpdated, counts.AppsUpdated
	st.TemplatesRemoved, st.SkillsRemoved, st.AppsRemoved = counts.TemplatesRemoved, counts.SkillsRemoved, counts.AppsRemoved
	return nil
}

// StartHubSync runs the automatic pull loop in the background. It looks at the settings often (so an interval
// changed from a day to a minute takes effect within seconds), and downloads only when the configured interval
// has passed since this replica's last automatic download.
func (cp *ControlPlane) StartHubSync(ctx context.Context) {
	if cp == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(hubPollTick)
		defer ticker.Stop()
		for {
			cp.pollHubOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// pollHubOnce downloads when it is due: a repo is set, the interval is non-zero, an admin has already synced this
// repo and ref manually once (docs/design/hub-remote-sync.md §6.4), and the interval has passed. Settings are read
// once and that same snapshot drives both the checks and the download.
func (cp *ControlPlane) pollHubOnce(ctx context.Context) {
	s, err := cp.loadHubSettings(ctx)
	if err != nil {
		slog.WarnContext(ctx, "hub settings unavailable", "error", err)
		return
	}
	if s.Repo == "" || s.PollIntervalSec <= 0 {
		return
	}
	interval := max(time.Duration(s.PollIntervalSec)*time.Second, hubPollFloor)
	if prev := cp.GetHubSyncStatus(); prev.SyncedRepo != s.Repo || prev.SyncedRef != s.Ref {
		return
	}
	if !cp.hubCheck.autoDue(interval) {
		return
	}
	st, err := cp.syncHub(ctx, s, false)
	switch {
	case err != nil:
		slog.WarnContext(ctx, "hub sync failed", "repo", s.Repo, "ref", s.Ref, "error", err)
	case st.TemplatesUpdated+st.SkillsUpdated+st.AppsUpdated+st.TemplatesRemoved+st.SkillsRemoved+st.AppsRemoved > 0:
		slog.InfoContext(ctx, "hub synced changes",
			"repo", s.Repo, "ref", s.Ref, "commit", st.Commit,
			"templates_updated", st.TemplatesUpdated, "templates_removed", st.TemplatesRemoved,
			"skills_updated", st.SkillsUpdated, "skills_removed", st.SkillsRemoved,
			"mcp_updated", st.AppsUpdated, "mcp_removed", st.AppsRemoved,
		)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
