package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// hubPollFloor is the shortest wait between two automatic checks (docs/design/hub-remote-sync.md §6.1).
const hubPollFloor = time.Duration(minHubPollIntervalSec) * time.Second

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
	TemplatesRemoved int    `json:"templates_removed,omitempty"`
	SkillsRemoved    int    `json:"skills_removed,omitempty"`
	AppsRemoved      int    `json:"apps_removed,omitempty"`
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

// SyncHub downloads the configured `vbot-hub` repo, validates the whole batch, and writes changed
// templates, public skills and MCP catalog entries without overwriting `source='admin'` edits.
// A manual sync runs even when the content is unchanged.
func (cp *ControlPlane) SyncHub(ctx context.Context, manual bool) (_ HubSyncStatus, retErr error) {
	s, err := cp.loadHubSettings(ctx)
	if err != nil {
		return HubSyncStatus{}, err
	}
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
	finishCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()

	prevRaw, err := q.Result(ctx, jobs.Hub, "catalog")
	var prev HubSyncStatus
	if err == nil && prevRaw != "" {
		err = json.Unmarshal([]byte(prevRaw), &prev)
	}
	if err != nil {
		// 读不到上次结果就不写库，免得把"线上当前版本"弄丢。
		return prev, errors.Join(err, q.Finish(finishCtx, j, time.Now(), prevRaw, true))
	}
	if j.Revision != digest {
		// 另一个 controld 已经把任务换成了更新的内容：原样放回，留给下一轮处理那一版。
		j.Revision = digest
		ferr := q.Finish(finishCtx, j, time.Now(), prevRaw, false)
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
	var errs []string
	if removed, verr := validateHubDir(snap.Dir); verr != nil {
		errs = append(errs, "校验未通过: "+verr.Error())
	} else {
		errs = cp.applyHubDir(writeCtx, snap.Dir, removed, &st)
	}
	st.LastSyncedAtMs = time.Now().UnixMilli()
	st.LastError = strings.Join(errs, "; ")
	var syncErr error
	if len(errs) > 0 {
		syncErr = errors.New(st.LastError)
	} else {
		st.SyncedRepo, st.SyncedRef, st.SyncedCommit, st.SyncedAtMs = s.Repo, s.Ref, snap.Commit, st.LastSyncedAtMs
	}
	raw, _ := json.Marshal(st)
	return st, errors.Join(syncErr, q.Finish(finishCtx, j, time.Now(), string(raw), syncErr != nil))
}

// applyHubDir writes one validated hub snapshot with the existing per-table sync and tombstone logic.
func (cp *ControlPlane) applyHubDir(ctx context.Context, root string, removed hubRemovedManifest, st *HubSyncStatus) []string {
	var errs []string
	add := func(label string, err error) {
		if err != nil {
			errs = append(errs, label+": "+err.Error())
		}
	}
	var err error
	if bots := cp.Bots; bots != nil {
		st.TemplatesUpdated, err = bots.SyncTemplatesFromDir(ctx, filepath.Join(root, "bots"))
		add("bots", err)
		st.SkillsUpdated, err = bots.SyncPublicSkillsFromDir(ctx, filepath.Join(root, "skills"))
		add("skills", err)
		if len(removed.Bots) > 0 {
			st.TemplatesRemoved, err = bots.RemoveHubTemplates(ctx, removed.Bots)
			add("bots-remove", err)
		}
		if len(removed.Skills) > 0 {
			st.SkillsRemoved, err = bots.RemoveHubPublicSkills(ctx, removed.Skills)
			add("skills-remove", err)
		}
	}
	if apps := cp.Apps; apps != nil {
		st.AppsUpdated, err = apps.SyncCatalogFromDir(filepath.Join(root, "mcp"))
		add("mcp", err)
		if len(removed.MCP) > 0 {
			st.AppsRemoved, err = apps.RemoveHubCatalogApps(ctx, removed.MCP)
			add("mcp-remove", err)
		}
	}
	return errs
}

// StartHubSync runs the automatic pull loop in the background. The first check happens immediately;
// a check only syncs when a repo is set, the interval is non-zero, and an admin has already synced
// this repo and ref manually once (docs/design/hub-remote-sync.md §6.4).
func (cp *ControlPlane) StartHubSync(ctx context.Context) {
	if cp == nil {
		return
	}
	go func() {
		for {
			wait := cp.pollHubOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
}

func (cp *ControlPlane) pollHubOnce(ctx context.Context) time.Duration {
	s, err := cp.loadHubSettings(ctx)
	if err != nil {
		slog.WarnContext(ctx, "hub settings unavailable", "error", err)
		return hubPollFloor
	}
	if s.Repo == "" || s.PollIntervalSec <= 0 {
		return hubPollFloor
	}
	wait := max(time.Duration(s.PollIntervalSec)*time.Second, hubPollFloor)
	if prev := cp.GetHubSyncStatus(); prev.SyncedRepo != s.Repo || prev.SyncedRef != s.Ref {
		return hubPollFloor
	}
	st, err := cp.SyncHub(ctx, false)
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
	return wait
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
