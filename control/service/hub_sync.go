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
	"time"

	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/curu-labs/vbot-controld/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// HubSyncStatus reports the current external `vbot-hub` hot-reload configuration and latest sync result.
type HubSyncStatus struct {
	Configured       bool   `json:"configured"`
	HubDir           string `json:"hub_dir,omitempty"`
	BotsDir          string `json:"bots_dir,omitempty"`
	SkillsDir        string `json:"skills_dir,omitempty"`
	MCPDir           string `json:"mcp_dir,omitempty"`
	LastSyncedAtMs   int64  `json:"last_synced_at_ms,omitempty"`
	TemplatesUpdated int    `json:"templates_updated"`
	SkillsUpdated    int    `json:"skills_updated"`
	AppsUpdated      int    `json:"apps_updated"`
	TemplatesRemoved int    `json:"templates_removed,omitempty"`
	SkillsRemoved    int    `json:"skills_removed,omitempty"`
	AppsRemoved      int    `json:"apps_removed,omitempty"`
	Digest           string `json:"digest,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

type hubRemovedManifest struct {
	Bots   []string `json:"bots"`
	Skills []string `json:"skills"`
	MCP    []string `json:"mcp"`
}

func (cp *ControlPlane) resolveHubDirs() (botsDir, skillsDir, mcpDir string, configured bool) {
	hubRoot := strings.TrimSpace(cp.HubDir)
	mcpOverride := strings.TrimSpace(cp.HubMCPDir)
	if hubRoot != "" {
		botsDir = filepath.Join(hubRoot, "bots")
		skillsDir = filepath.Join(hubRoot, "skills")
		mcpDir = filepath.Join(hubRoot, "mcp")
	}
	if mcpOverride != "" {
		mcpDir = mcpOverride
	}
	configured = botsDir != "" || skillsDir != "" || mcpDir != ""
	return
}

func computeHubDigest(hubRoot, botsDir, skillsDir, mcpDir string) string {
	h := sha256.New()
	hashFile := func(label, filePath string) {
		h.Write([]byte(label + ":"))
		if filePath == "" {
			h.Write([]byte("none\n"))
			return
		}
		raw, err := os.ReadFile(filePath)
		if err != nil {
			h.Write([]byte("missing\n"))
			return
		}
		sum := sha256.Sum256(raw)
		h.Write([]byte(hex.EncodeToString(sum[:]) + "\n"))
	}
	hashDir := func(label, dir, ext string) {
		h.Write([]byte(label + ":"))
		if dir == "" {
			h.Write([]byte("none\n"))
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			h.Write([]byte("missing\n"))
			return
		}
		names := make([]string, 0, len(entries))
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasSuffix(ent.Name(), ext) && !strings.HasPrefix(ent.Name(), ".") {
				names = append(names, ent.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			raw, rerr := os.ReadFile(filepath.Join(dir, name))
			if rerr != nil {
				continue
			}
			sum := sha256.Sum256(raw)
			h.Write([]byte(name + "=" + hex.EncodeToString(sum[:]) + ";"))
		}
		h.Write([]byte("\n"))
	}
	hashDir("bots", botsDir, ".json")
	hashDir("skills", skillsDir, ".md")
	hashDir("mcp", mcpDir, ".json")
	// MCP 图标存放在 mcp/icons/*.svg，也要计入摘要，这样只换图标、不改 json 时同步照样会触发。
	if mcpDir != "" {
		hashDir("mcp-icons", filepath.Join(mcpDir, "icons"), ".svg")
	}
	if hubRoot != "" {
		hashFile("catalog", filepath.Join(hubRoot, "catalog.json"))
		hashFile("removed", filepath.Join(hubRoot, "removed.json"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func loadHubTombstones(hubRoot string) (hubRemovedManifest, error) {
	hubRoot = strings.TrimSpace(hubRoot)
	if hubRoot == "" {
		return hubRemovedManifest{}, nil
	}
	if raw, err := os.ReadFile(filepath.Join(hubRoot, "catalog.json")); err == nil {
		var cat struct {
			Removed *hubRemovedManifest `json:"removed"`
		}
		if jerr := json.Unmarshal(raw, &cat); jerr != nil {
			return hubRemovedManifest{}, jerr
		}
		if cat.Removed != nil {
			return *cat.Removed, nil
		}
	} else if !os.IsNotExist(err) {
		return hubRemovedManifest{}, err
	}

	if raw, err := os.ReadFile(filepath.Join(hubRoot, "removed.json")); err == nil {
		var rem hubRemovedManifest
		if jerr := json.Unmarshal(raw, &rem); jerr != nil {
			return hubRemovedManifest{}, jerr
		}
		return rem, nil
	} else if !os.IsNotExist(err) {
		return hubRemovedManifest{}, err
	}
	return hubRemovedManifest{}, nil
}

func filterInactiveTombstones(slugs []string, dir, ext string) []string {
	if len(slugs) == 0 {
		return nil
	}
	out := make([]string, 0, len(slugs))
	for _, raw := range slugs {
		slug := strings.TrimSpace(raw)
		if slug == "" {
			continue
		}
		if dir != "" {
			if _, err := os.Stat(filepath.Join(dir, slug+ext)); err == nil {
				// Still present on disk as an active file; never tombstone active entries.
				continue
			}
		}
		out = append(out, slug)
	}
	return out
}

// GetHubSyncStatus returns the latest snapshot of external Hub hot-reload state.
func (cp *ControlPlane) GetHubSyncStatus() HubSyncStatus {
	botsDir, skillsDir, mcpDir, configured := cp.resolveHubDirs()
	var st HubSyncStatus
	if configured && cp.Agent != nil {
		raw, err := cp.jobQueue().Result(context.Background(), jobs.Hub, "catalog")
		if err != nil {
			st.LastError = err.Error()
		} else if raw != "" {
			if err := json.Unmarshal([]byte(raw), &st); err != nil {
				st.LastError = err.Error()
			}
		}
	}
	st.Configured = configured
	st.HubDir = strings.TrimSpace(cp.HubDir)
	st.BotsDir = botsDir
	st.SkillsDir = skillsDir
	st.MCPDir = mcpDir
	return st
}

func (cp *ControlPlane) EnsureHubSyncedOnce(ctx context.Context) {
	_, _, _, configured := cp.resolveHubDirs()
	if !configured {
		return
	}
	if cp.GetHubSyncStatus().LastSyncedAtMs != 0 {
		return
	}
	_, _ = cp.SyncHub(ctx, false)
}

// SyncHub incrementally reloads changed `bots/*.json`, `skills/*.md`, and `mcp/*.json` files from the
// external `vbot-hub` directory into the Control Plane database without restarting or overwriting `source='admin'` edits.
func (cp *ControlPlane) SyncHub(ctx context.Context, force bool) (_ HubSyncStatus, retErr error) {
	botsDir, skillsDir, mcpDir, configured := cp.resolveHubDirs()
	if !configured {
		return HubSyncStatus{Configured: false}, nil
	}
	ctx, span := telemetry.Tracer("control/service").Start(ctx, "job.hub_sync",
		trace.WithNewRoot(),
		trace.WithAttributes(attribute.Bool("force", force)),
	)
	defer func() {
		if retErr != nil {
			span.RecordError(retErr)
			span.SetStatus(codes.Error, retErr.Error())
		}
		span.End()
	}()
	if cp.Agent == nil {
		return HubSyncStatus{}, errors.New("missing job database")
	}
	q := cp.jobQueue()
	hubRoot := strings.TrimSpace(cp.HubDir)
	digest := computeHubDigest(hubRoot, botsDir, skillsDir, mcpDir)
	now := time.Now()
	if err := q.Schedule(ctx, jobs.Hub, "catalog", digest, now, force); err != nil {
		return HubSyncStatus{}, err
	}
	j, ok, err := q.Claim(ctx, jobs.Hub, "catalog", now)
	if err != nil {
		return HubSyncStatus{}, err
	}
	if !ok {
		st := cp.GetHubSyncStatus()
		if force {
			return st, errors.New("catalog sync already in progress")
		}
		st.TemplatesUpdated, st.SkillsUpdated, st.AppsUpdated = 0, 0, 0
		st.TemplatesRemoved, st.SkillsRemoved, st.AppsRemoved = 0, 0, 0
		return st, nil
	}
	ctx, cancel := context.WithTimeout(ctx, jobs.Timeout)
	defer cancel()
	bots := cp.Bots
	apps := cp.Apps
	var errs []string
	var nTpl, nSk, nApps int
	var rmTpl, rmSk, rmApps int
	if bots != nil && botsDir != "" {
		n, err := bots.SyncTemplatesFromDir(ctx, botsDir)
		nTpl = n
		if err != nil {
			errs = append(errs, "bots: "+err.Error())
		}
	}
	if bots != nil && skillsDir != "" {
		n, err := bots.SyncPublicSkillsFromDir(ctx, skillsDir)
		nSk = n
		if err != nil {
			errs = append(errs, "skills: "+err.Error())
		}
	}
	if apps != nil && mcpDir != "" {
		n, err := apps.SyncCatalogFromDir(mcpDir)
		nApps = n
		if err != nil {
			errs = append(errs, "mcp: "+err.Error())
		}
	}
	if hubRoot != "" {
		tombstones, terr := loadHubTombstones(hubRoot)
		if terr != nil {
			errs = append(errs, "removed: "+terr.Error())
		} else {
			if bots != nil {
				if slugs := filterInactiveTombstones(tombstones.Bots, botsDir, ".json"); len(slugs) > 0 {
					n, rerr := bots.RemoveHubTemplates(ctx, slugs)
					rmTpl = n
					if rerr != nil {
						errs = append(errs, "bots-remove: "+rerr.Error())
					}
				}
				if names := filterInactiveTombstones(tombstones.Skills, skillsDir, ".md"); len(names) > 0 {
					n, rerr := bots.RemoveHubPublicSkills(ctx, names)
					rmSk = n
					if rerr != nil {
						errs = append(errs, "skills-remove: "+rerr.Error())
					}
				}
			}
			if apps != nil {
				if slugs := filterInactiveTombstones(tombstones.MCP, mcpDir, ".json"); len(slugs) > 0 {
					n, rerr := apps.RemoveHubCatalogApps(ctx, slugs)
					rmApps = n
					if rerr != nil {
						errs = append(errs, "mcp-remove: "+rerr.Error())
					}
				}
			}
		}
	}

	var firstErr error
	errText := strings.Join(errs, "; ")
	if len(errs) > 0 {
		firstErr = os.ErrInvalid
	}
	st := HubSyncStatus{
		Configured:       true,
		HubDir:           hubRoot,
		BotsDir:          botsDir,
		SkillsDir:        skillsDir,
		MCPDir:           mcpDir,
		LastSyncedAtMs:   time.Now().UnixMilli(),
		TemplatesUpdated: nTpl,
		SkillsUpdated:    nSk,
		AppsUpdated:      nApps,
		TemplatesRemoved: rmTpl,
		SkillsRemoved:    rmSk,
		AppsRemoved:      rmApps,
		Digest:           digest,
		LastError:        errText,
	}
	raw, _ := json.Marshal(st)
	finishCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	return st, errors.Join(firstErr, q.Finish(finishCtx, j, time.Now(), string(raw), firstErr != nil))
}

// StartHubSync performs an initial non-blocking sync of `vbot-hub` on startup and polls for file changes
// every `interval` so prompt, skill, and MCP edits take effect live without rebuilding or restarting `controld`.
func (cp *ControlPlane) StartHubSync(ctx context.Context, interval time.Duration) {
	if cp == nil {
		return
	}
	_, _, _, configured := cp.resolveHubDirs()
	if !configured {
		slog.InfoContext(ctx, "hub directory not configured; starting without external hub seeds")
		return
	}
	st, err := cp.SyncHub(ctx, false)
	if err != nil {
		slog.WarnContext(ctx, "initial hub sync completed with warnings", "error", st.LastError)
	} else {
		slog.InfoContext(ctx, "synced external hub",
			"dir", firstNonEmpty(st.HubDir, st.MCPDir),
			"templates", st.TemplatesUpdated,
			"skills", st.SkillsUpdated,
			"mcp", st.AppsUpdated,
		)
	}
	if interval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				res, serr := cp.SyncHub(ctx, false)
				if serr != nil {
					slog.WarnContext(ctx, "hub hot-reload warning", "error", res.LastError)
				} else if res.TemplatesUpdated > 0 || res.SkillsUpdated > 0 || res.AppsUpdated > 0 ||
					res.TemplatesRemoved > 0 || res.SkillsRemoved > 0 || res.AppsRemoved > 0 {
					slog.InfoContext(ctx, "hub hot-reloaded changes",
						"templates_updated", res.TemplatesUpdated,
						"templates_removed", res.TemplatesRemoved,
						"skills_updated", res.SkillsUpdated,
						"skills_removed", res.SkillsRemoved,
						"mcp_updated", res.AppsUpdated,
						"mcp_removed", res.AppsRemoved,
					)
				}
			}
		}
	}()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
