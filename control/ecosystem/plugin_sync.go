package ecosystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vbot-controld/control/connectors/ssrf"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/plugins"
	"gorm.io/gorm"
)

// pluginCacheEntry caches a parsed declaration keyed by its content hash so a
// session does not re-unmarshal the same document on every tool lookup.
type pluginCacheEntry struct {
	decl *plugins.PluginDecl
	hash string
}

// SyncPluginsFromDir loads declarative plugin packages (vbot-hub `plugins/*.json`)
// into `plugin_declarations`. The flow mirrors SyncCatalogFromDir:
//
//   - missing directory is a no-op; malformed files are logged and skipped
//   - each file is validated (JSON syntax, format version, structure)
//   - the SHA-256 of the raw bytes drives an incremental upsert
//   - declarations from a hub source can be overwritten by the next sync;
//     admin-authored rows (source='admin') are never touched
//
// It returns the number of changed rows.
func (s *AppStore) SyncPluginsFromDir(ctx context.Context, dir string) (int, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	nowMs := time.Now().UnixMilli()
	synced := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(cleanDir, ent.Name()))
		if rerr != nil {
			slog.WarnContext(ctx, "hub plugin read error", "file", ent.Name(), "error", rerr)
			continue
		}
		decl, perr := plugins.ParseDecl(raw)
		if perr != nil {
			slog.WarnContext(ctx, "skipping invalid hub plugin", "file", ent.Name(), "error", perr)
			continue
		}
		if !strings.EqualFold(strings.TrimSuffix(ent.Name(), ".json"), decl.Slug) {
			slog.WarnContext(ctx, "hub plugin filename does not match slug, skipping", "file", ent.Name(), "slug", decl.Slug)
			continue
		}
		sum := sha256.Sum256(raw)
		hash := hex.EncodeToString(sum[:])
		changed, uerr := s.upsertHubPlugin(ctx, decl, string(raw), hash, nowMs)
		if uerr != nil {
			return synced, uerr
		}
		if changed {
			synced++
		}
	}
	return synced, nil
}

// upsertHubPlugin writes one declaration, preserving admin overrides.
func (s *AppStore) upsertHubPlugin(ctx context.Context, decl *plugins.PluginDecl, raw, hash string, nowMs int64) (bool, error) {
	var existing controldb.PluginDeclarationRecord
	err := s.gdb.WithContext(ctx).Where("slug = ?", decl.Slug).First(&existing).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		rec := controldb.PluginDeclarationRecord{
			Slug:            decl.Slug,
			Family:          decl.Family,
			Format:          decl.Format,
			DeclarationJSON: raw,
			SHA256:          hash,
			Source:          "hub:" + decl.Slug,
			Enabled:         1,
			UpdatedAtMs:     nowMs,
		}
		if ierr := s.gdb.WithContext(ctx).Create(&rec).Error; ierr != nil {
			return false, ierr
		}
		s.invalidatePluginCache(decl.Slug)
		return true, nil
	case err != nil:
		return false, err
	case !isHubCatalogSource(existing.Source):
		// Admin-authored declaration: hub sync must not overwrite it.
		return false, nil
	}
	if existing.SHA256 == hash {
		return false, nil
	}
	if uerr := s.gdb.WithContext(ctx).Model(&controldb.PluginDeclarationRecord{}).
		Where("slug = ?", decl.Slug).
		Updates(map[string]any{
			"family":           decl.Family,
			"format":           decl.Format,
			"declaration_json": raw,
			"sha256":           hash,
			"source":           "hub:" + decl.Slug,
			"updated_at_ms":    nowMs,
		}).Error; uerr != nil {
		return false, uerr
	}
	s.invalidatePluginCache(decl.Slug)
	return true, nil
}

// RemoveHubPlugins deletes tombstoned hub plugin declarations. Admin-authored
// rows (source='admin') are preserved, matching RemoveHubCatalogApps semantics.
func (s *AppStore) RemoveHubPlugins(ctx context.Context, slugs []string) (int, error) {
	removed := 0
	for _, rawSlug := range slugs {
		slug := strings.TrimSpace(rawSlug)
		if slug == "" {
			continue
		}
		var rec controldb.PluginDeclarationRecord
		err := s.gdb.WithContext(ctx).Select("source").Where("slug = ?", slug).First(&rec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubCatalogSource(rec.Source) {
			continue
		}
		res := s.gdb.WithContext(ctx).Where("slug = ? AND source = ?", slug, rec.Source).Delete(&controldb.PluginDeclarationRecord{})
		if res.Error != nil {
			return removed, res.Error
		}
		if res.RowsAffected > 0 {
			s.invalidatePluginCache(slug)
			removed++
		}
	}
	return removed, nil
}

// pluginCache is a per-process parsed-declaration cache keyed by slug. The
// hash guard keeps a stale parse from surviving a hub update.
type pluginCache struct {
	mu      sync.Mutex
	entries map[string]pluginCacheEntry
}

var pluginCacheStore = &pluginCache{entries: map[string]pluginCacheEntry{}}

func (s *AppStore) invalidatePluginCache(slug string) {
	pluginCacheStore.mu.Lock()
	delete(pluginCacheStore.entries, slug)
	pluginCacheStore.mu.Unlock()
}

// loadPluginDecl returns the parsed declaration for slug, consulting the
// process cache. Returns plugins.ErrNotFound when the row is absent or disabled.
func (s *AppStore) loadPluginDecl(ctx context.Context, slug string) (*plugins.PluginDecl, error) {
	var rec controldb.PluginDeclarationRecord
	err := s.gdb.WithContext(ctx).Where("slug = ?", slug).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, plugins.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if rec.Enabled == 0 {
		return nil, plugins.ErrNotFound
	}
	pluginCacheStore.mu.Lock()
	if entry, ok := pluginCacheStore.entries[slug]; ok && entry.hash == rec.SHA256 {
		pluginCacheStore.mu.Unlock()
		return entry.decl, nil
	}
	pluginCacheStore.mu.Unlock()

	decl, perr := plugins.ParseDecl([]byte(rec.DeclarationJSON))
	if perr != nil {
		return nil, perr
	}
	pluginCacheStore.mu.Lock()
	pluginCacheStore.entries[slug] = pluginCacheEntry{decl: decl, hash: rec.SHA256}
	pluginCacheStore.mu.Unlock()
	return decl, nil
}

// pluginEndpoint validates the endpoint once at load time so a malformed URL
// fails the lookup rather than the first outbound request.
func pluginEndpoint(raw string) (string, error) {
	return ssrf.ValidateExternalEndpoint(strings.TrimSpace(raw), false)
}
