package bot

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
)

// BotTemplate defines a pure declarative `BotSpec` role preset ("Start Lean" templates).
// Runtime truth lives in the `bot_market_templates` database table (synced dynamically from
// external `vbot-hub/bots/*.json` or managed online via `admin.market.*` RPCs — zero hardcoded prompts).
type BotTemplate struct {
	TemplateID        string   `json:"template_id"`
	Name              string   `json:"name"`
	Avatar            string   `json:"avatar"`
	Role              string   `json:"role"`
	Tagline           string   `json:"tagline"`
	Instructions      string   `json:"instructions"`
	ToolsAllowlist    []string `json:"tools_allowlist"`
	RequireRules      []string `json:"require_rules"`
	AllowRules        []string `json:"allow_rules"`
	DefaultPrimary    bool     `json:"default_primary"`
	GettingStarted    string   `json:"getting_started,omitempty"`
	SuggestedSchedule string   `json:"suggested_schedule,omitempty"`
}

func isHubOrSeedSource(src string) bool {
	return strings.HasPrefix(src, "hub:") || strings.HasPrefix(src, "seed:") || src == "hub" || src == "seed"
}

// MarketTemplateToBotTemplate projects a DB `MarketTemplate` row onto the `bot.templates` wire shape.
func MarketTemplateToBotTemplate(item MarketTemplate) BotTemplate {
	id := item.TemplateID
	if isHubOrSeedSource(item.Source) && strings.HasPrefix(id, "builtin-") {
		id = strings.TrimPrefix(id, "builtin-")
	}
	var sched string
	for _, r := range item.Package.Routines {
		if strings.TrimSpace(r.CronExpr) != "" {
			sched = strings.TrimSpace(r.CronExpr)
			break
		}
	}
	return BotTemplate{
		TemplateID:        id,
		Name:              item.Name,
		Avatar:            item.Avatar,
		Role:              item.Role,
		Tagline:           item.Tagline,
		Instructions:      item.Package.Instructions,
		ToolsAllowlist:    item.Package.ToolsAllowlist,
		RequireRules:      item.Package.RequireRules,
		AllowRules:        item.Package.AllowRules,
		DefaultPrimary:    item.Package.DefaultPrimary || id == "chief-assistant",
		GettingStarted:    strings.TrimSpace(item.Package.GettingStarted),
		SuggestedSchedule: sched,
	}
}

// ListOfficialTemplates queries enabled templates from `bot_market_templates` (primary template first).
func (s *SQLStore) ListOfficialTemplates(ctx context.Context) ([]BotTemplate, error) {
	items, err := s.ListMarketTemplates(ctx, false)
	if err != nil {
		return nil, err
	}
	out := make([]BotTemplate, 0, len(items))
	for _, item := range items {
		out = append(out, MarketTemplateToBotTemplate(item))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].DefaultPrimary != out[j].DefaultPrimary {
			return out[i].DefaultPrimary
		}
		return out[i].TemplateID < out[j].TemplateID
	})
	return out, nil
}

// ResolveTemplate looks up an enabled template by slug (e.g. "chief-assistant") or full ID ("builtin-chief-assistant").
func (s *SQLStore) ResolveTemplate(ctx context.Context, templateID string) (BotTemplate, bool) {
	clean := strings.TrimSpace(templateID)
	if clean == "" {
		return BotTemplate{}, false
	}
	item, err := s.GetMarketTemplate(ctx, clean)
	if err != nil || !item.Enabled {
		return BotTemplate{}, false
	}
	return MarketTemplateToBotTemplate(item), true
}

// LookupGettingStartedByRole finds the declarative `getting_started` skill declared on the
// enabled market template matching `role`, avoiding hardcoded role-to-skill maps in controld.
func (s *SQLStore) LookupGettingStartedByRole(ctx context.Context, role string) string {
	cleanRole := strings.ToLower(strings.TrimSpace(role))
	if cleanRole == "" {
		return ""
	}
	items, err := s.ListOfficialTemplates(ctx)
	if err != nil {
		return ""
	}
	for _, tpl := range items {
		if strings.EqualFold(strings.TrimSpace(tpl.Role), cleanRole) && strings.TrimSpace(tpl.GettingStarted) != "" {
			return strings.TrimSpace(tpl.GettingStarted)
		}
	}
	return ""
}

// SyncTemplatesFromDir loads declarative `bots/*.json` packages from `vbot-hub/bots` into `bot_market_templates`.
// Following `bot-lite` (`SeedBuiltinTemplates`):
// - Missing directory is a no-op (non-fatal); invalid individual files are logged and skipped.
// - Updates content when `source` is `hub:*` or `seed:*` while preserving admin `enabled` toggle.
// - Never overwrites templates modified or created online by admins (`source = 'admin'`).
func (s *SQLStore) SyncTemplatesFromDir(ctx context.Context, dir string) (int, error) {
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
		slug := strings.TrimSuffix(ent.Name(), ".json")
		if slug == "" {
			continue
		}
		rawBytes, rerr := os.ReadFile(filepath.Join(cleanDir, ent.Name()))
		if rerr != nil {
			slog.WarnContext(ctx, "hub template read error", "file", ent.Name(), "error", rerr)
			continue
		}
		pkg, perr := ParseBotSpecPackage(rawBytes)
		if perr != nil {
			slog.WarnContext(ctx, "skipping invalid hub template", "file", ent.Name(), "error", perr)
			continue
		}
		normalizedBytes, merr := json.Marshal(pkg)
		if merr != nil {
			continue
		}
		normalizedRaw := string(normalizedBytes)
		tplID := "builtin-" + slug
		src := "hub:" + slug
		tagline := strings.TrimSpace(pkg.Description)

		var cur controldb.BotMarketTemplateRecord
		qerr := s.gdb.WithContext(ctx).
			Select("source, payload_json, name, avatar, role, tagline").
			Where("template_id = ?", tplID).
			First(&cur).Error

		switch {
		case errors.Is(qerr, gorm.ErrRecordNotFound):
			rec := controldb.BotMarketTemplateRecord{
				TemplateID:  tplID,
				Name:        pkg.Name,
				Avatar:      pkg.Avatar,
				Role:        pkg.Role,
				Tagline:     tagline,
				PayloadJSON: normalizedRaw,
				Source:      src,
				Enabled:     1,
				CreatedBy:   "system",
				UpdatedAtMs: nowMs,
			}
			if ierr := s.gdb.WithContext(ctx).Create(&rec).Error; ierr != nil {
				return synced, ierr
			}
			synced++

		case qerr != nil:
			return synced, qerr

		case !isHubOrSeedSource(cur.Source):
			// Admin customized (`source = 'admin'`) — never overwrite online edits.
			continue

		case cur.PayloadJSON != normalizedRaw || cur.Name != pkg.Name || cur.Avatar != pkg.Avatar || cur.Role != pkg.Role || cur.Tagline != tagline || cur.Source != src:
			uerr := s.gdb.WithContext(ctx).
				Model(&controldb.BotMarketTemplateRecord{}).
				Where("template_id = ?", tplID).
				Updates(map[string]any{
					"name":          pkg.Name,
					"avatar":        pkg.Avatar,
					"role":          pkg.Role,
					"tagline":       tagline,
					"payload_json":  normalizedRaw,
					"source":        src,
					"updated_at_ms": nowMs,
				}).Error
			if uerr != nil {
				return synced, uerr
			}
			synced++
		}
	}
	return synced, nil
}

// HubTemplateSlug is the identity RemoveHubTemplates uses for a tombstone entry: the template id is
// "builtin-"+slug, so a tombstone written as "builtin-x" and one written as "x" point at the same template.
func HubTemplateSlug(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "builtin-")
}

// RemoveHubTemplates deletes tombstoned `vbot-hub` templates whose source is `hub:*` or `seed:*`,
// preserving any template customized or created online by admins (`source = 'admin'`).
func (s *SQLStore) RemoveHubTemplates(ctx context.Context, slugs []string) (int, error) {
	removed := 0
	for _, rawSlug := range slugs {
		slug := HubTemplateSlug(rawSlug)
		if slug == "" {
			continue
		}
		tplID := "builtin-" + slug
		var cur controldb.BotMarketTemplateRecord
		err := s.gdb.WithContext(ctx).
			Select("source").
			Where("template_id = ?", tplID).
			First(&cur).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubOrSeedSource(cur.Source) {
			continue
		}
		res := s.gdb.WithContext(ctx).
			Where("template_id = ? AND source = ?", tplID, cur.Source).
			Delete(&controldb.BotMarketTemplateRecord{})
		if res.Error != nil {
			return removed, res.Error
		}
		if res.RowsAffected > 0 {
			removed++
		}
	}
	return removed, nil
}
