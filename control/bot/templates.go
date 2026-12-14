package bot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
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
			log.Printf("[bot] hub template read error (%s): %v", ent.Name(), rerr)
			continue
		}
		pkg, perr := ParseBotSpecPackage(rawBytes)
		if perr != nil {
			log.Printf("[bot] skipping invalid hub template %s: %v", ent.Name(), perr)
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

		var oldSource, oldPayload, oldName, oldAvatar, oldRole, oldTagline string
		qerr := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT source, payload_json, name, avatar, role, tagline FROM bot_market_templates WHERE template_id = ?`),
			tplID,
		).Scan(&oldSource, &oldPayload, &oldName, &oldAvatar, &oldRole, &oldTagline)

		switch {
		case errors.Is(qerr, sql.ErrNoRows):
			_, ierr := s.db.ExecContext(
				ctx,
				s.rebind(`INSERT INTO bot_market_templates (template_id, name, avatar, role, tagline, payload_json, source, enabled, created_by, updated_at_ms)
					VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'system', ?)`),
				tplID, pkg.Name, pkg.Avatar, pkg.Role, tagline, normalizedRaw, src, nowMs,
			)
			if ierr != nil {
				return synced, ierr
			}
			synced++

		case qerr != nil:
			return synced, qerr

		case !isHubOrSeedSource(oldSource):
			// Admin customized (`source = 'admin'`) — never overwrite online edits.
			continue

		case oldPayload != normalizedRaw || oldName != pkg.Name || oldAvatar != pkg.Avatar || oldRole != pkg.Role || oldTagline != tagline || oldSource != src:
			_, uerr := s.db.ExecContext(
				ctx,
				s.rebind(`UPDATE bot_market_templates SET name = ?, avatar = ?, role = ?, tagline = ?, payload_json = ?, source = ?, updated_at_ms = ?
					WHERE template_id = ?`),
				pkg.Name, pkg.Avatar, pkg.Role, tagline, normalizedRaw, src, nowMs, tplID,
			)
			if uerr != nil {
				return synced, uerr
			}
			synced++
		}
	}
	return synced, nil
}

// RemoveHubTemplates deletes tombstoned `vbot-hub` templates whose source is `hub:*` or `seed:*`,
// preserving any template customized or created online by admins (`source = 'admin'`).
func (s *SQLStore) RemoveHubTemplates(ctx context.Context, slugs []string) (int, error) {
	removed := 0
	for _, rawSlug := range slugs {
		slug := strings.TrimPrefix(strings.TrimSpace(rawSlug), "builtin-")
		if slug == "" {
			continue
		}
		tplID := "builtin-" + slug
		var src string
		err := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT source FROM bot_market_templates WHERE template_id = ?`),
			tplID,
		).Scan(&src)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubOrSeedSource(src) {
			continue
		}
		res, derr := s.db.ExecContext(
			ctx,
			s.rebind(`DELETE FROM bot_market_templates WHERE template_id = ? AND source = ?`),
			tplID, src,
		)
		if derr != nil {
			return removed, derr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed++
		}
	}
	return removed, nil
}
