package bot

// Bot Market templates & `XXXX-XXXX` 8-character Share Codes (`bot-lite/control/internal/api/{share,botpkg,templates}.go` parity):
// - `bot_export_drafts`: sanitized Bot export drafts generated via `bot_export` tool or UI
// - `bot_shares`: 8-char human-friendly share codes (`XXXX-XXXX`) for preview & one-click import across users
// - `bot_market_templates`: seeded official templates + admin-curated marketplace templates

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

const shareCodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // unambiguous 32-char Crockford-like alphabet

var (
	ErrShareNotFound          = errors.New("share code or export draft not found")
	ErrMarketTemplateNotFound = errors.New("market template not found")
)

type ExportDraft struct {
	DraftID     string         `json:"draft_id"`
	BotID       string         `json:"bot_id"`
	ShareCode   string         `json:"share_code,omitempty"`
	Package     BotSpecPackage `json:"package"`
	CreatedAtMs int64          `json:"created_at_ms"`
}

type MarketTemplate struct {
	TemplateID  string         `json:"template_id"`
	Name        string         `json:"name"`
	Avatar      string         `json:"avatar"`
	Role        string         `json:"role"`
	Tagline     string         `json:"tagline"`
	Source      string         `json:"source"`
	Enabled     bool           `json:"enabled"`
	CreatedBy   string         `json:"created_by,omitempty"`
	UpdatedAtMs int64          `json:"updated_at_ms"`
	Package     BotSpecPackage `json:"package"`
}

func FormatShareCode(raw string) string {
	clean := NormalizeShareCode(raw)
	if len(clean) == 8 {
		return clean[:4] + "-" + clean[4:]
	}
	return clean
}

func NormalizeShareCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func generateRawShareCode() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	var out [8]byte
	for i := 0; i < 8; i++ {
		out[i] = shareCodeAlphabet[int(b[i])%len(shareCodeAlphabet)]
	}
	return string(out[:])
}

func (s *SQLStore) CreateExportDraft(ctx context.Context, caller tenant.Principal, botID string, memories []string, skillNames []string, gettingStarted string) (ExportDraft, error) {
	pkg, err := s.ExportBotSpec(ctx, caller, botID, len(memories) == 0)
	if err != nil {
		return ExportDraft{}, err
	}
	if len(memories) > 0 {
		cleanMems := make([]string, 0, len(memories))
		for _, m := range memories {
			t := strings.TrimSpace(m)
			if t != "" {
				cleanMems = append(cleanMems, t)
			}
		}
		pkg.Memories = cleanMems
	}
	if len(skillNames) > 0 {
		pkg.Skills = []BotSpecSkill{}
		for _, sn := range skillNames {
			if sk, serr := s.GetVisibleSkillByName(ctx, caller, sn); serr == nil && sk.Scope == SkillScopeUser {
				pkg.Skills = append(pkg.Skills, BotSpecSkill{
					Name:        sk.Name,
					Description: sk.Description,
					Body:        sk.Body,
				})
			}
		}
	}
	if strings.TrimSpace(gettingStarted) != "" {
		pkg.GettingStarted = strings.TrimSpace(gettingStarted)
	}
	raw, err := json.Marshal(pkg)
	if err != nil {
		return ExportDraft{}, err
	}
	if len(raw) > MaxBotSpecBytes {
		return ExportDraft{}, ErrBotSpecTooLarge
	}
	draftID := "drf_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	nowMs := time.Now().UnixMilli()
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_export_drafts (draft_id, bot_id, org_id, user_id, payload_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)`),
		draftID, botID, caller.OrgID, caller.UserID, string(raw), nowMs,
	); err != nil {
		return ExportDraft{}, err
	}
	code, _ := s.GetBotShareCode(ctx, caller, botID)
	return ExportDraft{
		DraftID:     draftID,
		BotID:       botID,
		ShareCode:   FormatShareCode(code),
		Package:     pkg,
		CreatedAtMs: nowMs,
	}, nil
}

// GetExportDraft 取回自己生成的导出草稿（对话里的分享预览卡用）；别人的草稿一律按不存在处理。
func (s *SQLStore) GetExportDraft(ctx context.Context, caller tenant.Principal, draftID string) (ExportDraft, error) {
	var botID, payloadRaw string
	var createdMs int64
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT bot_id, payload_json, created_at_ms FROM bot_export_drafts WHERE draft_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(draftID), caller.OrgID, caller.UserID,
	).Scan(&botID, &payloadRaw, &createdMs)
	if errors.Is(err, sql.ErrNoRows) {
		return ExportDraft{}, ErrShareNotFound
	}
	if err != nil {
		return ExportDraft{}, err
	}
	var pkg BotSpecPackage
	if err := json.Unmarshal([]byte(payloadRaw), &pkg); err != nil {
		return ExportDraft{}, err
	}
	code, _ := s.GetBotShareCode(ctx, caller, botID)
	return ExportDraft{
		DraftID:     strings.TrimSpace(draftID),
		BotID:       botID,
		ShareCode:   FormatShareCode(code),
		Package:     pkg,
		CreatedAtMs: createdMs,
	}, nil
}

func (s *SQLStore) PublishBotShare(ctx context.Context, caller tenant.Principal, botID, draftID string) (string, BotSpecPackage, error) {
	code, pkg, _, _, err := s.PublishBotShareWithChats(ctx, caller, botID, draftID, nil)
	return code, pkg, err
}

func (s *SQLStore) PublishBotShareWithChats(ctx context.Context, caller tenant.Principal, botID, draftID string, chats []BotSharedChatSession) (string, BotSpecPackage, int, int, error) {
	var payloadRaw string
	var resolvedBotID string
	if strings.TrimSpace(draftID) != "" {
		err := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT bot_id, payload_json FROM bot_export_drafts WHERE draft_id = ? AND org_id = ? AND user_id = ?`),
			strings.TrimSpace(draftID), caller.OrgID, caller.UserID,
		).Scan(&resolvedBotID, &payloadRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return "", BotSpecPackage{}, 0, 0, ErrShareNotFound
		}
		if err != nil {
			return "", BotSpecPackage{}, 0, 0, err
		}
	} else {
		resolvedBotID = strings.TrimSpace(botID)
		pkg, err := s.ExportBotSpec(ctx, caller, resolvedBotID, false)
		if err != nil {
			return "", BotSpecPackage{}, 0, 0, err
		}
		pkg.Chats = nil
		raw, _ := json.Marshal(pkg)
		payloadRaw = string(raw)
	}

	cleanedChats := CleanSharedChats(chats)
	chatsJSON := ""
	chatMessages := 0
	if len(cleanedChats) > 0 {
		for _, cs := range cleanedChats {
			chatMessages += len(cs.Messages)
		}
		rawChats, cerr := json.Marshal(cleanedChats)
		if cerr != nil {
			return "", BotSpecPackage{}, 0, 0, cerr
		}
		if len(rawChats) > MaxSharedChatsBytes {
			return "", BotSpecPackage{}, 0, 0, fmt.Errorf("聊天记录超过 %dMB 上限，请减少勾选的消息", MaxSharedChatsBytes>>20)
		}
		chatsJSON = string(rawChats)
	}

	var pkg BotSpecPackage
	_ = json.Unmarshal([]byte(payloadRaw), &pkg)
	pkg.Chats = cleanedChats
	nowMs := time.Now().UnixMilli()

	// Preserve existing share code if already published for this Bot (`bot-lite` parity: code stays stable, payload updates)
	var existingCode string
	_ = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT share_code FROM bot_shares WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		resolvedBotID, caller.OrgID, caller.UserID,
	).Scan(&existingCode)

	if existingCode != "" {
		_, err := s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE bot_shares SET payload_json = ?, chats_json = ?, updated_at_ms = ? WHERE share_code = ?`),
			payloadRaw, chatsJSON, nowMs, existingCode,
		)
		return FormatShareCode(existingCode), pkg, len(cleanedChats), chatMessages, err
	}

	for attempt := 0; attempt < 8; attempt++ {
		code := generateRawShareCode()
		_, err := s.db.ExecContext(
			ctx,
			s.rebind(`INSERT INTO bot_shares (share_code, bot_id, org_id, user_id, payload_json, chats_json, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)`),
			code, resolvedBotID, caller.OrgID, caller.UserID, payloadRaw, chatsJSON, nowMs,
		)
		if err == nil {
			return FormatShareCode(code), pkg, len(cleanedChats), chatMessages, nil
		}
	}
	return "", BotSpecPackage{}, 0, 0, errors.New("failed to allocate unique share code")
}

func (s *SQLStore) GetBotShareStatus(ctx context.Context, caller tenant.Principal, botID string) (string, int, int, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return "", 0, 0, err
	}
	var code, chatsRaw string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT share_code, COALESCE(chats_json, '') FROM bot_shares WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		botID, caller.OrgID, caller.UserID,
	).Scan(&code, &chatsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, 0, nil
	}
	if err != nil {
		return "", 0, 0, err
	}
	sessCount, msgCount := 0, 0
	if strings.TrimSpace(chatsRaw) != "" {
		var list []BotSharedChatSession
		if json.Unmarshal([]byte(chatsRaw), &list) == nil {
			sessCount = len(list)
			for _, cs := range list {
				msgCount += len(cs.Messages)
			}
		}
	}
	return FormatShareCode(code), sessCount, msgCount, nil
}

func (s *SQLStore) GetBotShareCode(ctx context.Context, caller tenant.Principal, botID string) (string, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return "", err
	}
	var code string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT share_code FROM bot_shares WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		botID, caller.OrgID, caller.UserID,
	).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return FormatShareCode(code), err
}

func (s *SQLStore) RevokeBotShare(ctx context.Context, caller tenant.Principal, botID string) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`DELETE FROM bot_shares WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		botID, caller.OrgID, caller.UserID,
	)
	return err
}

func (s *SQLStore) ResolveSharePackage(ctx context.Context, rawCode string) (BotSpecPackage, error) {
	code := NormalizeShareCode(rawCode)
	if len(code) != 8 {
		return BotSpecPackage{}, ErrShareNotFound
	}
	var payload, chatsRaw string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT payload_json, COALESCE(chats_json, '') FROM bot_shares WHERE share_code = ?`),
		code,
	).Scan(&payload, &chatsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return BotSpecPackage{}, ErrShareNotFound
	}
	if err != nil {
		return BotSpecPackage{}, err
	}
	pkg, err := ParseBotSpecPackage([]byte(payload))
	if err != nil {
		return BotSpecPackage{}, err
	}
	if strings.TrimSpace(chatsRaw) != "" {
		var chats []BotSharedChatSession
		if json.Unmarshal([]byte(chatsRaw), &chats) == nil {
			pkg.Chats = CleanSharedChats(chats)
		}
	}
	return pkg, nil
}

func (s *SQLStore) ListMarketTemplates(ctx context.Context, includeDisabled bool) ([]MarketTemplate, error) {
	q := `SELECT template_id, name, avatar, role, tagline, payload_json, source, enabled, created_by, updated_at_ms
		FROM bot_market_templates`
	if !includeDisabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY CASE WHEN source LIKE 'hub:%' OR source LIKE 'seed:%' THEN 0 ELSE 1 END, template_id ASC, updated_at_ms DESC`

	rows, err := s.db.QueryContext(ctx, s.rebind(q))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []MarketTemplate{}
	for rows.Next() {
		var item MarketTemplate
		var payload string
		var enInt int
		if err := rows.Scan(
			&item.TemplateID, &item.Name, &item.Avatar, &item.Role, &item.Tagline,
			&payload, &item.Source, &enInt, &item.CreatedBy, &item.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		item.Enabled = enInt != 0
		_ = json.Unmarshal([]byte(payload), &item.Package)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetMarketTemplate(ctx context.Context, templateID string) (MarketTemplate, error) {
	cleanID := strings.TrimSpace(templateID)
	item, err := s.getMarketTemplateExact(ctx, cleanID)
	if errors.Is(err, ErrMarketTemplateNotFound) && cleanID != "" && !strings.HasPrefix(cleanID, "builtin-") {
		return s.getMarketTemplateExact(ctx, "builtin-"+cleanID)
	}
	return item, err
}

func (s *SQLStore) getMarketTemplateExact(ctx context.Context, templateID string) (MarketTemplate, error) {
	var item MarketTemplate
	var payload string
	var enInt int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT template_id, name, avatar, role, tagline, payload_json, source, enabled, created_by, updated_at_ms
			FROM bot_market_templates WHERE template_id = ?`),
		templateID,
	).Scan(
		&item.TemplateID, &item.Name, &item.Avatar, &item.Role, &item.Tagline,
		&payload, &item.Source, &enInt, &item.CreatedBy, &item.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return MarketTemplate{}, ErrMarketTemplateNotFound
	}
	if err != nil {
		return MarketTemplate{}, err
	}
	item.Enabled = enInt != 0
	_ = json.Unmarshal([]byte(payload), &item.Package)
	return item, nil
}

func (s *SQLStore) SaveMarketTemplateAdmin(ctx context.Context, templateID, tagline string, enabled bool, createdBy string, pkg BotSpecPackage) (MarketTemplate, error) {
	raw, err := json.Marshal(pkg)
	if err != nil {
		return MarketTemplate{}, err
	}
	validPkg, err := ParseBotSpecPackage(raw)
	if err != nil {
		return MarketTemplate{}, err
	}
	normalizedRaw, _ := json.Marshal(validPkg)
	id := strings.TrimSpace(templateID)
	if id == "" {
		id = "mkt_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")
	}
	tl := strings.TrimSpace(tagline)
	if tl == "" {
		tl = validPkg.Description
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	nowMs := time.Now().UnixMilli()
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_market_templates (template_id, name, avatar, role, tagline, payload_json, source, enabled, created_by, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, 'admin', ?, ?, ?)
			ON CONFLICT (template_id) DO UPDATE SET
				name = EXCLUDED.name,
				avatar = EXCLUDED.avatar,
				role = EXCLUDED.role,
				tagline = EXCLUDED.tagline,
				payload_json = EXCLUDED.payload_json,
				source = 'admin',
				enabled = EXCLUDED.enabled,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		id, validPkg.Name, validPkg.Avatar, validPkg.Role, tl, string(normalizedRaw), enInt, createdBy, nowMs,
	)
	if err != nil {
		return MarketTemplate{}, err
	}
	return s.GetMarketTemplate(ctx, id)
}

func (s *SQLStore) ToggleMarketTemplateAdmin(ctx context.Context, templateID string, enabled bool) (MarketTemplate, error) {
	cur, err := s.GetMarketTemplate(ctx, templateID)
	if err != nil {
		return MarketTemplate{}, err
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_market_templates SET enabled = ?, updated_at_ms = ? WHERE template_id = ?`),
		enInt, time.Now().UnixMilli(), cur.TemplateID,
	); err != nil {
		return MarketTemplate{}, err
	}
	return s.GetMarketTemplate(ctx, cur.TemplateID)
}

func (s *SQLStore) DeleteMarketTemplateAdmin(ctx context.Context, templateID string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM bot_market_templates WHERE template_id = ?`), strings.TrimSpace(templateID))
	return err
}
