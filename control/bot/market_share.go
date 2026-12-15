package bot

// Bot Market templates & `XXXX-XXXX` 8-character Share Codes (`bot-lite/control/internal/api/{share,botpkg,templates}.go` parity):
// - `bot_export_drafts`: sanitized Bot export drafts generated via `bot_export` tool or UI
// - `bot_shares`: 8-char human-friendly share codes (`XXXX-XXXX`) for preview & one-click import across users
// - `bot_market_templates`: seeded official templates + admin-curated marketplace templates

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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
	rec := controldb.BotExportDraftRecord{
		DraftID:     draftID,
		BotID:       botID,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		PayloadJSON: string(raw),
		CreatedAtMs: nowMs,
	}
	if err := s.gdb.WithContext(ctx).Create(&rec).Error; err != nil {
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
	var rec controldb.BotExportDraftRecord
	err := s.gdb.WithContext(ctx).
		Select("bot_id, payload_json, created_at_ms").
		Where("draft_id = ? AND org_id = ? AND user_id = ?", strings.TrimSpace(draftID), caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ExportDraft{}, ErrShareNotFound
	}
	if err != nil {
		return ExportDraft{}, err
	}
	var pkg BotSpecPackage
	if err := json.Unmarshal([]byte(rec.PayloadJSON), &pkg); err != nil {
		return ExportDraft{}, err
	}
	code, _ := s.GetBotShareCode(ctx, caller, rec.BotID)
	return ExportDraft{
		DraftID:     strings.TrimSpace(draftID),
		BotID:       rec.BotID,
		ShareCode:   FormatShareCode(code),
		Package:     pkg,
		CreatedAtMs: rec.CreatedAtMs,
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
		var draft controldb.BotExportDraftRecord
		err := s.gdb.WithContext(ctx).
			Select("bot_id, payload_json").
			Where("draft_id = ? AND org_id = ? AND user_id = ?", strings.TrimSpace(draftID), caller.OrgID, caller.UserID).
			First(&draft).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", BotSpecPackage{}, 0, 0, ErrShareNotFound
		}
		if err != nil {
			return "", BotSpecPackage{}, 0, 0, err
		}
		resolvedBotID = draft.BotID
		payloadRaw = draft.PayloadJSON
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
	var existing controldb.BotShareRecord
	if err := s.gdb.WithContext(ctx).
		Select("share_code").
		Where("bot_id = ? AND org_id = ? AND user_id = ?", resolvedBotID, caller.OrgID, caller.UserID).
		First(&existing).Error; err == nil && existing.ShareCode != "" {
		err := s.gdb.WithContext(ctx).
			Model(&controldb.BotShareRecord{}).
			Where("share_code = ?", existing.ShareCode).
			Updates(map[string]any{
				"payload_json":  payloadRaw,
				"chats_json":    chatsJSON,
				"updated_at_ms": nowMs,
			}).Error
		return FormatShareCode(existing.ShareCode), pkg, len(cleanedChats), chatMessages, err
	}

	for attempt := 0; attempt < 8; attempt++ {
		code := generateRawShareCode()
		rec := controldb.BotShareRecord{
			ShareCode:   code,
			BotID:       resolvedBotID,
			OrgID:       caller.OrgID,
			UserID:      caller.UserID,
			PayloadJSON: payloadRaw,
			ChatsJSON:   chatsJSON,
			UpdatedAtMs: nowMs,
		}
		if err := s.gdb.WithContext(ctx).Create(&rec).Error; err == nil {
			return FormatShareCode(code), pkg, len(cleanedChats), chatMessages, nil
		}
	}
	return "", BotSpecPackage{}, 0, 0, errors.New("failed to allocate unique share code")
}

func (s *SQLStore) GetBotShareStatus(ctx context.Context, caller tenant.Principal, botID string) (string, int, int, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return "", 0, 0, err
	}
	var rec controldb.BotShareRecord
	err := s.gdb.WithContext(ctx).
		Select("share_code, chats_json").
		Where("bot_id = ? AND org_id = ? AND user_id = ?", botID, caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", 0, 0, nil
	}
	if err != nil {
		return "", 0, 0, err
	}
	sessCount, msgCount := 0, 0
	if strings.TrimSpace(rec.ChatsJSON) != "" {
		var list []BotSharedChatSession
		if json.Unmarshal([]byte(rec.ChatsJSON), &list) == nil {
			sessCount = len(list)
			for _, cs := range list {
				msgCount += len(cs.Messages)
			}
		}
	}
	return FormatShareCode(rec.ShareCode), sessCount, msgCount, nil
}

func (s *SQLStore) GetBotShareCode(ctx context.Context, caller tenant.Principal, botID string) (string, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return "", err
	}
	var rec controldb.BotShareRecord
	err := s.gdb.WithContext(ctx).
		Select("share_code").
		Where("bot_id = ? AND org_id = ? AND user_id = ?", botID, caller.OrgID, caller.UserID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return FormatShareCode(rec.ShareCode), nil
}

func (s *SQLStore) RevokeBotShare(ctx context.Context, caller tenant.Principal, botID string) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	return s.gdb.WithContext(ctx).
		Where("bot_id = ? AND org_id = ? AND user_id = ?", botID, caller.OrgID, caller.UserID).
		Delete(&controldb.BotShareRecord{}).Error
}

func (s *SQLStore) ResolveSharePackage(ctx context.Context, rawCode string) (BotSpecPackage, error) {
	code := NormalizeShareCode(rawCode)
	if len(code) != 8 {
		return BotSpecPackage{}, ErrShareNotFound
	}
	var rec controldb.BotShareRecord
	err := s.gdb.WithContext(ctx).
		Select("payload_json, chats_json").
		Where("share_code = ?", code).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return BotSpecPackage{}, ErrShareNotFound
	}
	if err != nil {
		return BotSpecPackage{}, err
	}
	pkg, err := ParseBotSpecPackage([]byte(rec.PayloadJSON))
	if err != nil {
		return BotSpecPackage{}, err
	}
	if strings.TrimSpace(rec.ChatsJSON) != "" {
		var chats []BotSharedChatSession
		if json.Unmarshal([]byte(rec.ChatsJSON), &chats) == nil {
			pkg.Chats = CleanSharedChats(chats)
		}
	}
	return pkg, nil
}

func fromDBMarketTemplate(r controldb.BotMarketTemplateRecord) MarketTemplate {
	item := MarketTemplate{
		TemplateID:  r.TemplateID,
		Name:        r.Name,
		Avatar:      r.Avatar,
		Role:        r.Role,
		Tagline:     r.Tagline,
		Source:      r.Source,
		Enabled:     r.Enabled != 0,
		CreatedBy:   r.CreatedBy,
		UpdatedAtMs: r.UpdatedAtMs,
	}
	_ = json.Unmarshal([]byte(r.PayloadJSON), &item.Package)
	return item
}

func (s *SQLStore) ListMarketTemplates(ctx context.Context, includeDisabled bool) ([]MarketTemplate, error) {
	q := s.gdb.WithContext(ctx).Model(&controldb.BotMarketTemplateRecord{})
	if !includeDisabled {
		q = q.Where("enabled = 1")
	}
	var rows []controldb.BotMarketTemplateRecord
	err := q.
		Order("CASE WHEN source LIKE 'hub:%' OR source LIKE 'seed:%' THEN 0 ELSE 1 END, template_id ASC, updated_at_ms DESC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]MarketTemplate, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBMarketTemplate(r))
	}
	return out, nil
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
	var rec controldb.BotMarketTemplateRecord
	err := s.gdb.WithContext(ctx).
		Where("template_id = ?", templateID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return MarketTemplate{}, ErrMarketTemplateNotFound
	}
	if err != nil {
		return MarketTemplate{}, err
	}
	return fromDBMarketTemplate(rec), nil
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
	rec := controldb.BotMarketTemplateRecord{
		TemplateID:  id,
		Name:        validPkg.Name,
		Avatar:      validPkg.Avatar,
		Role:        validPkg.Role,
		Tagline:     tl,
		PayloadJSON: string(normalizedRaw),
		Source:      "admin",
		Enabled:     enInt,
		CreatedBy:   createdBy,
		UpdatedAtMs: nowMs,
	}
	err = s.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "template_id"}},
			DoUpdates: clause.Assignments(map[string]any{
				"name":          rec.Name,
				"avatar":        rec.Avatar,
				"role":          rec.Role,
				"tagline":       rec.Tagline,
				"payload_json":  rec.PayloadJSON,
				"source":        "admin",
				"enabled":       enInt,
				"updated_at_ms": nowMs,
			}),
		}).
		Create(&rec).Error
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
	if err := s.gdb.WithContext(ctx).
		Model(&controldb.BotMarketTemplateRecord{}).
		Where("template_id = ?", cur.TemplateID).
		Updates(map[string]any{
			"enabled":       enInt,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error; err != nil {
		return MarketTemplate{}, err
	}
	return s.GetMarketTemplate(ctx, cur.TemplateID)
}

func (s *SQLStore) DeleteMarketTemplateAdmin(ctx context.Context, templateID string) error {
	return s.gdb.WithContext(ctx).
		Where("template_id = ?", strings.TrimSpace(templateID)).
		Delete(&controldb.BotMarketTemplateRecord{}).Error
}
