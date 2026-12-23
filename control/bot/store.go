package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrBotNotFound      = errors.New("bot not found")
	ErrScheduleNotFound = errors.New("bot schedule not found")
	ErrMemoryTooLong    = errors.New("bot memory exceeds 500 bytes limit")
	ErrInvalidBotName   = errors.New("invalid bot name")
	ErrInvalidSchedule  = errors.New("invalid schedule configuration")
)

const (
	MaxMemoryItemBytes   = 500
	MaxInjectMemoryItems = 50
	MaxInjectMemoryBytes = 4000
	MinScheduleGapMs     = int64(3 * 60 * 1000) // minimum 3-minute interval (`bot-lite` parity)
)

var reservedBotNames = map[string]bool{
	"all": true, "everyone": true, "user": true, "you": true, "system": true, "系统": true, "用户": true,
}

type Bot struct {
	BotID        string `json:"bot_id"`
	OrgID        string `json:"org_id"`
	UserID       string `json:"user_id"`
	SessionID    string `json:"session_id"`
	Name         string `json:"name"`
	Avatar       string `json:"avatar"`
	Role         string `json:"role"`
	FirstSkill   string `json:"first_skill,omitempty"`
	Instructions string `json:"instructions"`

	RunnerID        string   `json:"runner_id"`
	ToolsAllowlist  []string `json:"tools_allowlist"`
	RequireRules    []string `json:"require_rules"`
	AllowRules      []string `json:"allow_rules"`
	IsPrimary       bool     `json:"is_primary"`
	LastFinishedSeq uint64   `json:"last_finished_seq"`
	LastQuietSeq    uint64   `json:"last_quiet_seq"`
	CreatedAtMs     int64    `json:"created_at_ms"`
	UpdatedAtMs     int64    `json:"updated_at_ms"`

	// Runtime-projected summary fields populated when listing Bots for the Roster UI
	TurnStatus   string `json:"turn_status,omitempty"`
	ActiveTurnID string `json:"active_turn_id,omitempty"`
	Preview      string `json:"preview,omitempty"`
	HasPending   bool   `json:"has_pending,omitempty"`
	HasUnread    bool   `json:"has_unread,omitempty"`
}

type CreateBotInput struct {
	TemplateID   string `json:"template_id,omitempty"`
	Name         string `json:"name"`
	Avatar       string `json:"avatar"`
	Role         string `json:"role"`
	FirstSkill   string `json:"first_skill,omitempty"`
	Instructions string `json:"instructions"`

	RunnerID       string   `json:"runner_id"`
	ToolsAllowlist []string `json:"tools_allowlist"`
	RequireRules   []string `json:"require_rules"`
	AllowRules     []string `json:"allow_rules"`
	IsPrimary      bool     `json:"is_primary"`
}

type UpdateBotInput struct {
	BotID        string  `json:"bot_id"`
	Name         *string `json:"name,omitempty"`
	Avatar       *string `json:"avatar,omitempty"`
	Instructions *string `json:"instructions,omitempty"`

	RunnerID       *string   `json:"runner_id,omitempty"`
	ToolsAllowlist *[]string `json:"tools_allowlist,omitempty"`
	RequireRules   *[]string `json:"require_rules,omitempty"`
	AllowRules     *[]string `json:"allow_rules,omitempty"`
	IsPrimary      *bool     `json:"is_primary,omitempty"`
}

type UserFact struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

type BotMemory struct {
	MemoryID    string `json:"memory_id"`
	BotID       string `json:"bot_id,omitempty"`
	Scope       string `json:"scope,omitempty"`
	GroupID     string `json:"group_id,omitempty"`
	Content     string `json:"content"`
	Tier        string `json:"tier,omitempty"`
	Actor       string `json:"actor,omitempty"`
	CreatedAtMs int64  `json:"created_at_ms"`
	UpdatedAtMs int64  `json:"updated_at_ms,omitempty"`
}

type Schedule struct {
	ScheduleID      string `json:"schedule_id"`
	BotID           string `json:"bot_id"`
	OrgID           string `json:"org_id"`
	UserID          string `json:"user_id"`
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	OnceAtMs        int64  `json:"once_at_ms,omitempty"`
	Prompt          string `json:"prompt"`
	Enabled         bool   `json:"enabled"`
	NextRunMs       int64  `json:"next_run_ms"`
	LastRunMs       int64  `json:"last_run_ms"`
	LastStatus      string `json:"last_status"`
	CreatedAtMs     int64  `json:"created_at_ms"`
}

type SQLStore struct {
	gdb            *gorm.DB
	quotaMu        sync.RWMutex
	customBotQuota *MemoryQuota
}

// WithTx returns a view of the store whose queries all run inside tx, so a caller can write
// several kinds of rows (templates, skills, tombstones) in one transaction.
func (s *SQLStore) WithTx(tx *gorm.DB) *SQLStore {
	s.quotaMu.RLock()
	defer s.quotaMu.RUnlock()
	return &SQLStore{gdb: tx, customBotQuota: s.customBotQuota}
}

func NewSQLStore(gdb *gorm.DB) (*SQLStore, error) {
	if gdb == nil {
		return nil, errors.New("nil gorm database handle")
	}
	return &SQLStore{gdb: gdb}, nil
}

func ValidateBotName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > 32 {
		return fmt.Errorf("%w: name must be 1..32 characters", ErrInvalidBotName)
	}
	if strings.ContainsAny(trimmed, "@＠`\r\n") {
		return fmt.Errorf("%w: name cannot contain '@', backticks, or newlines", ErrInvalidBotName)
	}
	if reservedBotNames[strings.ToLower(trimmed)] {
		return fmt.Errorf("%w: %q is a reserved name", ErrInvalidBotName, trimmed)
	}
	return nil
}

func (s *SQLStore) CreateBot(ctx context.Context, caller tenant.Principal, sessionID string, in CreateBotInput) (Bot, error) {
	if in.TemplateID != "" {
		if tpl, ok := s.ResolveTemplate(ctx, in.TemplateID); ok {
			if strings.TrimSpace(in.Name) == "" {
				in.Name = tpl.Name
			}
			if strings.TrimSpace(in.Avatar) == "" {
				in.Avatar = tpl.Avatar
			}
			if strings.TrimSpace(in.Role) == "" {
				in.Role = tpl.Role
			}
			if strings.TrimSpace(in.Instructions) == "" {
				in.Instructions = tpl.Instructions
			}
			if len(in.ToolsAllowlist) == 0 && len(tpl.ToolsAllowlist) > 0 {
				in.ToolsAllowlist = append([]string(nil), tpl.ToolsAllowlist...)
			}
			if len(in.RequireRules) == 0 && len(tpl.RequireRules) > 0 {
				in.RequireRules = append([]string(nil), tpl.RequireRules...)
			}
			if len(in.AllowRules) == 0 && len(tpl.AllowRules) > 0 {
				in.AllowRules = append([]string(nil), tpl.AllowRules...)
			}
			if !in.IsPrimary && tpl.DefaultPrimary {
				in.IsPrimary = true
			}
			if strings.TrimSpace(in.FirstSkill) == "" && strings.TrimSpace(tpl.GettingStarted) != "" {
				in.FirstSkill = strings.TrimSpace(tpl.GettingStarted)
			}
		}
	}

	if err := ValidateBotName(in.Name); err != nil {
		return Bot{}, err
	}
	avatar := strings.TrimSpace(in.Avatar)
	if avatar == "" {
		avatar = "🤖"
	}
	role := strings.TrimSpace(in.Role)
	if role == "" {
		role = "general"
	}
	firstSkill := strings.TrimSpace(in.FirstSkill)
	if firstSkill != "" {
		if _, serr := s.GetVisibleSkillByName(ctx, caller, firstSkill); serr != nil {
			firstSkill = ""
		}
	}

	nowMs := time.Now().UnixMilli()
	botID := "bot_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	toolsJSON, _ := json.Marshal(nonNilStrings(in.ToolsAllowlist))
	reqJSON, _ := json.Marshal(nonNilStrings(in.RequireRules))
	allowJSON, _ := json.Marshal(nonNilStrings(in.AllowRules))

	primInt := 0
	if in.IsPrimary {
		primInt = 1
	}

	rec := controldb.BotRecord{
		BotID:            botID,
		OrgID:            caller.OrgID,
		UserID:           caller.UserID,
		SessionID:        sessionID,
		Name:             strings.TrimSpace(in.Name),
		Avatar:           avatar,
		Role:             role,
		FirstSkill:       firstSkill,
		Instructions:     strings.TrimSpace(in.Instructions),
		RunnerID:         strings.TrimSpace(in.RunnerID),
		ToolsJSON:        string(toolsJSON),
		RequireRulesJSON: string(reqJSON),
		AllowRulesJSON:   string(allowJSON),
		IsPrimary:        primInt,
		LastFinishedSeq:  0,
		LastQuietSeq:     0,
		CreatedAtMs:      nowMs,
		UpdatedAtMs:      nowMs,
	}

	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if in.IsPrimary {
			if err := tx.Model(&controldb.BotRecord{}).
				Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
				Update("is_primary", 0).Error; err != nil {
				return err
			}
		}
		return tx.Create(&rec).Error
	})
	if err != nil {
		return Bot{}, err
	}

	return fromDBBot(rec), nil
}

func (s *SQLStore) GetBot(ctx context.Context, caller tenant.Principal, botID string) (Bot, error) {
	var rec controldb.BotRecord
	err := s.gdb.WithContext(ctx).Where("bot_id = ?", botID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Bot{}, ErrBotNotFound
	}
	if err != nil {
		return Bot{}, err
	}
	if rec.OrgID != caller.OrgID || rec.UserID != caller.UserID {
		return Bot{}, tenant.ErrForbidden
	}
	return fromDBBot(rec), nil
}

func (s *SQLStore) GetBotBySession(ctx context.Context, sessionID string) (Bot, bool, error) {
	var rec controldb.BotRecord
	err := s.gdb.WithContext(ctx).Where("session_id = ?", sessionID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Bot{}, false, nil
	}
	if err != nil {
		return Bot{}, false, err
	}
	return fromDBBot(rec), true, nil
}

// SetFirstSkill sets `first_skill` on a newly imported Bot if the target skill is visible to `caller`.
func (s *SQLStore) SetFirstSkill(ctx context.Context, caller tenant.Principal, botID, skillName string) (string, error) {
	clean := strings.TrimSpace(skillName)
	if clean == "" {
		return "", nil
	}
	if _, err := s.GetVisibleSkillByName(ctx, caller, clean); err != nil {
		return "", nil
	}
	err := s.gdb.WithContext(ctx).
		Model(&controldb.BotRecord{}).
		Where("bot_id = ? AND org_id = ? AND user_id = ?", strings.TrimSpace(botID), caller.OrgID, caller.UserID).
		Update("first_skill", clean).Error
	if err != nil {
		return "", err
	}
	return clean, nil
}

// ClaimFirstSkill atomically claims and clears `bots.first_skill` so a Bot's onboarding skill
// fires at most once (`bot-lite` `Store.ClaimFirstSkill` parity).
func (s *SQLStore) ClaimFirstSkill(ctx context.Context, botID string) (string, error) {
	var rec controldb.BotRecord
	err := s.gdb.WithContext(ctx).
		Select("first_skill").
		Where("bot_id = ?", strings.TrimSpace(botID)).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil || strings.TrimSpace(rec.FirstSkill) == "" {
		return "", err
	}
	res := s.gdb.WithContext(ctx).
		Model(&controldb.BotRecord{}).
		Where("bot_id = ? AND first_skill = ?", strings.TrimSpace(botID), rec.FirstSkill).
		Update("first_skill", "")
	if res.Error != nil {
		return "", res.Error
	}
	if res.RowsAffected == 0 {
		return "", nil
	}
	return strings.TrimSpace(rec.FirstSkill), nil
}

// ClearFirstSkillBySession drops any pending unclaimed `first_skill` once the user starts
// chatting directly in the session so deferred `resumePendingOnboarding` never interrupts them later.
func (s *SQLStore) ClearFirstSkillBySession(ctx context.Context, sessionID string) error {
	return s.gdb.WithContext(ctx).
		Model(&controldb.BotRecord{}).
		Where("session_id = ? AND first_skill <> ''", strings.TrimSpace(sessionID)).
		Update("first_skill", "").Error
}

func (s *SQLStore) ListBots(ctx context.Context, caller tenant.Principal) ([]Bot, error) {
	var rows []controldb.BotRecord
	err := s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		Order("is_primary DESC, created_at_ms ASC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]Bot, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBBot(r))
	}
	return out, nil
}

func (s *SQLStore) UpdateBot(ctx context.Context, caller tenant.Principal, in UpdateBotInput) (Bot, error) {
	cur, err := s.GetBot(ctx, caller, in.BotID)
	if err != nil {
		return Bot{}, err
	}
	if in.Name != nil {
		if err := ValidateBotName(*in.Name); err != nil {
			return Bot{}, err
		}
		cur.Name = strings.TrimSpace(*in.Name)
	}
	if in.Avatar != nil && strings.TrimSpace(*in.Avatar) != "" {
		cur.Avatar = strings.TrimSpace(*in.Avatar)
	}
	if in.Instructions != nil {
		cur.Instructions = strings.TrimSpace(*in.Instructions)
	}
	if in.RunnerID != nil {
		cur.RunnerID = strings.TrimSpace(*in.RunnerID)
	}
	if in.ToolsAllowlist != nil {
		cur.ToolsAllowlist = nonNilStrings(*in.ToolsAllowlist)
	}
	if in.RequireRules != nil {
		cur.RequireRules = nonNilStrings(*in.RequireRules)
	}
	if in.AllowRules != nil {
		cur.AllowRules = nonNilStrings(*in.AllowRules)
	}
	if in.IsPrimary != nil {
		cur.IsPrimary = *in.IsPrimary
	}
	cur.UpdatedAtMs = time.Now().UnixMilli()

	toolsJSON, _ := json.Marshal(cur.ToolsAllowlist)
	reqJSON, _ := json.Marshal(cur.RequireRules)
	allowJSON, _ := json.Marshal(cur.AllowRules)
	primInt := 0
	if cur.IsPrimary {
		primInt = 1
	}

	updates := map[string]any{
		"name":               cur.Name,
		"avatar":             cur.Avatar,
		"instructions":       cur.Instructions,
		"tools_json":         string(toolsJSON),
		"require_rules_json": string(reqJSON),
		"allow_rules_json":   string(allowJSON),
		"is_primary":         primInt,
		"updated_at_ms":      cur.UpdatedAtMs,
	}
	if in.RunnerID != nil {
		updates["runner_id"] = cur.RunnerID
	}

	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if cur.IsPrimary {
			if err := tx.Model(&controldb.BotRecord{}).
				Where("org_id = ? AND user_id = ? AND bot_id <> ?", caller.OrgID, caller.UserID, cur.BotID).
				Update("is_primary", 0).Error; err != nil {
				return err
			}
		}
		return tx.Model(&controldb.BotRecord{}).
			Where("bot_id = ?", cur.BotID).
			Updates(updates).Error
	})
	if err != nil {
		return Bot{}, err
	}
	return cur, nil
}

// RestoreCloudBinding moves a legacy employee and its resident session together.
// An old approval was issued for a different workspace, so it cannot be replayed.
func (s *SQLStore) RestoreCloudBinding(ctx context.Context, caller tenant.Principal, sessionID, previous, machineID string) error {
	now := time.Now().UnixMilli()
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res1 := tx.Model(&controldb.AgentSessionRecord{}).
			Where("session_id = ? AND org_id = ? AND user_id = ? AND runner_id = ?", sessionID, caller.OrgID, caller.UserID, previous).
			Updates(map[string]any{"runner_id": machineID, "updated_at_ms": now})
		if res1.Error != nil {
			return res1.Error
		}
		if res1.RowsAffected != 1 {
			return fmt.Errorf("员工的电脑绑定已变更，请重新加载")
		}

		res2 := tx.Model(&controldb.BotRecord{}).
			Where("session_id = ? AND org_id = ? AND user_id = ? AND (runner_id = ? OR runner_id = '')", sessionID, caller.OrgID, caller.UserID, previous).
			Updates(map[string]any{"runner_id": machineID, "updated_at_ms": now})
		if res2.Error != nil {
			return res2.Error
		}
		if res2.RowsAffected != 1 {
			return fmt.Errorf("员工的电脑绑定已变更，请重新加载")
		}

		return tx.Model(&controldb.AgentActionRecord{}).
			Where("session_id = ? AND kind = 'approval' AND status IN ('pending','approved')", sessionID).
			Updates(map[string]any{
				"status":        "expired",
				"decided_at_ms": now,
				"feedback":      "主电脑已变更，请重新发起操作",
			}).Error
	})
}

// DeleteBot permanently removes a Bot and all its private memories, and schedules
// (workspace files in shared `/workspace` remain intact, matching `bot-lite` `0001`).
func (s *SQLStore) DeleteBot(ctx context.Context, caller tenant.Principal, botID string) (sessionID string, err error) {
	b, err := s.GetBot(ctx, caller, botID)
	if err != nil {
		return "", err
	}
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotAuthorizationRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotMemoryRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("scope = 'bot' AND bot_id = ?", botID).Delete(&controldb.BotMemoryJournalRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotScheduleRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotDeliverableRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotSkillUseRecord{}).Error; err != nil {
			return err
		}
		if err := tx.Where("bot_id = ?", botID).Delete(&controldb.BotShareRecord{}).Error; err != nil {
			return err
		}
		return tx.Where("bot_id = ?", botID).Delete(&controldb.BotRecord{}).Error
	})
	if err != nil {
		return "", err
	}
	return b.SessionID, nil
}

func (s *SQLStore) DeleteAllUserDataAdmin(ctx context.Context, orgID, userID string) ([]string, error) {
	var bots []controldb.BotRecord
	if err := s.gdb.WithContext(ctx).
		Select("bot_id, session_id").
		Where("org_id = ? AND user_id = ?", orgID, userID).
		Find(&bots).Error; err != nil {
		return nil, err
	}
	var botIDs, sessionIDs []string
	for _, b := range bots {
		botIDs = append(botIDs, b.BotID)
		if b.SessionID != "" {
			sessionIDs = append(sessionIDs, b.SessionID)
		}
	}

	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if len(botIDs) > 0 {
			_ = tx.Where("bot_id IN ?", botIDs).Delete(&controldb.BotSkillUseRecord{}).Error
		}
		ownerDel := func(model any) error {
			return tx.Where("org_id = ? AND user_id = ?", orgID, userID).Delete(model).Error
		}
		for _, m := range []any{
			&controldb.BotMemoryRecord{},
			&controldb.BotMemoryJournalRecord{},
			&controldb.BotScheduleRecord{},
			&controldb.BotDeliverableRecord{},
			&controldb.BotBudgetRecord{},
			&controldb.BotUsageDailyRecord{},
			&controldb.BotExportDraftRecord{},
			&controldb.BotShareRecord{},
		} {
			if err := ownerDel(m); err != nil {
				return err
			}
		}
		if err := tx.Where("scope = 'user' AND org_id = ? AND user_id = ?", orgID, userID).Delete(&controldb.BotSkillRecord{}).Error; err != nil {
			return err
		}
		if err := ownerDel(&controldb.UserFactRecord{}); err != nil {
			return err
		}
		return ownerDel(&controldb.BotRecord{})
	})
	if err != nil {
		return nil, err
	}
	return sessionIDs, nil
}

func (s *SQLStore) MarkTurnFinished(ctx context.Context, sessionID string, seq uint64, quiet bool) error {
	nowMs := time.Now().UnixMilli()
	updates := map[string]any{
		"last_finished_seq": int64(seq),
		"updated_at_ms":     nowMs,
	}
	if quiet {
		updates["last_quiet_seq"] = int64(seq)
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.BotRecord{}).
		Where("session_id = ?", sessionID).
		Updates(updates).Error
}

// --- Two-Tier Memory (`user_facts` + `bot_memories`) ---

func (s *SQLStore) ListUserFacts(ctx context.Context, caller tenant.Principal) ([]UserFact, error) {
	var rows []controldb.UserFactRecord
	err := s.gdb.WithContext(ctx).
		Where("org_id = ? AND user_id = ?", caller.OrgID, caller.UserID).
		Order("fact_key ASC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]UserFact, 0, len(rows))
	for _, r := range rows {
		out = append(out, UserFact{
			Key:         r.FactKey,
			Value:       r.FactValue,
			UpdatedAtMs: r.UpdatedAtMs,
		})
	}
	return out, nil
}

func (s *SQLStore) SetUserFact(ctx context.Context, caller tenant.Principal, key, value string) error {
	k := strings.TrimSpace(key)
	v := strings.TrimSpace(value)
	if k == "" {
		return errors.New("fact key cannot be empty")
	}
	if v == "" {
		return s.gdb.WithContext(ctx).
			Where("org_id = ? AND user_id = ? AND fact_key = ?", caller.OrgID, caller.UserID, k).
			Delete(&controldb.UserFactRecord{}).Error
	}
	if len(v) > 1000 {
		return errors.New("user fact value exceeds 1000 bytes")
	}
	rec := controldb.UserFactRecord{
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		FactKey:     k,
		FactValue:   v,
		UpdatedAtMs: time.Now().UnixMilli(),
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "org_id"}, {Name: "user_id"}, {Name: "fact_key"}},
			DoUpdates: clause.AssignmentColumns([]string{"fact_value", "updated_at_ms"}),
		}).
		Create(&rec).Error
}

func (s *SQLStore) SaveBotMemory(ctx context.Context, caller tenant.Principal, botID, content string) (BotMemory, error) {
	mem, _, _, err := s.SaveScopedMemory(ctx, caller, SaveScopedMemoryInput{
		Scope:   MemoryScopeBot,
		BotID:   botID,
		Content: content,
		Actor:   "user",
	})
	return mem, err
}

func (s *SQLStore) DeleteBotMemory(ctx context.Context, caller tenant.Principal, botID, memoryID string) error {
	return s.RemoveScopedMemory(ctx, caller, MemoryScopeBot, botID, "", memoryID, "user")
}

func (s *SQLStore) ListBotMemories(ctx context.Context, caller tenant.Principal, botID string) ([]BotMemory, error) {
	return s.ListScopedMemories(ctx, caller, MemoryScopeBot, botID, "", MemoryTierHot, 0)
}

// BuildSystemPromptSection renders Bot identity, instructions, colleague roster, user shared facts,
// team shared memories (`VBOT-4`), and bounded personal memories with archival & recall hints (`VBOT-1`).
func (s *SQLStore) BuildSystemPromptSection(ctx context.Context, b Bot) string {
	caller := tenant.Principal{OrgID: b.OrgID, UserID: b.UserID}
	var sb strings.Builder

	sb.WriteString("\n\n# 你的身份与岗位职责\n")
	sb.WriteString(fmt.Sprintf("- 姓名：%s %s\n", b.Avatar, b.Name))
	sb.WriteString(fmt.Sprintf("- 角色标识：%s\n", b.Role))
	if b.Instructions != "" {
		sb.WriteString("- 岗位设定与工作准则：\n")
		sb.WriteString(b.Instructions)
		sb.WriteString("\n")
	}

	if peers, err := s.ListBots(ctx, caller); err == nil && len(peers) > 1 {
		sb.WriteString("\n## 你的同事花名册\n")
		for _, p := range peers {
			if p.BotID == b.BotID {
				continue
			}
			firstLine := strings.Split(strings.TrimSpace(p.Instructions), "\n")[0]
			if len(firstLine) > 120 {
				firstLine = firstLine[:120] + "..."
			}
			tag := p.Role
			if p.IsPrimary {
				tag = "首席 · " + tag
			}
			sb.WriteString(fmt.Sprintf("- %s **%s**（%s）：%s\n", p.Avatar, p.Name, tag, firstLine))
		}
	}

	if facts, err := s.ListUserFacts(ctx, caller); err == nil && len(facts) > 0 {
		sb.WriteString("\n## 用户共享事实（只读）\n")
		for _, f := range facts {
			sb.WriteString(fmt.Sprintf("- %s：%s\n", f.Key, f.Value))
		}
	}

	if teamHot, teamArchived, err := s.InjectedScopedMemories(ctx, caller, MemoryScopeTeam, "", ""); err == nil && len(teamHot)+teamArchived > 0 {
		sb.WriteString("\n## 团队共享记忆（同一用户下所有同事共用）\n")
		for _, m := range teamHot {
			sb.WriteString(fmt.Sprintf("- [%s] %s\n", m.MemoryID, m.Content))
		}
		if teamArchived > 0 {
			sb.WriteString(fmt.Sprintf("- （另有 %d 条较早团队记忆已归档，需要时可用 memory_recall 关键词检索）\n", teamArchived))
		}
	}

	if botHot, botArchived, err := s.InjectedScopedMemories(ctx, caller, MemoryScopeBot, b.BotID, ""); err == nil && len(botHot)+botArchived > 0 {
		sb.WriteString("\n## 你的长期记忆（可用 memory_save 新增或传 replace_id 原位改写、memory_forget 删除、memory_recall 检索归档）\n")
		for _, m := range botHot {
			sb.WriteString(fmt.Sprintf("- [%s] %s\n", m.MemoryID, m.Content))
		}
		if botArchived > 0 {
			sb.WriteString(fmt.Sprintf("- （另有 %d 条较早个人记忆已归档，需要时可用 memory_recall 关键词检索）\n", botArchived))
		}
	}

	if skillSec := s.BuildSkillIndexSection(ctx, b); skillSec != "" {
		sb.WriteString(skillSec)
	}

	return sb.String()
}

func fromDBBot(rec controldb.BotRecord) Bot {
	b := Bot{
		BotID:           rec.BotID,
		OrgID:           rec.OrgID,
		UserID:          rec.UserID,
		SessionID:       rec.SessionID,
		Name:            rec.Name,
		Avatar:          rec.Avatar,
		Role:            rec.Role,
		FirstSkill:      rec.FirstSkill,
		Instructions:    rec.Instructions,
		RunnerID:        rec.RunnerID,
		IsPrimary:       rec.IsPrimary != 0,
		LastFinishedSeq: uint64(max(0, rec.LastFinishedSeq)),
		LastQuietSeq:    uint64(max(0, rec.LastQuietSeq)),
		CreatedAtMs:     rec.CreatedAtMs,
		UpdatedAtMs:     rec.UpdatedAtMs,
	}
	_ = json.Unmarshal([]byte(rec.ToolsJSON), &b.ToolsAllowlist)
	_ = json.Unmarshal([]byte(rec.RequireRulesJSON), &b.RequireRules)
	_ = json.Unmarshal([]byte(rec.AllowRulesJSON), &b.AllowRules)
	b.ToolsAllowlist = nonNilStrings(b.ToolsAllowlist)
	b.RequireRules = nonNilStrings(b.RequireRules)
	b.AllowRules = nonNilStrings(b.AllowRules)
	return b
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}
