package bot

// M5 field-hardening capabilities for persistent AI Teammates:
// - G1: First-class Deliverables (`bot_deliverables` + `NormalizeDeliverPath` adapted from `bot-lite/control/internal/run/deliver.go`)
// - G2: Progressive Autonomy (`GetSchedule` for Dry Run / Run Now & `MaxSchedulesPerBot = 5` guard from `schedcreate.go`)
// - G3: Per-Bot daily Token accounting & circuit breaker (`bot_usage_daily` + `bot_budgets`)
// - G4: Declarative `BotSpec` JSON import/export (`vcoderbot.grok/1` compatible from `bot-lite/control/internal/run/export.go`)

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	MaxBotSpecBytes       = 2 << 20  // 2 MB cap matching `bot-lite` `pkgMaxBytes`
	MaxSharedChatsBytes   = 14 << 20 // 14 MB cap for attached `vcoder_chats` matching `bot-lite` `chatsMaxBytes`
	MaxSharedChatMsgRunes = 100_000  // single shared chat message rune cap
	MaxSchedulesPerBot    = 5        // matching `bot-lite` `maxBotSchedules`
	BotSpecFormatGrok1    = "vcoderbot.grok/1"
)

var (
	ErrDeliverableInvalid     = errors.New("invalid deliverable path or reference")
	ErrBotDailyBudgetExceeded = errors.New("bot daily token budget exceeded")
	ErrBotSpecTooLarge        = errors.New("bot spec package exceeds 2MB limit")
)

type Deliverable struct {
	DeliverableID string `json:"deliverable_id"`
	BotID         string `json:"bot_id"`
	SessionID     string `json:"session_id"`
	Kind          string `json:"kind"` // "file" | "pr" | "link"
	Name          string `json:"name"`
	TargetRef     string `json:"target_ref"` // workspace file path or external URL
	Note          string `json:"note"`
	UpdatedAtMs   int64  `json:"updated_at_ms"`
}

type UpsertDeliverableInput struct {
	BotID     string
	SessionID string
	Kind      string
	Name      string
	TargetRef string
	Note      string
}

type BotDailyUsage struct {
	DayKey       string `json:"day_key"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	TotalTokens  int64  `json:"total_tokens"`
	TurnsCount   int64  `json:"turns_count"`
}

type BotUsageSummary struct {
	BotID             string          `json:"bot_id"`
	DayKey            string          `json:"day_key"`
	TodayInputTokens  int64           `json:"today_input_tokens"`
	TodayOutputTokens int64           `json:"today_output_tokens"`
	TodayTotalTokens  int64           `json:"today_total_tokens"`
	TodayTurns        int64           `json:"today_turns"`
	TotalTokens7d     int64           `json:"total_tokens_7d"`
	DailyTokenLimit   int64           `json:"daily_token_limit"` // 0 = unlimited
	BudgetExceeded    bool            `json:"budget_exceeded"`
	RecentDays        []BotDailyUsage `json:"recent_days"`
}

type BotSpecSkill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Body        string `json:"body"`
}

type BotSpecRoutine struct {
	Name            string `json:"name"`
	CronExpr        string `json:"cron_expr,omitempty"`
	IntervalMinutes int    `json:"interval_minutes,omitempty"`
	Prompt          string `json:"prompt"`
}

func (r *BotSpecRoutine) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		r.Name = strings.TrimSpace(s)
		r.Prompt = strings.TrimSpace(s)
		return nil
	}
	var raw struct {
		Name            string `json:"name"`
		Title           string `json:"title"`
		CronExpr        string `json:"cron_expr"`
		Cron            string `json:"cron"`
		Schedule        string `json:"schedule"`
		IntervalMinutes int    `json:"interval_minutes"`
		Prompt          string `json:"prompt"`
		Instructions    string `json:"instructions"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		// Ignore unrecognized non-object routine entries rather than failing whole package import.
		return nil
	}
	r.Name = strings.TrimSpace(raw.Name)
	if r.Name == "" {
		r.Name = strings.TrimSpace(raw.Title)
	}
	r.CronExpr = strings.TrimSpace(raw.CronExpr)
	if r.CronExpr == "" {
		r.CronExpr = strings.TrimSpace(raw.Cron)
	}
	if r.CronExpr == "" {
		r.CronExpr = strings.TrimSpace(raw.Schedule)
	}
	r.IntervalMinutes = raw.IntervalMinutes
	r.Prompt = strings.TrimSpace(raw.Prompt)
	if r.Prompt == "" {
		r.Prompt = strings.TrimSpace(raw.Instructions)
	}
	return nil
}

type BotSharedChatMsg struct {
	ID      string `json:"id,omitempty"`
	Role    string `json:"role"`
	Content string `json:"content"`
}

type BotSharedChatSession struct {
	ID          string             `json:"id,omitempty"`
	Title       string             `json:"title"`
	CreatedAtMs int64              `json:"created_at_ms,omitempty"`
	Messages    []BotSharedChatMsg `json:"messages"`
}

// CleanSharedChats validates untrusted shared chat transcripts: keeps only non-empty `user`/`assistant`
// messages, strips message/session IDs, and bounds individual message rune lengths (`bot-lite` `cleanChats` parity).
func CleanSharedChats(in []BotSharedChatSession) []BotSharedChatSession {
	var out []BotSharedChatSession
	for _, sess := range in {
		var msgs []BotSharedChatMsg
		for _, m := range sess.Messages {
			role := strings.ToLower(strings.TrimSpace(m.Role))
			if role != "user" && role != "assistant" {
				continue
			}
			content := strings.TrimSpace(m.Content)
			if content == "" {
				continue
			}
			if utf8.RuneCountInString(content) > MaxSharedChatMsgRunes {
				content = string([]rune(content)[:MaxSharedChatMsgRunes])
			}
			msgs = append(msgs, BotSharedChatMsg{
				Role:    role,
				Content: content,
			})
		}
		if len(msgs) > 0 {
			title := strings.TrimSpace(sess.Title)
			if title == "" {
				title = "分享对话"
			}
			out = append(out, BotSharedChatSession{
				Title:       title,
				CreatedAtMs: sess.CreatedAtMs,
				Messages:    msgs,
			})
		}
	}
	return out
}

// BotPluginRef names one declarative plugin package plus the tools a Bot is
// authorized to use through it. Hub templates carry these for auto-grant on
// create; imported packages must never auto-grant (per-item confirmation).
type BotPluginRef struct {
	App   string   `json:"app"`
	Tools []string `json:"tools,omitempty"`
}

// BotSpecPackage is wire-compatible with Grok Bot / `bot-lite` (`format: "vcoderbot.grok/1"`)
// while preserving `vbot`'s declarative allowlist, approval rules, and optional `vcoder_chats` transcripts.
type BotSpecPackage struct {
	Format         string                 `json:"format"`
	Name           string                 `json:"name"`
	Avatar         string                 `json:"avatar,omitempty"`
	Role           string                 `json:"role,omitempty"`
	DefaultPrimary bool                   `json:"default_primary,omitempty"`
	Description    string                 `json:"description"`
	Instructions   string                 `json:"instructions"`
	GettingStarted string                 `json:"getting_started,omitempty"`
	ToolsAllowlist []string               `json:"tools_allowlist,omitempty"`
	RequireRules   []string               `json:"require_rules,omitempty"`
	AllowRules     []string               `json:"allow_rules,omitempty"`
	Skills         []BotSpecSkill         `json:"skills"`
	Routines       []BotSpecRoutine       `json:"routines"`
	Plugins        []BotPluginRef         `json:"plugins"`
	Memories       []string               `json:"memories"`
	Chats          []BotSharedChatSession `json:"vcoder_chats,omitempty"`
}

// --- G1: First-Class Deliverables (`deliver_file` & PR Artifacts) ---

// NormalizeDeliverPath normalizes `rawPath` strictly inside `wsRoot` (rejecting `..` escape and `wsRoot` itself),
// directly reusing `deliverPath` from `bot-lite/control/internal/run/deliver.go`.
func NormalizeDeliverPath(wsRoot, rawPath string) string {
	root := path.Clean(strings.TrimSpace(wsRoot))
	if root == "" || root == "." {
		root = "/workspace"
	}
	p := strings.TrimSpace(strings.ReplaceAll(rawPath, "\\", "/"))
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = root + "/" + p
	}
	p = path.Clean(p)
	if p == root || !strings.HasPrefix(p, root+"/") {
		return ""
	}
	return p
}

func fromDBDeliverable(r controldb.BotDeliverableRecord) Deliverable {
	return Deliverable{
		DeliverableID: r.DeliverableID,
		BotID:         r.BotID,
		SessionID:     r.SessionID,
		Kind:          r.Kind,
		Name:          r.Name,
		TargetRef:     r.TargetRef,
		Note:          r.Note,
		UpdatedAtMs:   r.UpdatedAtMs,
	}
}

func (s *SQLStore) UpsertDeliverable(ctx context.Context, caller auth.Principal, in UpsertDeliverableInput) (Deliverable, error) {
	b, err := s.GetBot(ctx, caller, in.BotID)
	if err != nil {
		return Deliverable{}, err
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = "file"
	}
	target := strings.TrimSpace(in.TargetRef)
	if target == "" {
		return Deliverable{}, ErrDeliverableInvalid
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = path.Base(target)
	}
	note := strings.TrimSpace(in.Note)
	nowMs := time.Now().UnixMilli()
	delivID := "dlv_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")

	rec := controldb.BotDeliverableRecord{
		DeliverableID: delivID,
		BotID:         b.BotID,
		UserID:        caller.UserID,
		SessionID:     b.SessionID,
		Kind:          kind,
		Name:          name,
		TargetRef:     target,
		Note:          note,
		UpdatedAtMs:   nowMs,
	}
	if err := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "bot_id"}, {Name: "kind"}, {Name: "target_ref"}},
			DoUpdates: clause.AssignmentColumns([]string{"name", "note", "updated_at_ms"}),
		}).
		Create(&rec).Error; err != nil {
		return Deliverable{}, err
	}

	var stored controldb.BotDeliverableRecord
	if err := s.gdb.WithContext(ctx).
		Where("bot_id = ? AND kind = ? AND target_ref = ?", b.BotID, kind, target).
		First(&stored).Error; err != nil {
		return Deliverable{}, err
	}
	return fromDBDeliverable(stored), nil
}

func (s *SQLStore) ListDeliverables(ctx context.Context, caller auth.Principal, botID string) ([]Deliverable, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return nil, err
	}
	var rows []controldb.BotDeliverableRecord
	err := s.gdb.WithContext(ctx).
		Where("bot_id = ?", botID).
		Order("updated_at_ms DESC").
		Limit(100).
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]Deliverable, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBDeliverable(r))
	}
	return out, nil
}

func (s *SQLStore) DeleteDeliverable(ctx context.Context, caller auth.Principal, botID, deliverableID string) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	return s.gdb.WithContext(ctx).
		Where("bot_id = ? AND deliverable_id = ?", botID, deliverableID).
		Delete(&controldb.BotDeliverableRecord{}).Error
}

func (s *SQLStore) GetDeliverableByID(ctx context.Context, caller auth.Principal, deliverableID string) (Deliverable, string, error) {
	var row struct {
		controldb.BotDeliverableRecord
		RunnerID string `gorm:"column:runner_id"`
	}
	err := s.gdb.WithContext(ctx).
		Table("bot_deliverables AS d").
		Select("d.deliverable_id, d.bot_id, d.session_id, d.kind, d.name, d.target_ref, d.note, d.updated_at_ms, COALESCE(b.runner_id, '') AS runner_id").
		Joins("JOIN bots b ON b.bot_id = d.bot_id").
		Where("d.deliverable_id = ? AND d.user_id = ?", strings.TrimSpace(deliverableID), caller.UserID).
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Deliverable{}, "", ErrDeliverableInvalid
	}
	if err != nil {
		return Deliverable{}, "", err
	}
	return fromDBDeliverable(row.BotDeliverableRecord), row.RunnerID, nil
}

// --- G2: Progressive Autonomy (`GetSchedule` for Dry Run / Run Now) ---

func fromDBSchedule(r controldb.BotScheduleRecord) Schedule {
	return Schedule{
		ScheduleID:      r.ScheduleID,
		BotID:           r.BotID,
		UserID:          r.UserID,
		Name:            r.Name,
		CronExpr:        r.CronExpr,
		IntervalMinutes: r.IntervalMinutes,
		OnceAtMs:        r.OnceAtMs,
		Prompt:          r.Prompt,
		Enabled:         r.Enabled != 0,
		NextRunMs:       r.NextRunMs,
		LastRunMs:       r.LastRunMs,
		LastStatus:      r.LastStatus,
		CreatedAtMs:     r.CreatedAtMs,
	}
}

func (s *SQLStore) GetSchedule(ctx context.Context, caller auth.Principal, botID, scheduleID string) (Schedule, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return Schedule{}, err
	}
	var rec controldb.BotScheduleRecord
	err := s.gdb.WithContext(ctx).
		Where("bot_id = ? AND schedule_id = ?", botID, scheduleID).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Schedule{}, ErrScheduleNotFound
	}
	if err != nil {
		return Schedule{}, err
	}
	return fromDBSchedule(rec), nil
}

// --- G3: Per-Bot Token Accounting & Daily Budget Circuit Breaker ---

func dayKeyFor(now time.Time) string {
	return now.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02")
}

func (s *SQLStore) RecordSessionTurnUsage(ctx context.Context, sessionID string, inputTokens, outputTokens int, now time.Time) {
	_ = s.RecordSessionCallUsage(ctx, RecordUsageCallInput{
		SessionID:    sessionID,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Now:          now,
	})
}

func (s *SQLStore) SetDailyTokenLimit(ctx context.Context, caller auth.Principal, botID string, limit int64) error {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return err
	}
	if limit < 0 {
		limit = 0
	}
	rec := controldb.BotBudgetRecord{
		BotID:           botID,
		UserID:          caller.UserID,
		DailyTokenLimit: limit,
		UpdatedAtMs:     time.Now().UnixMilli(),
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "bot_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"daily_token_limit", "updated_at_ms"}),
		}).
		Create(&rec).Error
}

func (s *SQLStore) CheckSessionDailyBudget(ctx context.Context, sessionID string, now time.Time) error {
	if s == nil || sessionID == "" {
		return nil
	}
	b, ok, err := s.GetBotBySession(ctx, sessionID)
	if err != nil || !ok {
		return nil
	}
	var budget controldb.BotBudgetRecord
	err = s.gdb.WithContext(ctx).
		Select("daily_token_limit").
		Where("bot_id = ?", b.BotID).
		First(&budget).Error
	if err != nil || budget.DailyTokenLimit <= 0 {
		return nil
	}
	dk := dayKeyFor(now)
	var daily controldb.BotUsageDailyRecord
	_ = s.gdb.WithContext(ctx).
		Select("input_tokens, output_tokens").
		Where("bot_id = ? AND day_key = ?", b.BotID, dk).
		First(&daily).Error
	if daily.InputTokens+daily.OutputTokens >= budget.DailyTokenLimit {
		return fmt.Errorf("%w: %s 今日已消耗 %d tokens，达到设定的单日预算上限 (%d tokens)，已自动熔断保护",
			ErrBotDailyBudgetExceeded, b.Name, daily.InputTokens+daily.OutputTokens, budget.DailyTokenLimit)
	}
	return nil
}

func (s *SQLStore) GetBotUsageSummary(ctx context.Context, caller auth.Principal, botID string, now time.Time) (BotUsageSummary, error) {
	if _, err := s.GetBot(ctx, caller, botID); err != nil {
		return BotUsageSummary{}, err
	}
	dk := dayKeyFor(now)
	out := BotUsageSummary{
		BotID:      botID,
		DayKey:     dk,
		RecentDays: []BotDailyUsage{},
	}
	var budget controldb.BotBudgetRecord
	if err := s.gdb.WithContext(ctx).
		Select("daily_token_limit").
		Where("bot_id = ?", botID).
		First(&budget).Error; err == nil {
		out.DailyTokenLimit = budget.DailyTokenLimit
	}

	var rows []controldb.BotUsageDailyRecord
	if err := s.gdb.WithContext(ctx).
		Where("bot_id = ?", botID).
		Order("day_key DESC").
		Limit(7).
		Find(&rows).Error; err != nil {
		return out, nil
	}

	for _, r := range rows {
		item := BotDailyUsage{
			DayKey:       r.DayKey,
			InputTokens:  r.InputTokens,
			OutputTokens: r.OutputTokens,
			TotalTokens:  r.InputTokens + r.OutputTokens,
			TurnsCount:   r.TurnsCount,
		}
		out.TotalTokens7d += item.TotalTokens
		if item.DayKey == dk {
			out.TodayInputTokens = item.InputTokens
			out.TodayOutputTokens = item.OutputTokens
			out.TodayTotalTokens = item.TotalTokens
			out.TodayTurns = item.TurnsCount
		}
		out.RecentDays = append(out.RecentDays, item)
	}
	out.BudgetExceeded = out.DailyTokenLimit > 0 && out.TodayTotalTokens >= out.DailyTokenLimit
	return out, nil
}

// --- G4: Declarative `BotSpec` Export / Import (`vcoderbot.grok/1`) ---

func (s *SQLStore) ExportBotSpec(ctx context.Context, caller auth.Principal, botID string, includeMemories bool) (BotSpecPackage, error) {
	b, err := s.GetBot(ctx, caller, botID)
	if err != nil {
		return BotSpecPackage{}, err
	}
	desc := strings.Split(strings.TrimSpace(b.Instructions), "\n")[0]
	if len(desc) > 160 {
		desc = desc[:160]
	}
	pkg := BotSpecPackage{
		Format:         BotSpecFormatGrok1,
		Name:           b.Name,
		Avatar:         b.Avatar,
		Role:           b.Role,
		Description:    desc,
		Instructions:   b.Instructions,
		GettingStarted: strings.TrimSpace(b.FirstSkill),
		ToolsAllowlist: nonNilStrings(b.ToolsAllowlist),
		RequireRules:   nonNilStrings(b.RequireRules),
		AllowRules:     nonNilStrings(b.AllowRules),
		Skills:         []BotSpecSkill{},
		Routines:       []BotSpecRoutine{},
		Plugins:        []BotPluginRef{},
		Memories:       []string{},
	}

	if scheds, serr := s.ListSchedules(ctx, caller, botID); serr == nil {
		for _, sc := range scheds {
			if sc.CronExpr == "" && sc.IntervalMinutes <= 0 {
				continue // skip ephemeral one-shot timestamps
			}
			pkg.Routines = append(pkg.Routines, BotSpecRoutine{
				Name:            sc.Name,
				CronExpr:        sc.CronExpr,
				IntervalMinutes: sc.IntervalMinutes,
				Prompt:          sc.Prompt,
			})
		}
	}

	if visSkills, kerr := s.ListVisibleSkills(ctx, caller, botID, true); kerr == nil {
		for _, sk := range visSkills {
			if sk.Scope == SkillScopeUser && sk.UsedByBot {
				pkg.Skills = append(pkg.Skills, BotSpecSkill{
					Name:        sk.Name,
					Description: sk.Description,
					Body:        sk.Body,
				})
			}
		}
	}

	if includeMemories {
		if mems, merr := s.ListBotMemories(ctx, caller, botID); merr == nil {
			for _, m := range mems {
				pkg.Memories = append(pkg.Memories, m.Content)
			}
		}
	}
	return pkg, nil
}

func ParseBotSpecPackage(raw []byte) (BotSpecPackage, error) {
	if len(raw) > MaxBotSpecBytes+MaxSharedChatsBytes {
		return BotSpecPackage{}, ErrBotSpecTooLarge
	}
	var pkg BotSpecPackage
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return BotSpecPackage{}, fmt.Errorf("invalid BotSpec JSON: %w", err)
	}
	if len(pkg.Chats) > 0 {
		pkg.Chats = CleanSharedChats(pkg.Chats)
		chatsRaw, _ := json.Marshal(pkg.Chats)
		if len(chatsRaw) > MaxSharedChatsBytes {
			return BotSpecPackage{}, fmt.Errorf("shared chat transcript exceeds %dMB limit", MaxSharedChatsBytes>>20)
		}
		noChats := pkg
		noChats.Chats = nil
		if coreRaw, merr := json.Marshal(noChats); merr == nil && len(coreRaw) > MaxBotSpecBytes {
			return BotSpecPackage{}, ErrBotSpecTooLarge
		}
	} else if len(raw) > MaxBotSpecBytes {
		return BotSpecPackage{}, ErrBotSpecTooLarge
	}
	if strings.TrimSpace(pkg.GettingStarted) == "" {
		var alias struct {
			FirstSkill string `json:"first_skill"`
		}
		if json.Unmarshal(raw, &alias) == nil && strings.TrimSpace(alias.FirstSkill) != "" {
			pkg.GettingStarted = strings.TrimSpace(alias.FirstSkill)
		}
	}
	pkg.GettingStarted = strings.TrimSpace(pkg.GettingStarted)
	pkg.Name = strings.TrimSpace(pkg.Name)
	if err := ValidateBotName(pkg.Name); err != nil {
		return BotSpecPackage{}, err
	}
	if pkg.Format == "" {
		pkg.Format = BotSpecFormatGrok1
	}
	if pkg.Avatar == "" {
		pkg.Avatar = "🤖"
	}
	if pkg.Role == "" {
		pkg.Role = "general"
	}
	return pkg, nil
}
