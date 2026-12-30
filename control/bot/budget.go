package bot

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm/clause"
)

var ErrBotDailyBudgetExceeded = errors.New("bot daily token budget exceeded")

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

func dayKeyFor(now time.Time) string {
	return now.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02")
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
