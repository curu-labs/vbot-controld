package bot

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DeletedBotKey  = "_deleted"
	DeletedBotName = "已删除 Bot"
)

var ErrInvalidUsageRange = errors.New("invalid usage query range or date")

type RecordUsageCallInput struct {
	Purpose         llm.Purpose
	SessionID       string
	Model           string
	InputTokens     int
	CacheReadTokens int
	OutputTokens    int
	Now             time.Time
}

type UsageRow struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Deleted   bool   `json:"deleted,omitempty"`
	Input     int64  `json:"input"`
	CacheRead int64  `json:"cache_read"`
	Output    int64  `json:"output"`
	Total     int64  `json:"total"`
	Calls     int64  `json:"calls"`
}

type UsageCell struct {
	Purpose   string `json:"purpose"`
	Bucket    string `json:"bucket"`
	BotID     string `json:"bot_id"`
	Model     string `json:"model"`
	Input     int64  `json:"input"`
	CacheRead int64  `json:"cache_read"`
	Output    int64  `json:"output"`
	Total     int64  `json:"total"`
	Calls     int64  `json:"calls"`
}

type UserUsageReport struct {
	Range           string      `json:"range"`
	TZOffsetMinutes int         `json:"tz_offset_minutes"`
	ByHour          bool        `json:"by_hour"`
	SinceMs         int64       `json:"since_ms"`
	UntilMs         int64       `json:"until_ms,omitempty"`
	Totals          UsageRow    `json:"totals"`
	ByTime          []UsageRow  `json:"by_time"`
	ByModel         []UsageRow  `json:"by_model"`
	ByPurpose       []UsageRow  `json:"by_purpose"`
	ByBot           []UsageRow  `json:"by_bot"`
	Cells           []UsageCell `json:"cells"`
}

// RecordSessionCallUsage writes both the fine-grained call log (`bot_usage_calls`) and the daily budget ledger (`bot_usage_daily`).
func (s *SQLStore) RecordSessionCallUsage(ctx context.Context, in RecordUsageCallInput) error {
	if s == nil || in.SessionID == "" {
		return errors.New("missing usage session")
	}
	if in.Purpose == "" {
		in.Purpose = llm.PurposeMain
	}
	switch in.Purpose {
	case llm.PurposeMain, llm.PurposeCompact, llm.PurposeMemory:
	default:
		return fmt.Errorf("unknown usage purpose %q", in.Purpose)
	}
	b, ok, err := s.GetBotBySession(ctx, in.SessionID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("missing employee for session %s", in.SessionID)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		model = "default"
	}
	inTok := int64(max(0, in.InputTokens))
	cacheTok := int64(max(0, in.CacheReadTokens))
	outTok := int64(max(0, in.OutputTokens))
	nowMs := now.UnixMilli()

	callID := "uc_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	dk := dayKeyFor(now)

	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		callRec := controldb.BotUsageCallRecord{
			CallID:          callID,
			OrgID:           b.OrgID,
			UserID:          b.UserID,
			BotID:           b.BotID,
			BotName:         b.Name,
			Model:           model,
			Purpose:         string(in.Purpose),
			InputTokens:     inTok,
			CacheReadTokens: cacheTok,
			OutputTokens:    outTok,
			CreatedAtMs:     nowMs,
		}
		if err := tx.Create(&callRec).Error; err != nil {
			return err
		}

		dailyRec := controldb.BotUsageDailyRecord{
			BotID:        b.BotID,
			DayKey:       dk,
			OrgID:        b.OrgID,
			UserID:       b.UserID,
			InputTokens:  inTok,
			OutputTokens: outTok,
			TurnsCount:   1,
			UpdatedAtMs:  nowMs,
		}
		return tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "bot_id"}, {Name: "day_key"}},
			DoUpdates: clause.Assignments(map[string]any{
				"input_tokens":  gorm.Expr("bot_usage_daily.input_tokens + excluded.input_tokens"),
				"output_tokens": gorm.Expr("bot_usage_daily.output_tokens + excluded.output_tokens"),
				"turns_count":   gorm.Expr("bot_usage_daily.turns_count + 1"),
				"updated_at_ms": nowMs,
			}),
		}).Create(&dailyRec).Error
	})
}

// ParseUsageWindow validates `range` (`24h` | `7d` | `30d` | `custom`), `from`/`to` (`YYYY-MM-DD`),
// and UTC timezone offset in minutes (`-840..840`), returning `ErrInvalidUsageRange` on bad inputs (`VBOT-7`).
func ParseUsageWindow(rangeName, fromDate, toDate string, tzMin int, now time.Time) (string, time.Time, time.Time, bool, int, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if tzMin < -14*60 || tzMin > 14*60 {
		tzMin = 0
	}
	normRange := strings.TrimSpace(rangeName)
	if normRange == "" {
		normRange = "24h"
	}
	switch normRange {
	case "24h":
		return "24h", now.Add(-24 * time.Hour), time.Time{}, true, tzMin, nil
	case "7d":
		return "7d", now.Add(-7 * 24 * time.Hour), time.Time{}, false, tzMin, nil
	case "30d":
		return "30d", now.Add(-30 * 24 * time.Hour), time.Time{}, false, tzMin, nil
	case "custom":
		cleanFrom := strings.TrimSpace(fromDate)
		cleanTo := strings.TrimSpace(toDate)
		fromT, err1 := time.Parse("2006-01-02", cleanFrom)
		toT, err2 := time.Parse("2006-01-02", cleanTo)
		if err1 != nil || err2 != nil || cleanFrom != fromT.Format("2006-01-02") || cleanTo != toT.Format("2006-01-02") {
			return "", time.Time{}, time.Time{}, false, tzMin, fmt.Errorf("%w: from / to 必须是合法的 YYYY-MM-DD 日期", ErrInvalidUsageRange)
		}
		if toT.Before(fromT) || toT.Sub(fromT) > 366*24*time.Hour {
			return "", time.Time{}, time.Time{}, false, tzMin, fmt.Errorf("%w: from 必须不晚于 to 且跨度不超过 366 天", ErrInvalidUsageRange)
		}
		off := time.Duration(tzMin) * time.Minute
		since := fromT.Add(-off)
		until := toT.Add(24*time.Hour - off)
		return "custom", since, until, false, tzMin, nil
	default:
		return "", time.Time{}, time.Time{}, false, tzMin, fmt.Errorf("%w: range 只能是 24h / 7d / 30d / custom", ErrInvalidUsageRange)
	}
}

// QueryUserUsage aggregates a user's cross-Bot token usage from a single transactional snapshot,
// guaranteeing exact sum parity across `by_time`, `by_model`, `by_bot`, and `cells` on both SQLite and PostgreSQL.
func (s *SQLStore) QueryUserUsage(ctx context.Context, caller tenant.Principal, rangeName, fromDate, toDate string, tzMin int, now time.Time) (UserUsageReport, error) {
	normRange, since, until, byHour, normTZ, err := ParseUsageWindow(rangeName, fromDate, toDate, tzMin, now)
	if err != nil {
		return UserUsageReport{}, err
	}
	rep := UserUsageReport{
		Range:           normRange,
		TZOffsetMinutes: normTZ,
		ByHour:          byHour,
		SinceMs:         since.UnixMilli(),
		ByTime:          []UsageRow{},
		ByModel:         []UsageRow{},
		ByPurpose:       []UsageRow{},
		ByBot:           []UsageRow{},
		Cells:           []UsageCell{},
	}
	if !until.IsZero() {
		rep.UntilMs = until.UnixMilli()
	}

	type joinedUsageRow struct {
		UBotID          string `gorm:"column:u_bot_id"`
		UBotName        string `gorm:"column:u_bot_name"`
		LiveBotID       string `gorm:"column:live_bot_id"`
		LiveBotName     string `gorm:"column:live_bot_name"`
		Model           string `gorm:"column:model"`
		Purpose         string `gorm:"column:purpose"`
		InputTokens     int64  `gorm:"column:input_tokens"`
		CacheReadTokens int64  `gorm:"column:cache_read_tokens"`
		OutputTokens    int64  `gorm:"column:output_tokens"`
		CreatedAtMs     int64  `gorm:"column:created_at_ms"`
	}

	q := s.gdb.WithContext(ctx).
		Table("bot_usage_calls AS u").
		Select(`u.bot_id AS u_bot_id, u.bot_name AS u_bot_name, COALESCE(b.bot_id, '') AS live_bot_id, COALESCE(b.name, '') AS live_bot_name,
			u.model, u.purpose, u.input_tokens, u.cache_read_tokens, u.output_tokens, u.created_at_ms`).
		Joins("LEFT JOIN bots b ON b.bot_id = u.bot_id AND b.org_id = u.org_id AND b.user_id = u.user_id").
		Where("u.org_id = ? AND u.user_id = ? AND u.created_at_ms >= ?", caller.OrgID, caller.UserID, since.UnixMilli())
	if !until.IsZero() {
		q = q.Where("u.created_at_ms < ?", until.UnixMilli())
	}

	var rows []joinedUsageRow
	if err := q.Scan(&rows).Error; err != nil {
		return rep, err
	}

	loc := time.FixedZone("USER_TZ", normTZ*60)
	layout := "2006-01-02"
	if byHour {
		layout = "2006-01-02 15:00"
	}

	timeMap := make(map[string]*UsageRow)
	modelMap := make(map[string]*UsageRow)
	purposeMap := make(map[string]*UsageRow)
	botMap := make(map[string]*UsageRow)
	type cellKey struct {
		purpose string
		bucket  string
		botID   string
		model   string
	}
	cellMap := make(map[cellKey]*UsageCell)

	for _, r := range rows {
		bucket := time.UnixMilli(r.CreatedAtMs).In(loc).Format(layout)
		cleanModel := strings.TrimSpace(r.Model)
		if cleanModel == "" {
			cleanModel = "default"
		}

		bKey := r.UBotID
		bName := r.LiveBotName
		deleted := false
		if r.LiveBotID == "" {
			bKey = DeletedBotKey
			bName = DeletedBotName
			deleted = true
		} else if bName == "" {
			bName = r.UBotName
		}

		tot := r.InputTokens + r.OutputTokens
		rep.Totals.Input += r.InputTokens
		rep.Totals.CacheRead += r.CacheReadTokens
		rep.Totals.Output += r.OutputTokens
		rep.Totals.Total += tot
		rep.Totals.Calls++

		add := func(group map[string]*UsageRow, key string) *UsageRow {
			row := group[key]
			if row == nil {
				row = &UsageRow{Key: key}
				group[key] = row
			}
			row.Input += r.InputTokens
			row.CacheRead += r.CacheReadTokens
			row.Output += r.OutputTokens
			row.Total += tot
			row.Calls++
			return row
		}
		add(timeMap, bucket)
		add(modelMap, cleanModel)
		add(purposeMap, r.Purpose)
		br := add(botMap, bKey)
		br.Name, br.Deleted = bName, deleted

		ck := cellKey{purpose: r.Purpose, bucket: bucket, botID: bKey, model: cleanModel}
		cell := cellMap[ck]
		if cell == nil {
			cell = &UsageCell{Purpose: r.Purpose, Bucket: bucket, BotID: bKey, Model: cleanModel}
			cellMap[ck] = cell
		}
		cell.Input += r.InputTokens
		cell.CacheRead += r.CacheReadTokens
		cell.Output += r.OutputTokens
		cell.Total += tot
		cell.Calls++
	}

	for _, r := range timeMap {
		rep.ByTime = append(rep.ByTime, *r)
	}
	sort.Slice(rep.ByTime, func(i, j int) bool { return rep.ByTime[i].Key < rep.ByTime[j].Key })

	for _, r := range purposeMap {
		rep.ByPurpose = append(rep.ByPurpose, *r)
	}
	sort.Slice(rep.ByPurpose, func(i, j int) bool { return rep.ByPurpose[i].Key < rep.ByPurpose[j].Key })
	for _, r := range modelMap {
		rep.ByModel = append(rep.ByModel, *r)
	}
	sort.Slice(rep.ByModel, func(i, j int) bool {
		if rep.ByModel[i].Total != rep.ByModel[j].Total {
			return rep.ByModel[i].Total > rep.ByModel[j].Total
		}
		return rep.ByModel[i].Key < rep.ByModel[j].Key
	})

	for _, r := range botMap {
		rep.ByBot = append(rep.ByBot, *r)
	}
	sort.Slice(rep.ByBot, func(i, j int) bool {
		if rep.ByBot[i].Total != rep.ByBot[j].Total {
			return rep.ByBot[i].Total > rep.ByBot[j].Total
		}
		return rep.ByBot[i].Key < rep.ByBot[j].Key
	})

	for _, c := range cellMap {
		rep.Cells = append(rep.Cells, *c)
	}
	sort.Slice(rep.Cells, func(i, j int) bool {
		if rep.Cells[i].Bucket != rep.Cells[j].Bucket {
			return rep.Cells[i].Bucket < rep.Cells[j].Bucket
		}
		if rep.Cells[i].BotID != rep.Cells[j].BotID {
			return rep.Cells[i].BotID < rep.Cells[j].BotID
		}
		if rep.Cells[i].Model == rep.Cells[j].Model {
			return rep.Cells[i].Purpose < rep.Cells[j].Purpose
		}
		return rep.Cells[i].Model < rep.Cells[j].Model
	})

	return rep, nil
}
