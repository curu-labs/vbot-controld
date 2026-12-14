package bot

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/control/llm"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO bot_usage_calls (
			call_id, org_id, user_id, bot_id, bot_name, model, purpose,
			input_tokens, cache_read_tokens, output_tokens, created_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		callID, b.OrgID, b.UserID, b.BotID, b.Name, model, in.Purpose,
		inTok, cacheTok, outTok, nowMs,
	)

	if err != nil {
		return err
	}
	dk := dayKeyFor(now)
	_, err = tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_usage_daily (bot_id, day_key, org_id, user_id, input_tokens, output_tokens, turns_count, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, 1, ?)
			ON CONFLICT (bot_id, day_key) DO UPDATE SET
				input_tokens = bot_usage_daily.input_tokens + EXCLUDED.input_tokens,
				output_tokens = bot_usage_daily.output_tokens + EXCLUDED.output_tokens,
				turns_count = bot_usage_daily.turns_count + 1,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		b.BotID, dk, b.OrgID, b.UserID, inTok, outTok, nowMs,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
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

	q := `SELECT u.bot_id, u.bot_name, COALESCE(b.bot_id, ''), COALESCE(b.name, ''),
		u.model,u.purpose, u.input_tokens, u.cache_read_tokens, u.output_tokens, u.created_at_ms
		FROM bot_usage_calls u
		LEFT JOIN bots b ON b.bot_id = u.bot_id AND b.org_id = u.org_id AND b.user_id = u.user_id
		WHERE u.org_id = ? AND u.user_id = ? AND u.created_at_ms >= ?`
	args := []any{caller.OrgID, caller.UserID, since.UnixMilli()}
	if !until.IsZero() {
		q += ` AND u.created_at_ms < ?`
		args = append(args, until.UnixMilli())
	}

	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return rep, err
	}
	defer rows.Close()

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

	for rows.Next() {
		var uBotID, uBotName, liveBotID, liveBotName, model, purpose string
		var inTok, cacheTok, outTok, createdMs int64
		if err := rows.Scan(&uBotID, &uBotName, &liveBotID, &liveBotName, &model, &purpose, &inTok, &cacheTok, &outTok, &createdMs); err != nil {
			return rep, err
		}
		bucket := time.UnixMilli(createdMs).In(loc).Format(layout)
		cleanModel := strings.TrimSpace(model)
		if cleanModel == "" {
			cleanModel = "default"
		}

		bKey := uBotID
		bName := liveBotName
		deleted := false
		if liveBotID == "" {
			bKey = DeletedBotKey
			bName = DeletedBotName
			deleted = true
		} else if bName == "" {
			bName = uBotName
		}

		tot := inTok + outTok
		rep.Totals.Input += inTok
		rep.Totals.CacheRead += cacheTok
		rep.Totals.Output += outTok
		rep.Totals.Total += tot
		rep.Totals.Calls++

		add := func(group map[string]*UsageRow, key string) *UsageRow {
			row := group[key]
			if row == nil {
				row = &UsageRow{Key: key}
				group[key] = row
			}
			row.Input += inTok
			row.CacheRead += cacheTok
			row.Output += outTok
			row.Total += tot
			row.Calls++
			return row
		}
		add(timeMap, bucket)
		add(modelMap, cleanModel)
		add(purposeMap, purpose)
		br := add(botMap, bKey)
		br.Name, br.Deleted = bName, deleted

		ck := cellKey{purpose: purpose, bucket: bucket, botID: bKey, model: cleanModel}
		cell := cellMap[ck]
		if cell == nil {
			cell = &UsageCell{Purpose: purpose, Bucket: bucket, BotID: bKey, Model: cleanModel}
			cellMap[ck] = cell
		}
		cell.Input += inTok
		cell.CacheRead += cacheTok
		cell.Output += outTok
		cell.Total += tot
		cell.Calls++
	}
	if err := rows.Err(); err != nil {
		return rep, err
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
