package bot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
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
	BotID           string   `json:"bot_id"`
	OrgID           string   `json:"org_id"`
	UserID          string   `json:"user_id"`
	SessionID       string   `json:"session_id"`
	Name            string   `json:"name"`
	Avatar          string   `json:"avatar"`
	Role            string   `json:"role"`
	FirstSkill      string   `json:"first_skill,omitempty"`
	Instructions    string   `json:"instructions"`
	Model           string   `json:"model"`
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
	TemplateID     string   `json:"template_id,omitempty"`
	Name           string   `json:"name"`
	Avatar         string   `json:"avatar"`
	Role           string   `json:"role"`
	FirstSkill     string   `json:"first_skill,omitempty"`
	Instructions   string   `json:"instructions"`
	Model          string   `json:"model"`
	RunnerID       string   `json:"runner_id"`
	ToolsAllowlist []string `json:"tools_allowlist"`
	RequireRules   []string `json:"require_rules"`
	AllowRules     []string `json:"allow_rules"`
	IsPrimary      bool     `json:"is_primary"`
}

type UpdateBotInput struct {
	BotID          string    `json:"bot_id"`
	Name           *string   `json:"name,omitempty"`
	Avatar         *string   `json:"avatar,omitempty"`
	Instructions   *string   `json:"instructions,omitempty"`
	Model          *string   `json:"model,omitempty"`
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
	db             *sql.DB
	postgres       bool
	quotaMu        sync.RWMutex
	customBotQuota *MemoryQuota
}

func NewSQLStore(db *sql.DB, postgres bool) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("nil database handle")
	}
	s := &SQLStore{db: db, postgres: postgres}
	if err := migrations.Apply(db, postgres); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *SQLStore) rebind(query string) string {
	if !s.postgres {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			out.WriteByte(query[i])
		}
	}
	return out.String()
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Bot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if in.IsPrimary {
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE bots SET is_primary = 0 WHERE org_id = ? AND user_id = ?`),
			caller.OrgID, caller.UserID,
		); err != nil {
			return Bot{}, err
		}
	}

	primInt := 0
	if in.IsPrimary {
		primInt = 1
	}

	_, err = tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bots (bot_id, org_id, user_id, session_id, name, avatar, role, first_skill, instructions, model, runner_id, tools_json, require_rules_json, allow_rules_json, is_primary, last_finished_seq, last_quiet_seq, created_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`),
		botID, caller.OrgID, caller.UserID, sessionID,
		strings.TrimSpace(in.Name), avatar, role, firstSkill, strings.TrimSpace(in.Instructions),
		strings.TrimSpace(in.Model), strings.TrimSpace(in.RunnerID),
		string(toolsJSON), string(reqJSON), string(allowJSON), primInt,
		nowMs, nowMs,
	)
	if err != nil {
		return Bot{}, err
	}
	if err := tx.Commit(); err != nil {
		return Bot{}, err
	}

	return Bot{
		BotID:          botID,
		OrgID:          caller.OrgID,
		UserID:         caller.UserID,
		SessionID:      sessionID,
		Name:           strings.TrimSpace(in.Name),
		Avatar:         avatar,
		Role:           role,
		FirstSkill:     firstSkill,
		Instructions:   strings.TrimSpace(in.Instructions),
		Model:          strings.TrimSpace(in.Model),
		RunnerID:       strings.TrimSpace(in.RunnerID),
		ToolsAllowlist: nonNilStrings(in.ToolsAllowlist),
		RequireRules:   nonNilStrings(in.RequireRules),
		AllowRules:     nonNilStrings(in.AllowRules),
		IsPrimary:      in.IsPrimary,
		CreatedAtMs:    nowMs,
		UpdatedAtMs:    nowMs,
	}, nil
}

func (s *SQLStore) GetBot(ctx context.Context, caller tenant.Principal, botID string) (Bot, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT bot_id, org_id, user_id, session_id, name, avatar, role, first_skill, instructions, model, runner_id, tools_json, require_rules_json, allow_rules_json, is_primary, last_finished_seq, last_quiet_seq, created_at_ms, updated_at_ms FROM bots WHERE bot_id = ?`),
		botID,
	)
	b, err := scanBotRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Bot{}, ErrBotNotFound
	}
	if err != nil {
		return Bot{}, err
	}
	if b.OrgID != caller.OrgID || b.UserID != caller.UserID {
		return Bot{}, tenant.ErrForbidden
	}
	return b, nil
}

func (s *SQLStore) GetBotBySession(ctx context.Context, sessionID string) (Bot, bool, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT bot_id, org_id, user_id, session_id, name, avatar, role, first_skill, instructions, model, runner_id, tools_json, require_rules_json, allow_rules_json, is_primary, last_finished_seq, last_quiet_seq, created_at_ms, updated_at_ms FROM bots WHERE session_id = ?`),
		sessionID,
	)
	b, err := scanBotRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Bot{}, false, nil
	}
	if err != nil {
		return Bot{}, false, err
	}
	return b, true, nil
}

func (s *SQLStore) UpdateBotModelBySession(ctx context.Context, caller tenant.Principal, sessionID, model string) error {
	nowMs := time.Now().UnixMilli()
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET model = ?, updated_at_ms = ? WHERE session_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(model), nowMs, strings.TrimSpace(sessionID), caller.OrgID, caller.UserID,
	)
	return err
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
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET first_skill = ? WHERE bot_id = ? AND org_id = ? AND user_id = ?`),
		clean, strings.TrimSpace(botID), caller.OrgID, caller.UserID,
	)
	if err != nil {
		return "", err
	}
	return clean, nil
}

// ClaimFirstSkill atomically claims and clears `bots.first_skill` so a Bot's onboarding skill
// fires at most once (`bot-lite` `Store.ClaimFirstSkill` parity).
func (s *SQLStore) ClaimFirstSkill(ctx context.Context, botID string) (string, error) {
	var name string
	if err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT first_skill FROM bots WHERE bot_id = ?`),
		strings.TrimSpace(botID),
	).Scan(&name); err != nil || strings.TrimSpace(name) == "" {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET first_skill = '' WHERE bot_id = ? AND first_skill = ?`),
		strings.TrimSpace(botID), name,
	)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", nil
	}
	return strings.TrimSpace(name), nil
}

// ClearFirstSkillBySession drops any pending unclaimed `first_skill` once the user starts
// chatting directly in the session so deferred `resumePendingOnboarding` never interrupts them later.
func (s *SQLStore) ClearFirstSkillBySession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET first_skill = '' WHERE session_id = ? AND first_skill <> ''`),
		strings.TrimSpace(sessionID),
	)
	return err
}

func (s *SQLStore) ListBots(ctx context.Context, caller tenant.Principal) ([]Bot, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT bot_id, org_id, user_id, session_id, name, avatar, role, first_skill, instructions, model, runner_id, tools_json, require_rules_json, allow_rules_json, is_primary, last_finished_seq, last_quiet_seq, created_at_ms, updated_at_ms FROM bots WHERE org_id = ? AND user_id = ? ORDER BY is_primary DESC, created_at_ms ASC`),
		caller.OrgID, caller.UserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Bot
	for rows.Next() {
		b, err := scanBotRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if out == nil {
		out = []Bot{}
	}
	return out, rows.Err()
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
	if in.Model != nil {
		cur.Model = strings.TrimSpace(*in.Model)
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Bot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if cur.IsPrimary {
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE bots SET is_primary = 0 WHERE org_id = ? AND user_id = ? AND bot_id <> ?`),
			caller.OrgID, caller.UserID, cur.BotID,
		); err != nil {
			return Bot{}, err
		}
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET name = ?, avatar = ?, instructions = ?, model = ?, runner_id = COALESCE(?, runner_id), tools_json = ?, require_rules_json = ?, allow_rules_json = ?, is_primary = ?, updated_at_ms = ? WHERE bot_id = ?`),
		cur.Name, cur.Avatar, cur.Instructions, cur.Model, in.RunnerID,
		string(toolsJSON), string(reqJSON), string(allowJSON), primInt, cur.UpdatedAtMs, cur.BotID,
	); err != nil {
		return Bot{}, err
	}
	if err := tx.Commit(); err != nil {
		return Bot{}, err
	}
	return cur, nil
}

// RestoreCloudBinding moves a legacy employee and its resident session together.
// An old approval was issued for a different workspace, so it cannot be replayed.
func (s *SQLStore) RestoreCloudBinding(ctx context.Context, caller tenant.Principal, sessionID, previous, machineID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	for _, query := range []string{
		`UPDATE agent_sessions SET runner_id = ?, updated_at_ms = ? WHERE session_id = ? AND org_id = ? AND user_id = ? AND runner_id = ?`,
		`UPDATE bots SET runner_id = ?, updated_at_ms = ? WHERE session_id = ? AND org_id = ? AND user_id = ? AND (runner_id = ? OR runner_id = '')`,
	} {
		result, err := tx.ExecContext(ctx, s.rebind(query), machineID, now, sessionID, caller.OrgID, caller.UserID, previous)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("员工的电脑绑定已变更，请重新加载")
		}
	}
	_, err = tx.ExecContext(ctx, s.rebind(`UPDATE agent_actions SET status = 'expired', decided_at_ms = ?, feedback = ?
        WHERE session_id = ? AND kind = 'approval' AND status IN ('pending','approved')`), now, "主电脑已变更，请重新发起操作", sessionID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteBot permanently removes a Bot and all its private memories, and schedules
// (workspace files in shared `/workspace` remain intact, matching `bot-lite` `0001`).
func (s *SQLStore) DeleteBot(ctx context.Context, caller tenant.Principal, botID string) (sessionID string, err error) {
	b, err := s.GetBot(ctx, caller, botID)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	for _, q := range []string{
		`DELETE FROM bot_authorizations WHERE bot_id = ?`,
		`DELETE FROM bot_memories WHERE bot_id = ?`,
		`DELETE FROM bot_memory_journal WHERE scope = 'bot' AND bot_id = ?`,
		`DELETE FROM bot_schedules WHERE bot_id = ?`,
		`DELETE FROM bot_deliverables WHERE bot_id = ?`,
		`DELETE FROM bot_skill_uses WHERE bot_id = ?`,
		`DELETE FROM bot_shares WHERE bot_id = ?`,
		`DELETE FROM bots WHERE bot_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, s.rebind(q), botID); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return b.SessionID, nil
}

func (s *SQLStore) DeleteAllUserDataAdmin(ctx context.Context, orgID, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT bot_id, session_id FROM bots WHERE org_id = ? AND user_id = ?`),
		orgID, userID,
	)
	if err != nil {
		return nil, err
	}
	var botIDs, sessionIDs []string
	for rows.Next() {
		var bid, sid string
		if rows.Scan(&bid, &sid) == nil {
			botIDs = append(botIDs, bid)
			if sid != "" {
				sessionIDs = append(sessionIDs, sid)
			}
		}
	}
	rows.Close()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	for _, bid := range botIDs {
		_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM bot_skill_uses WHERE bot_id = ?`), bid)
	}
	for _, q := range []string{
		`DELETE FROM bot_memories WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_memory_journal WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_schedules WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_deliverables WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_budgets WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_usage_daily WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_export_drafts WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_shares WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bot_skills WHERE scope = 'user' AND org_id = ? AND user_id = ?`,
		`DELETE FROM user_facts WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM bots WHERE org_id = ? AND user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, s.rebind(q), orgID, userID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return sessionIDs, nil
}

func (s *SQLStore) MarkTurnFinished(ctx context.Context, sessionID string, seq uint64, quiet bool) error {
	if quiet {
		_, err := s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE bots SET last_finished_seq = ?, last_quiet_seq = ?, updated_at_ms = ? WHERE session_id = ?`),
			seq, seq, time.Now().UnixMilli(), sessionID,
		)
		return err
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bots SET last_finished_seq = ?, updated_at_ms = ? WHERE session_id = ?`),
		seq, time.Now().UnixMilli(), sessionID,
	)
	return err
}

// --- Two-Tier Memory (`user_facts` + `bot_memories`) ---

func (s *SQLStore) ListUserFacts(ctx context.Context, caller tenant.Principal) ([]UserFact, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT fact_key, fact_value, updated_at_ms FROM user_facts WHERE org_id = ? AND user_id = ? ORDER BY fact_key ASC`),
		caller.OrgID, caller.UserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserFact
	for rows.Next() {
		var f UserFact
		if err := rows.Scan(&f.Key, &f.Value, &f.UpdatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if out == nil {
		out = []UserFact{}
	}
	return out, rows.Err()
}

func (s *SQLStore) SetUserFact(ctx context.Context, caller tenant.Principal, key, value string) error {
	k := strings.TrimSpace(key)
	v := strings.TrimSpace(value)
	if k == "" {
		return errors.New("fact key cannot be empty")
	}
	if v == "" {
		_, err := s.db.ExecContext(
			ctx,
			s.rebind(`DELETE FROM user_facts WHERE org_id = ? AND user_id = ? AND fact_key = ?`),
			caller.OrgID, caller.UserID, k,
		)
		return err
	}
	if len(v) > 1000 {
		return errors.New("user fact value exceeds 1000 bytes")
	}
	nowMs := time.Now().UnixMilli()
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO user_facts (org_id, user_id, fact_key, fact_value, updated_at_ms) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (org_id, user_id, fact_key) DO UPDATE SET fact_value = EXCLUDED.fact_value, updated_at_ms = EXCLUDED.updated_at_ms`),
		caller.OrgID, caller.UserID, k, v, nowMs,
	)
	return err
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

type rowScanner interface {
	Scan(dest ...any) error
}

func scanBotRow(r rowScanner) (Bot, error) {
	var b Bot
	var toolsRaw, reqRaw, allowRaw string
	var primInt int
	err := r.Scan(
		&b.BotID, &b.OrgID, &b.UserID, &b.SessionID,
		&b.Name, &b.Avatar, &b.Role, &b.FirstSkill, &b.Instructions,
		&b.Model, &b.RunnerID,
		&toolsRaw, &reqRaw, &allowRaw, &primInt,
		&b.LastFinishedSeq, &b.LastQuietSeq,
		&b.CreatedAtMs, &b.UpdatedAtMs,
	)
	if err != nil {
		return Bot{}, err
	}
	b.IsPrimary = primInt != 0
	_ = json.Unmarshal([]byte(toolsRaw), &b.ToolsAllowlist)
	_ = json.Unmarshal([]byte(reqRaw), &b.RequireRules)
	_ = json.Unmarshal([]byte(allowRaw), &b.AllowRules)
	b.ToolsAllowlist = nonNilStrings(b.ToolsAllowlist)
	b.RequireRules = nonNilStrings(b.RequireRules)
	b.AllowRules = nonNilStrings(b.AllowRules)
	return b, nil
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
