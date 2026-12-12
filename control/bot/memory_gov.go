package bot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
)

const (
	MemoryScopeBot   = "bot"
	MemoryScopeGroup = "group"
	MemoryScopeTeam  = "team"

	MemoryTierHot  = "hot"
	MemoryTierCold = "cold"

	MemoryOpAdd     = "add"
	MemoryOpReplace = "replace"
	MemoryOpRemove  = "remove"
	MemoryOpUndo    = "undo"

	MaxRecallResults    = 15
	MaxExportMemories   = 200
	MaxTeamMemoryItems  = 40
	MaxTeamMemoryBytes  = 3000
	MaxGroupMemoryItems = 60
	MaxGroupMemoryBytes = 6000
)

var (
	ErrMemoryNotFound         = errors.New("记忆不存在")
	ErrMemoryAlreadyUndone    = errors.New("该变更已经撤销过")
	ErrMemoryUndoNotUndoable  = errors.New("撤销记录本身不能再次撤销")
	ErrMemorySecretBlocked    = errors.New("拒绝写入记忆：内容像是密码、API 密钥或私钥，请不要把机密存进长期记忆")
	ErrTeamMemoryForbidden    = errors.New("只有首席 Bot 可以修改团队共享记忆（scope='team'），请改存个人记忆或请首席同事更新")
	ErrGroupMemoryUnavailable = errors.New("当前不在群聊里，不能读写群共享记忆")

	// secretPattern matches API keys, tokens, private keys, JWTs, and plaintext "密码是 xxx" disclosures (`bot-lite` `memory_search.go` parity).
	memorySecretPattern = regexp.MustCompile(`(?i)\bsk-[a-z0-9_-]{16,}|\b(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{20,}|\bgithub_pat_\w{20,}|\bglpat-[\w-]{16,}|\bAKIA[0-9A-Z]{16}\b|\bxox[abposr]-[a-z0-9-]{10,}|\bAIza[\w-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[\w-]{10,}\.[\w-]{10,}\.|(?:密码|口令|密钥|私钥|\bpassw(?:or)?d\b|\bapi[_ -]?key\b|\baccess[_ -]?token\b|\bsecret[_ -]?key\b)[^\n.。;；,，]{0,24}?(?:是|设为|改成|改为|:|：|=|\bis\b)\s*[\w!@#$%^&*.-]{4,}`)

	journalSeqCounter uint64
)

type MemoryQuota struct {
	MaxItems int `json:"max_items"`
	MaxBytes int `json:"max_bytes"`
}

func DefaultMemoryQuota(scope string) MemoryQuota {
	switch scope {
	case MemoryScopeTeam:
		return MemoryQuota{MaxItems: MaxTeamMemoryItems, MaxBytes: MaxTeamMemoryBytes}
	case MemoryScopeGroup:
		return MemoryQuota{MaxItems: MaxGroupMemoryItems, MaxBytes: MaxGroupMemoryBytes}
	default:
		return MemoryQuota{MaxItems: MaxInjectMemoryItems, MaxBytes: MaxInjectMemoryBytes}
	}
}

// LooksLikeSecret returns true when `text` resembles an API key, token, private key, or plaintext password.
func LooksLikeSecret(text string) bool {
	return memorySecretPattern.MatchString(text)
}

// RankMemories performs case-insensitive space-tokenized keyword search across `mems` (both hot and cold/archived),
// ranking higher term-hit counts first and preserving original (newest-first) order on ties (`bot-lite` parity).
func RankMemories(mems []BotMemory, query string) []BotMemory {
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(terms) == 0 {
		return nil
	}
	var hits []BotMemory
	score := make(map[string]int, len(mems))
	for _, m := range mems {
		text := strings.ToLower(m.Content)
		s := 0
		for _, t := range terms {
			if strings.Contains(text, t) {
				s++
			}
		}
		if s > 0 {
			score[m.MemoryID] = s
			hits = append(hits, m)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		return score[hits[i].MemoryID] > score[hits[j].MemoryID]
	})
	return hits
}

type MemoryJournal struct {
	JournalID   string     `json:"journal_id"`
	OrgID       string     `json:"-"`
	UserID      string     `json:"-"`
	Scope       string     `json:"scope"`
	BotID       string     `json:"bot_id,omitempty"`
	GroupID     string     `json:"group_id,omitempty"`
	MemoryID    string     `json:"memory_id"`
	Op          string     `json:"op"`    // add | replace | remove | undo
	Actor       string     `json:"actor"` // user | bot:<name> | auto-tidy
	Before      *BotMemory `json:"before,omitempty"`
	After       *BotMemory `json:"after,omitempty"`
	Undone      bool       `json:"undone"`
	UndoneOf    string     `json:"undone_of,omitempty"`
	CreatedAtMs int64      `json:"created_at_ms"`
}

type SaveScopedMemoryInput struct {
	Scope        string
	BotID        string
	GroupID      string
	Content      string
	Actor        string
	MaxItemBytes int // defaults to MaxMemoryItemBytes (500) if <= 0
}

type ReplaceScopedMemoryInput struct {
	MemoryID     string
	Scope        string
	BotID        string
	GroupID      string
	Content      string
	Actor        string
	MaxItemBytes int
}

func (s *SQLStore) SetBotMemoryQuota(maxItems, maxBytes int) {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	if maxItems <= 0 && maxBytes <= 0 {
		s.customBotQuota = nil
		return
	}
	s.customBotQuota = &MemoryQuota{MaxItems: maxItems, MaxBytes: maxBytes}
}

func (s *SQLStore) QuotaForScope(scope string) MemoryQuota {
	if scope == "" || scope == MemoryScopeBot {
		s.quotaMu.RLock()
		q := s.customBotQuota
		s.quotaMu.RUnlock()
		if q != nil {
			return *q
		}
	}
	return DefaultMemoryQuota(scope)
}

func nextJournalID(nowMs int64) string {
	seq := atomic.AddUint64(&journalSeqCounter, 1)
	return fmt.Sprintf("jnl_%013d_%06d_%s", nowMs, seq%1_000_000, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
}

// nextMemoryID is sortable like nextJournalID. Archival keeps the newest memories by
// `ORDER BY created_at_ms DESC, memory_id DESC`, so when two memories are saved in the same
// millisecond the ID must still reflect insertion order; a random ID would let the newer one
// be archived instead of the older one.
func nextMemoryID(nowMs int64) string {
	seq := atomic.AddUint64(&journalSeqCounter, 1)
	return fmt.Sprintf("mem_%013d_%06d_%s", nowMs, seq%1_000_000, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
}

func normalizeMemoryScope(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "own", MemoryScopeBot:
		return MemoryScopeBot, nil
	case MemoryScopeTeam:
		return MemoryScopeTeam, nil
	case MemoryScopeGroup:
		return MemoryScopeGroup, nil
	default:
		return "", fmt.Errorf("未知的记忆范围: %s", raw)
	}
}

func scopedMemoryWhere(caller tenant.Principal, scope, botID, groupID string) (string, []any) {
	switch scope {
	case MemoryScopeTeam:
		return `org_id = ? AND user_id = ? AND scope = 'team'`, []any{caller.OrgID, caller.UserID}
	case MemoryScopeGroup:
		return `org_id = ? AND user_id = ? AND scope = 'group' AND group_id = ?`, []any{caller.OrgID, caller.UserID, groupID}
	default:
		return `org_id = ? AND user_id = ? AND scope = 'bot' AND bot_id = ?`, []any{caller.OrgID, caller.UserID, botID}
	}
}

func marshalMemSnapshot(m *BotMemory) string {
	if m == nil {
		return ""
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func unmarshalMemSnapshot(raw string) *BotMemory {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var m BotMemory
	if json.Unmarshal([]byte(raw), &m) != nil {
		return nil
	}
	return &m
}

func (s *SQLStore) insertJournalTx(
	ctx context.Context,
	tx *sql.Tx,
	caller tenant.Principal,
	op, actor, undoneOf string,
	undone bool,
	before, after *BotMemory,
	nowMs int64,
) (MemoryJournal, error) {
	ref := after
	if ref == nil {
		ref = before
	}
	if ref == nil {
		return MemoryJournal{}, errors.New("empty journal snapshot")
	}
	jid := nextJournalID(nowMs)
	undoneInt := 0
	if undone {
		undoneInt = 1
	}
	_, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_memory_journal
			(journal_id, org_id, user_id, scope, bot_id, group_id, memory_id, op, actor, before_json, after_json, undone, undone_of, created_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		jid, caller.OrgID, caller.UserID, ref.Scope, ref.BotID, ref.GroupID, ref.MemoryID,
		op, actor, marshalMemSnapshot(before), marshalMemSnapshot(after), undoneInt, undoneOf, nowMs,
	)
	if err != nil {
		return MemoryJournal{}, err
	}
	return MemoryJournal{
		JournalID:   jid,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		Scope:       ref.Scope,
		BotID:       ref.BotID,
		GroupID:     ref.GroupID,
		MemoryID:    ref.MemoryID,
		Op:          op,
		Actor:       actor,
		Before:      before,
		After:       after,
		Undone:      undone,
		UndoneOf:    undoneOf,
		CreatedAtMs: nowMs,
	}, nil
}

// demoteOverflowTx scans `hot` memories in descending recency; any older items exceeding `quota.MaxItems`
// or `quota.MaxBytes` are demoted to `tier = 'cold'` (archived, never deleted!).
func (s *SQLStore) demoteOverflowTx(
	ctx context.Context,
	tx *sql.Tx,
	caller tenant.Principal,
	scope, botID, groupID string,
	quota MemoryQuota,
) (int, error) {
	where, args := scopedMemoryWhere(caller, scope, botID, groupID)
	rows, err := tx.QueryContext(
		ctx,
		s.rebind(`SELECT memory_id, content FROM bot_memories WHERE `+where+` AND tier = 'hot' ORDER BY created_at_ms DESC, memory_id DESC`),
		args...,
	)
	if err != nil {
		return 0, err
	}
	var toDemote []string
	items, totalBytes, full := 0, 0, false
	for rows.Next() {
		var id, content string
		if err := rows.Scan(&id, &content); err != nil {
			rows.Close()
			return 0, err
		}
		size := len(content)
		if !full && ((quota.MaxItems > 0 && items+1 > quota.MaxItems) || (quota.MaxBytes > 0 && items > 0 && totalBytes+size > quota.MaxBytes)) {
			full = true
		}
		if full {
			toDemote = append(toDemote, id)
			continue
		}
		items++
		totalBytes += size
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	nowMs := time.Now().UnixMilli()
	for _, id := range toDemote {
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE bot_memories SET tier = 'cold', updated_at_ms = ? WHERE memory_id = ?`),
			nowMs, id,
		); err != nil {
			return 0, err
		}
	}
	return len(toDemote), nil
}

const botMemorySelectCols = `memory_id, bot_id, scope, group_id, content, tier, actor, created_at_ms, updated_at_ms`

func scanBotMemoryRow(r rowScanner) (BotMemory, error) {
	var m BotMemory
	err := r.Scan(&m.MemoryID, &m.BotID, &m.Scope, &m.GroupID, &m.Content, &m.Tier, &m.Actor, &m.CreatedAtMs, &m.UpdatedAtMs)
	if m.Scope == "" {
		m.Scope = MemoryScopeBot
	}
	if m.Tier == "" {
		m.Tier = MemoryTierHot
	}
	return m, err
}

func (s *SQLStore) getScopedMemoryTx(
	ctx context.Context,
	tx *sql.Tx,
	caller tenant.Principal,
	memoryID, scope, botID, groupID string,
) (BotMemory, error) {
	where, args := scopedMemoryWhere(caller, scope, botID, groupID)
	fullArgs := append([]any{strings.TrimSpace(memoryID)}, args...)
	m, err := scanBotMemoryRow(tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT `+botMemorySelectCols+` FROM bot_memories WHERE memory_id = ? AND `+where),
		fullArgs...,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return BotMemory{}, ErrMemoryNotFound
	}
	return m, err
}

// SaveScopedMemory saves a memory into `bot` or `team` scope, intercepts secrets, deduplicates exact content,
// writes an undoable journal entry, and archives oldest `hot` memories to `cold` if quota is exceeded.
func (s *SQLStore) SaveScopedMemory(ctx context.Context, caller tenant.Principal, in SaveScopedMemoryInput) (BotMemory, int, bool, error) {
	scope, err := normalizeMemoryScope(in.Scope)
	if err != nil {
		return BotMemory{}, 0, false, err
	}
	if scope == MemoryScopeGroup && strings.TrimSpace(in.GroupID) == "" {
		return BotMemory{}, 0, false, ErrGroupMemoryUnavailable
	}
	botID := strings.TrimSpace(in.BotID)
	if scope == MemoryScopeBot {
		if _, err := s.GetBot(ctx, caller, botID); err != nil {
			return BotMemory{}, 0, false, err
		}
	} else {
		botID = ""
	}
	trimmed := strings.TrimSpace(in.Content)
	if trimmed == "" {
		return BotMemory{}, 0, false, errors.New("记忆内容不能为空")
	}
	maxBytes := in.MaxItemBytes
	if maxBytes <= 0 {
		maxBytes = MaxMemoryItemBytes
	}
	if len(trimmed) > maxBytes {
		return BotMemory{}, 0, false, fmt.Errorf("%w (got %d bytes)", ErrMemoryTooLong, len(trimmed))
	}
	if LooksLikeSecret(trimmed) {
		return BotMemory{}, 0, false, ErrMemorySecretBlocked
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = "user"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BotMemory{}, 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	where, args := scopedMemoryWhere(caller, scope, botID, in.GroupID)
	dupArgs := append(append([]any(nil), args...), trimmed)
	existing, derr := scanBotMemoryRow(tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT `+botMemorySelectCols+` FROM bot_memories WHERE `+where+` AND LOWER(TRIM(content)) = LOWER(?) LIMIT 1`),
		dupArgs...,
	))
	if derr == nil {
		return existing, 0, true, nil
	}
	if !errors.Is(derr, sql.ErrNoRows) {
		return BotMemory{}, 0, false, derr
	}

	nowMs := time.Now().UnixMilli()
	mem := BotMemory{
		MemoryID:    nextMemoryID(nowMs),
		BotID:       botID,
		Scope:       scope,
		GroupID:     strings.TrimSpace(in.GroupID),
		Content:     trimmed,
		Tier:        MemoryTierHot,
		Actor:       actor,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}
	_, err = tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_memories
			(memory_id, bot_id, org_id, user_id, scope, group_id, content, tier, actor, created_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		mem.MemoryID, mem.BotID, caller.OrgID, caller.UserID, mem.Scope, mem.GroupID,
		mem.Content, mem.Tier, mem.Actor, mem.CreatedAtMs, mem.UpdatedAtMs,
	)
	if err != nil {
		return BotMemory{}, 0, false, err
	}
	if _, err := s.insertJournalTx(ctx, tx, caller, MemoryOpAdd, actor, "", false, nil, &mem, nowMs); err != nil {
		return BotMemory{}, 0, false, err
	}
	demoted, err := s.demoteOverflowTx(ctx, tx, caller, scope, botID, mem.GroupID, s.QuotaForScope(scope))
	if err != nil {
		return BotMemory{}, 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return BotMemory{}, 0, false, err
	}
	return mem, demoted, false, nil
}

// ReplaceScopedMemory rewrites an existing memory in place (`replace_id` / UI edit), logs a `replace` journal entry,
// and applies quota archival if the expanded byte size overflows hot capacity.
func (s *SQLStore) ReplaceScopedMemory(ctx context.Context, caller tenant.Principal, in ReplaceScopedMemoryInput) (BotMemory, int, error) {
	scope, err := normalizeMemoryScope(in.Scope)
	if err != nil {
		return BotMemory{}, 0, err
	}
	if scope == MemoryScopeGroup && strings.TrimSpace(in.GroupID) == "" {
		return BotMemory{}, 0, ErrGroupMemoryUnavailable
	}
	botID := strings.TrimSpace(in.BotID)
	if scope == MemoryScopeBot {
		if _, err := s.GetBot(ctx, caller, botID); err != nil {
			return BotMemory{}, 0, err
		}
	} else {
		botID = ""
	}
	trimmed := strings.TrimSpace(in.Content)
	if trimmed == "" {
		return BotMemory{}, 0, errors.New("记忆内容不能为空")
	}
	maxBytes := in.MaxItemBytes
	if maxBytes <= 0 {
		maxBytes = MaxMemoryItemBytes
	}
	if len(trimmed) > maxBytes {
		return BotMemory{}, 0, fmt.Errorf("%w (got %d bytes)", ErrMemoryTooLong, len(trimmed))
	}
	if LooksLikeSecret(trimmed) {
		return BotMemory{}, 0, ErrMemorySecretBlocked
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = "user"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BotMemory{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	before, err := s.getScopedMemoryTx(ctx, tx, caller, in.MemoryID, scope, botID, in.GroupID)
	if err != nil {
		return BotMemory{}, 0, err
	}
	nowMs := time.Now().UnixMilli()
	after := before
	after.Content = trimmed
	after.Actor = actor
	after.UpdatedAtMs = nowMs

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_memories SET content = ?, actor = ?, updated_at_ms = ? WHERE memory_id = ?`),
		after.Content, after.Actor, after.UpdatedAtMs, after.MemoryID,
	); err != nil {
		return BotMemory{}, 0, err
	}
	if _, err := s.insertJournalTx(ctx, tx, caller, MemoryOpReplace, actor, "", false, &before, &after, nowMs); err != nil {
		return BotMemory{}, 0, err
	}
	demoted, err := s.demoteOverflowTx(ctx, tx, caller, scope, botID, before.GroupID, s.QuotaForScope(scope))
	if err != nil {
		return BotMemory{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return BotMemory{}, 0, err
	}
	return after, demoted, nil
}

// RemoveScopedMemory removes an active or archived memory and writes an undoable `remove` journal record.
func (s *SQLStore) RemoveScopedMemory(ctx context.Context, caller tenant.Principal, scope, botID, groupID, memoryID, actor string) error {
	cleanScope, err := normalizeMemoryScope(scope)
	if err != nil {
		return err
	}
	if cleanScope == MemoryScopeGroup && strings.TrimSpace(groupID) == "" {
		return ErrGroupMemoryUnavailable
	}
	cleanBotID := strings.TrimSpace(botID)
	if cleanScope == MemoryScopeBot {
		if _, err := s.GetBot(ctx, caller, cleanBotID); err != nil {
			return err
		}
	} else {
		cleanBotID = ""
	}
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	before, err := s.getScopedMemoryTx(ctx, tx, caller, memoryID, cleanScope, cleanBotID, groupID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`DELETE FROM bot_memories WHERE memory_id = ?`),
		before.MemoryID,
	); err != nil {
		return err
	}
	nowMs := time.Now().UnixMilli()
	if _, err := s.insertJournalTx(ctx, tx, caller, MemoryOpRemove, actor, "", false, &before, nil, nowMs); err != nil {
		return err
	}
	return tx.Commit()
}

// ListScopedMemories lists memories in `scope` (`tier == ""` returns both hot and cold; `limit <= 0` means no limit).
func (s *SQLStore) ListScopedMemories(ctx context.Context, caller tenant.Principal, scope, botID, groupID, tier string, limit int) ([]BotMemory, error) {
	cleanScope, err := normalizeMemoryScope(scope)
	if err != nil {
		return nil, err
	}
	cleanBotID := strings.TrimSpace(botID)
	if cleanScope == MemoryScopeBot {
		if _, err := s.GetBot(ctx, caller, cleanBotID); err != nil {
			return nil, err
		}
	} else {
		cleanBotID = ""
	}
	where, args := scopedMemoryWhere(caller, cleanScope, cleanBotID, groupID)
	q := `SELECT ` + botMemorySelectCols + ` FROM bot_memories WHERE ` + where
	if strings.TrimSpace(tier) != "" {
		q += ` AND tier = ?`
		args = append(args, strings.TrimSpace(tier))
	}
	q += ` ORDER BY created_at_ms DESC, memory_id DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BotMemory{}
	for rows.Next() {
		m, serr := scanBotMemoryRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLStore) CountScopedMemories(ctx context.Context, caller tenant.Principal, scope, botID, groupID, tier string) (int, error) {
	cleanScope, err := normalizeMemoryScope(scope)
	if err != nil {
		return 0, err
	}
	cleanBotID := strings.TrimSpace(botID)
	if cleanScope != MemoryScopeBot {
		cleanBotID = ""
	}
	where, args := scopedMemoryWhere(caller, cleanScope, cleanBotID, groupID)
	q := `SELECT COUNT(1) FROM bot_memories WHERE ` + where
	if strings.TrimSpace(tier) != "" {
		q += ` AND tier = ?`
		args = append(args, strings.TrimSpace(tier))
	}
	var count int
	err = s.db.QueryRowContext(ctx, s.rebind(q), args...).Scan(&count)
	return count, err
}

func (s *SQLStore) InjectedScopedMemories(ctx context.Context, caller tenant.Principal, scope, botID, groupID string) ([]BotMemory, int, error) {
	hot, err := s.ListScopedMemories(ctx, caller, scope, botID, groupID, MemoryTierHot, 0)
	if err != nil {
		return nil, 0, err
	}
	archived, err := s.CountScopedMemories(ctx, caller, scope, botID, groupID, MemoryTierCold)
	if err != nil {
		return nil, 0, err
	}
	return hot, archived, nil
}

func scanJournalRow(r rowScanner) (MemoryJournal, error) {
	var j MemoryJournal
	var beforeJSON, afterJSON string
	var undoneInt int
	err := r.Scan(
		&j.JournalID, &j.OrgID, &j.UserID, &j.Scope, &j.BotID, &j.GroupID,
		&j.MemoryID, &j.Op, &j.Actor, &beforeJSON, &afterJSON,
		&undoneInt, &j.UndoneOf, &j.CreatedAtMs,
	)
	if err != nil {
		return MemoryJournal{}, err
	}
	j.Before = unmarshalMemSnapshot(beforeJSON)
	j.After = unmarshalMemSnapshot(afterJSON)
	j.Undone = undoneInt != 0
	return j, nil
}

const memoryJournalSelectCols = `journal_id, org_id, user_id, scope, bot_id, group_id, memory_id, op, actor, before_json, after_json, undone, undone_of, created_at_ms`

func (s *SQLStore) ListMemoryJournal(ctx context.Context, caller tenant.Principal, scope, botID, groupID string, limit int) ([]MemoryJournal, error) {
	cleanScope, err := normalizeMemoryScope(scope)
	if err != nil {
		return nil, err
	}
	cleanBotID := strings.TrimSpace(botID)
	if cleanScope == MemoryScopeBot {
		if _, err := s.GetBot(ctx, caller, cleanBotID); err != nil {
			return nil, err
		}
	} else {
		cleanBotID = ""
	}
	if limit <= 0 || limit > 200 {
		limit = 40
	}
	where, args := scopedMemoryWhere(caller, cleanScope, cleanBotID, groupID)
	args = append(args, limit)
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT `+memoryJournalSelectCols+` FROM bot_memory_journal WHERE `+where+` ORDER BY created_at_ms DESC, journal_id DESC LIMIT ?`),
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MemoryJournal{}
	for rows.Next() {
		j, serr := scanJournalRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// UndoMemoryJournal reverts an `add`, `replace`, or `remove` journal record, marks it `undone = true`,
// AND appends an explicit `op = "undo"` record to the journal (`VBOT-2`: "撤销后内容恢复，撤销操作本身也有记录").
func (s *SQLStore) UndoMemoryJournal(ctx context.Context, caller tenant.Principal, journalID, actor string) (MemoryJournal, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MemoryJournal{}, err
	}
	defer func() { _ = tx.Rollback() }()

	j, err := scanJournalRow(tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT `+memoryJournalSelectCols+` FROM bot_memory_journal WHERE journal_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(journalID), caller.OrgID, caller.UserID,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return MemoryJournal{}, ErrMemoryNotFound
	}
	if err != nil {
		return MemoryJournal{}, err
	}
	if j.Op == MemoryOpUndo {
		return MemoryJournal{}, ErrMemoryUndoNotUndoable
	}
	if j.Undone {
		return MemoryJournal{}, ErrMemoryAlreadyUndone
	}

	nowMs := time.Now().UnixMilli()
	switch j.Op {
	case MemoryOpAdd:
		_, err = tx.ExecContext(
			ctx,
			s.rebind(`DELETE FROM bot_memories WHERE memory_id = ? AND org_id = ? AND user_id = ?`),
			j.MemoryID, caller.OrgID, caller.UserID,
		)
	case MemoryOpRemove:
		if j.Before == nil {
			return MemoryJournal{}, ErrMemoryNotFound
		}
		b := *j.Before
		if b.Scope == "" {
			b.Scope = j.Scope
		}
		if b.Tier == "" {
			b.Tier = MemoryTierHot
		}
		_, err = tx.ExecContext(
			ctx,
			s.rebind(`INSERT INTO bot_memories
				(memory_id, bot_id, org_id, user_id, scope, group_id, content, tier, actor, created_at_ms, updated_at_ms)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (memory_id) DO UPDATE SET
					content = EXCLUDED.content,
					tier = EXCLUDED.tier,
					actor = EXCLUDED.actor,
					updated_at_ms = EXCLUDED.updated_at_ms`),
			b.MemoryID, b.BotID, caller.OrgID, caller.UserID, b.Scope, b.GroupID,
			b.Content, b.Tier, b.Actor, b.CreatedAtMs, nowMs,
		)
		if err == nil {
			_, err = s.demoteOverflowTx(ctx, tx, caller, b.Scope, b.BotID, b.GroupID, s.QuotaForScope(b.Scope))
		}
	case MemoryOpReplace:
		if j.Before == nil {
			return MemoryJournal{}, ErrMemoryNotFound
		}
		b := *j.Before
		_, err = tx.ExecContext(
			ctx,
			s.rebind(`UPDATE bot_memories SET content = ?, actor = ?, tier = ?, updated_at_ms = ?
				WHERE memory_id = ? AND org_id = ? AND user_id = ?`),
			b.Content, b.Actor, b.Tier, nowMs, j.MemoryID, caller.OrgID, caller.UserID,
		)
		if err == nil {
			_, err = s.demoteOverflowTx(ctx, tx, caller, j.Scope, j.BotID, j.GroupID, s.QuotaForScope(j.Scope))
		}
	default:
		return MemoryJournal{}, fmt.Errorf("unsupported journal op: %s", j.Op)
	}
	if err != nil {
		return MemoryJournal{}, err
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_memory_journal SET undone = 1 WHERE journal_id = ?`),
		j.JournalID,
	); err != nil {
		return MemoryJournal{}, err
	}

	undoRec, err := s.insertJournalTx(ctx, tx, caller, MemoryOpUndo, actor, j.JournalID, true, j.After, j.Before, nowMs)
	if err != nil {
		return MemoryJournal{}, err
	}
	if err := tx.Commit(); err != nil {
		return MemoryJournal{}, err
	}
	return undoRec, nil
}

func (s *SQLStore) GetMemoryReviewCursor(ctx context.Context, targetKey string) (int64, string, error) {
	var val int64
	var lastID string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT cursor_val, last_entry_id FROM bot_memory_review_cursors WHERE target_key = ?`),
		targetKey,
	).Scan(&val, &lastID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return val, lastID, err
}

func (s *SQLStore) SetMemoryReviewCursor(ctx context.Context, targetKey string, val int64, lastEntryID string) error {
	nowMs := time.Now().UnixMilli()
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_memory_review_cursors (target_key, cursor_val, last_entry_id, updated_at_ms)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (target_key) DO UPDATE SET
				cursor_val = CASE WHEN EXCLUDED.cursor_val >= bot_memory_review_cursors.cursor_val THEN EXCLUDED.cursor_val ELSE bot_memory_review_cursors.cursor_val END,
				last_entry_id = CASE WHEN EXCLUDED.last_entry_id <> '' THEN EXCLUDED.last_entry_id ELSE bot_memory_review_cursors.last_entry_id END,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		targetKey, val, strings.TrimSpace(lastEntryID), nowMs,
	)
	return err
}
