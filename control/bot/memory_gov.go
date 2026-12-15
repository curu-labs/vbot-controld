package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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

func scopedMemoryQuery(db *gorm.DB, caller tenant.Principal, scope, botID, groupID string) *gorm.DB {
	switch scope {
	case MemoryScopeTeam:
		return db.Where("org_id = ? AND user_id = ? AND scope = 'team'", caller.OrgID, caller.UserID)
	case MemoryScopeGroup:
		return db.Where("org_id = ? AND user_id = ? AND scope = 'group' AND group_id = ?", caller.OrgID, caller.UserID, groupID)
	default:
		return db.Where("org_id = ? AND user_id = ? AND scope = 'bot' AND bot_id = ?", caller.OrgID, caller.UserID, botID)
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

func fromDBBotMemory(r controldb.BotMemoryRecord) BotMemory {
	scope := r.Scope
	if scope == "" {
		scope = MemoryScopeBot
	}
	tier := r.Tier
	if tier == "" {
		tier = MemoryTierHot
	}
	return BotMemory{
		MemoryID:    r.MemoryID,
		BotID:       r.BotID,
		Scope:       scope,
		GroupID:     r.GroupID,
		Content:     r.Content,
		Tier:        tier,
		Actor:       r.Actor,
		CreatedAtMs: r.CreatedAtMs,
		UpdatedAtMs: r.UpdatedAtMs,
	}
}

func fromDBMemoryJournal(r controldb.BotMemoryJournalRecord) MemoryJournal {
	return MemoryJournal{
		JournalID:   r.JournalID,
		OrgID:       r.OrgID,
		UserID:      r.UserID,
		Scope:       r.Scope,
		BotID:       r.BotID,
		GroupID:     r.GroupID,
		MemoryID:    r.MemoryID,
		Op:          r.Op,
		Actor:       r.Actor,
		Before:      unmarshalMemSnapshot(r.BeforeJSON),
		After:       unmarshalMemSnapshot(r.AfterJSON),
		Undone:      r.Undone != 0,
		UndoneOf:    r.UndoneOf,
		CreatedAtMs: r.CreatedAtMs,
	}
}

func (s *SQLStore) insertJournalTx(
	tx *gorm.DB,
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
	rec := controldb.BotMemoryJournalRecord{
		JournalID:   jid,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		Scope:       ref.Scope,
		BotID:       ref.BotID,
		GroupID:     ref.GroupID,
		MemoryID:    ref.MemoryID,
		Op:          op,
		Actor:       actor,
		BeforeJSON:  marshalMemSnapshot(before),
		AfterJSON:   marshalMemSnapshot(after),
		Undone:      undoneInt,
		UndoneOf:    undoneOf,
		CreatedAtMs: nowMs,
	}
	if err := tx.Create(&rec).Error; err != nil {
		return MemoryJournal{}, err
	}
	return fromDBMemoryJournal(rec), nil
}

// demoteOverflowTx scans `hot` memories in descending recency; any older items exceeding `quota.MaxItems`
// or `quota.MaxBytes` are demoted to `tier = 'cold'` (archived, never deleted!).
func (s *SQLStore) demoteOverflowTx(
	tx *gorm.DB,
	caller tenant.Principal,
	scope, botID, groupID string,
	quota MemoryQuota,
) (int, error) {
	var rows []controldb.BotMemoryRecord
	err := scopedMemoryQuery(tx.Model(&controldb.BotMemoryRecord{}), caller, scope, botID, groupID).
		Select("memory_id, content").
		Where("tier = 'hot'").
		Order("created_at_ms DESC, memory_id DESC").
		Find(&rows).Error
	if err != nil {
		return 0, err
	}
	var toDemote []string
	items, totalBytes, full := 0, 0, false
	for _, r := range rows {
		size := len(r.Content)
		if !full && ((quota.MaxItems > 0 && items+1 > quota.MaxItems) || (quota.MaxBytes > 0 && items > 0 && totalBytes+size > quota.MaxBytes)) {
			full = true
		}
		if full {
			toDemote = append(toDemote, r.MemoryID)
			continue
		}
		items++
		totalBytes += size
	}
	if len(toDemote) == 0 {
		return 0, nil
	}
	nowMs := time.Now().UnixMilli()
	if err := tx.Model(&controldb.BotMemoryRecord{}).
		Where("memory_id IN ?", toDemote).
		Updates(map[string]any{"tier": MemoryTierCold, "updated_at_ms": nowMs}).Error; err != nil {
		return 0, err
	}
	return len(toDemote), nil
}

func (s *SQLStore) getScopedMemoryTx(
	tx *gorm.DB,
	caller tenant.Principal,
	memoryID, scope, botID, groupID string,
) (BotMemory, error) {
	var rec controldb.BotMemoryRecord
	err := scopedMemoryQuery(tx, caller, scope, botID, groupID).
		Where("memory_id = ?", strings.TrimSpace(memoryID)).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return BotMemory{}, ErrMemoryNotFound
	}
	if err != nil {
		return BotMemory{}, err
	}
	return fromDBBotMemory(rec), nil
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

	var outMem BotMemory
	var demoted int
	var dup bool
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existingRec controldb.BotMemoryRecord
		derr := scopedMemoryQuery(tx, caller, scope, botID, in.GroupID).
			Where("LOWER(TRIM(content)) = LOWER(?)", trimmed).
			First(&existingRec).Error
		if derr == nil {
			outMem = fromDBBotMemory(existingRec)
			dup = true
			return nil
		}
		if !errors.Is(derr, gorm.ErrRecordNotFound) {
			return derr
		}

		nowMs := time.Now().UnixMilli()
		rec := controldb.BotMemoryRecord{
			MemoryID:    nextMemoryID(nowMs),
			BotID:       botID,
			OrgID:       caller.OrgID,
			UserID:      caller.UserID,
			Scope:       scope,
			GroupID:     strings.TrimSpace(in.GroupID),
			Content:     trimmed,
			Tier:        MemoryTierHot,
			Actor:       actor,
			CreatedAtMs: nowMs,
			UpdatedAtMs: nowMs,
		}
		if err := tx.Create(&rec).Error; err != nil {
			return err
		}
		outMem = fromDBBotMemory(rec)
		if _, err := s.insertJournalTx(tx, caller, MemoryOpAdd, actor, "", false, nil, &outMem, nowMs); err != nil {
			return err
		}
		var qerr error
		demoted, qerr = s.demoteOverflowTx(tx, caller, scope, botID, rec.GroupID, s.QuotaForScope(scope))
		return qerr
	})
	if err != nil {
		return BotMemory{}, 0, false, err
	}
	return outMem, demoted, dup, nil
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

	var after BotMemory
	var demoted int
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		before, err := s.getScopedMemoryTx(tx, caller, in.MemoryID, scope, botID, in.GroupID)
		if err != nil {
			return err
		}
		nowMs := time.Now().UnixMilli()
		after = before
		after.Content = trimmed
		after.Actor = actor
		after.UpdatedAtMs = nowMs

		if err := tx.Model(&controldb.BotMemoryRecord{}).
			Where("memory_id = ?", after.MemoryID).
			Updates(map[string]any{
				"content":       after.Content,
				"actor":         after.Actor,
				"updated_at_ms": after.UpdatedAtMs,
			}).Error; err != nil {
			return err
		}
		if _, err := s.insertJournalTx(tx, caller, MemoryOpReplace, actor, "", false, &before, &after, nowMs); err != nil {
			return err
		}
		var qerr error
		demoted, qerr = s.demoteOverflowTx(tx, caller, scope, botID, before.GroupID, s.QuotaForScope(scope))
		return qerr
	})
	if err != nil {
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

	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		before, err := s.getScopedMemoryTx(tx, caller, memoryID, cleanScope, cleanBotID, groupID)
		if err != nil {
			return err
		}
		if err := tx.Where("memory_id = ?", before.MemoryID).Delete(&controldb.BotMemoryRecord{}).Error; err != nil {
			return err
		}
		nowMs := time.Now().UnixMilli()
		_, err = s.insertJournalTx(tx, caller, MemoryOpRemove, actor, "", false, &before, nil, nowMs)
		return err
	})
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
	q := scopedMemoryQuery(s.gdb.WithContext(ctx).Model(&controldb.BotMemoryRecord{}), caller, cleanScope, cleanBotID, groupID)
	if strings.TrimSpace(tier) != "" {
		q = q.Where("tier = ?", strings.TrimSpace(tier))
	}
	q = q.Order("created_at_ms DESC, memory_id DESC")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var rows []controldb.BotMemoryRecord
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]BotMemory, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBBotMemory(r))
	}
	return out, nil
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
	q := scopedMemoryQuery(s.gdb.WithContext(ctx).Model(&controldb.BotMemoryRecord{}), caller, cleanScope, cleanBotID, groupID)
	if strings.TrimSpace(tier) != "" {
		q = q.Where("tier = ?", strings.TrimSpace(tier))
	}
	var count int64
	err = q.Count(&count).Error
	return int(count), err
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
	var rows []controldb.BotMemoryJournalRecord
	err = scopedMemoryQuery(s.gdb.WithContext(ctx).Model(&controldb.BotMemoryJournalRecord{}), caller, cleanScope, cleanBotID, groupID).
		Order("created_at_ms DESC, journal_id DESC").
		Limit(limit).
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]MemoryJournal, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromDBMemoryJournal(r))
	}
	return out, nil
}

// UndoMemoryJournal reverts an `add`, `replace`, or `remove` journal record, marks it `undone = true`,
// AND appends an explicit `op = "undo"` record to the journal (`VBOT-2`: "撤销后内容恢复，撤销操作本身也有记录").
func (s *SQLStore) UndoMemoryJournal(ctx context.Context, caller tenant.Principal, journalID, actor string) (MemoryJournal, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}
	var undoRec MemoryJournal
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var jRec controldb.BotMemoryJournalRecord
		err := tx.Where("journal_id = ? AND org_id = ? AND user_id = ?", strings.TrimSpace(journalID), caller.OrgID, caller.UserID).
			First(&jRec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrMemoryNotFound
		}
		if err != nil {
			return err
		}
		j := fromDBMemoryJournal(jRec)
		if j.Op == MemoryOpUndo {
			return ErrMemoryUndoNotUndoable
		}
		if j.Undone {
			return ErrMemoryAlreadyUndone
		}

		nowMs := time.Now().UnixMilli()
		switch j.Op {
		case MemoryOpAdd:
			err = tx.Where("memory_id = ? AND org_id = ? AND user_id = ?", j.MemoryID, caller.OrgID, caller.UserID).
				Delete(&controldb.BotMemoryRecord{}).Error
		case MemoryOpRemove:
			if j.Before == nil {
				return ErrMemoryNotFound
			}
			b := *j.Before
			if b.Scope == "" {
				b.Scope = j.Scope
			}
			if b.Tier == "" {
				b.Tier = MemoryTierHot
			}
			memRec := controldb.BotMemoryRecord{
				MemoryID:    b.MemoryID,
				BotID:       b.BotID,
				OrgID:       caller.OrgID,
				UserID:      caller.UserID,
				Scope:       b.Scope,
				GroupID:     b.GroupID,
				Content:     b.Content,
				Tier:        b.Tier,
				Actor:       b.Actor,
				CreatedAtMs: b.CreatedAtMs,
				UpdatedAtMs: nowMs,
			}
			err = tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "memory_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"content", "tier", "actor", "updated_at_ms"}),
			}).Create(&memRec).Error
			if err == nil {
				_, err = s.demoteOverflowTx(tx, caller, b.Scope, b.BotID, b.GroupID, s.QuotaForScope(b.Scope))
			}
		case MemoryOpReplace:
			if j.Before == nil {
				return ErrMemoryNotFound
			}
			b := *j.Before
			err = tx.Model(&controldb.BotMemoryRecord{}).
				Where("memory_id = ? AND org_id = ? AND user_id = ?", j.MemoryID, caller.OrgID, caller.UserID).
				Updates(map[string]any{
					"content":       b.Content,
					"actor":         b.Actor,
					"tier":          b.Tier,
					"updated_at_ms": nowMs,
				}).Error
			if err == nil {
				_, err = s.demoteOverflowTx(tx, caller, j.Scope, j.BotID, j.GroupID, s.QuotaForScope(j.Scope))
			}
		default:
			return fmt.Errorf("unsupported journal op: %s", j.Op)
		}
		if err != nil {
			return err
		}

		if err := tx.Model(&controldb.BotMemoryJournalRecord{}).
			Where("journal_id = ?", j.JournalID).
			Update("undone", 1).Error; err != nil {
			return err
		}

		undoRec, err = s.insertJournalTx(tx, caller, MemoryOpUndo, actor, j.JournalID, true, j.After, j.Before, nowMs)
		return err
	})
	if err != nil {
		return MemoryJournal{}, err
	}
	return undoRec, nil
}

func (s *SQLStore) GetMemoryReviewCursor(ctx context.Context, targetKey string) (int64, string, error) {
	var rec controldb.BotMemoryReviewCursorRecord
	err := s.gdb.WithContext(ctx).
		Select("cursor_val, last_entry_id").
		Where("target_key = ?", targetKey).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return rec.CursorVal, rec.LastEntryID, nil
}

func (s *SQLStore) SetMemoryReviewCursor(ctx context.Context, targetKey string, val int64, lastEntryID string) error {
	rec := controldb.BotMemoryReviewCursorRecord{
		TargetKey:   targetKey,
		CursorVal:   val,
		LastEntryID: strings.TrimSpace(lastEntryID),
		UpdatedAtMs: time.Now().UnixMilli(),
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "target_key"}},
			DoUpdates: clause.Assignments(map[string]any{
				"cursor_val":    gorm.Expr("CASE WHEN excluded.cursor_val >= bot_memory_review_cursors.cursor_val THEN excluded.cursor_val ELSE bot_memory_review_cursors.cursor_val END"),
				"last_entry_id": gorm.Expr("CASE WHEN excluded.last_entry_id <> '' THEN excluded.last_entry_id ELSE bot_memory_review_cursors.last_entry_id END"),
				"updated_at_ms": gorm.Expr("excluded.updated_at_ms"),
			}),
		}).
		Create(&rec).Error
}
