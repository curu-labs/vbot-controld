package bot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var journalSeqCounter uint64

type MemoryJournal struct {
	JournalID   string     `json:"journal_id"`
	UserID      string     `json:"-"`
	Scope       string     `json:"scope" enum:"bot,group,team"`
	BotID       string     `json:"bot_id,omitempty"`
	GroupID     string     `json:"group_id,omitempty"`
	MemoryID    string     `json:"memory_id"`
	Op          string     `json:"op" enum:"add,replace,remove,undo"` // add | replace | remove | undo
	Actor       string     `json:"actor"`                             // user | bot:<name> | auto-tidy
	Before      *BotMemory `json:"before,omitempty"`
	After       *BotMemory `json:"after,omitempty"`
	Undone      bool       `json:"undone"`
	UndoneOf    string     `json:"undone_of,omitempty"`
	CreatedAtMs int64      `json:"created_at_ms"`
}

func nextJournalID(nowMs int64) string {
	seq := atomic.AddUint64(&journalSeqCounter, 1)
	return fmt.Sprintf("jnl_%013d_%06d_%s", nowMs, seq%1_000_000, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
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

func fromDBMemoryJournal(r controldb.BotMemoryJournalRecord) MemoryJournal {
	return MemoryJournal{
		JournalID:   r.JournalID,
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
	caller auth.Principal,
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

func (s *SQLStore) ListMemoryJournal(ctx context.Context, caller auth.Principal, scope, botID, groupID string, limit int) ([]MemoryJournal, error) {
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
func (s *SQLStore) UndoMemoryJournal(ctx context.Context, caller auth.Principal, journalID, actor string) (MemoryJournal, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "user"
	}
	var undoRec MemoryJournal
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var jRec controldb.BotMemoryJournalRecord
		err := tx.Where("journal_id = ? AND user_id = ?", strings.TrimSpace(journalID), caller.UserID).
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
			err = tx.Where("memory_id = ? AND user_id = ?", j.MemoryID, caller.UserID).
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
				Where("memory_id = ? AND user_id = ?", j.MemoryID, caller.UserID).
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
