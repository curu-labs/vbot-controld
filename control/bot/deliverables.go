package bot

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrDeliverableInvalid = errors.New("invalid deliverable path or reference")

type Deliverable struct {
	DeliverableID string `json:"deliverable_id"`
	BotID         string `json:"bot_id"`
	SessionID     string `json:"session_id"`
	Kind          string `json:"kind" enum:"file,pr,link"` // "file" | "pr" | "link"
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

// NormalizeDeliverPath normalizes `rawPath` strictly inside `wsRoot` (rejecting `..` escape and `wsRoot` itself).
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
