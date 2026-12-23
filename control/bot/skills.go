package bot

// Cloud Skills knowledge base & runtime helpers (`0003-skill` parity from `bot-lite`):
// - Public seeded onboarding/meta skills (`scope = 'public'`) + per-user custom skills (`scope = 'user'`)
// - Strict `^[a-z0-9]+(-[a-z0-9]+)*$` naming, 64-char name, 1KB description, 32KB body caps
// - Single-step optimistic undo (`UndoUserSkill` guarded by `expect_sha256`)
// - Per-Bot skill usage tracking (`bot_skill_uses`) for `BotSpec` export bundling & `getting_started`
// - Bounded 30-item / 4KB skill index injected into Bot system prompts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	SkillScopePublic = "public"
	SkillScopeUser   = "user"

	MaxSkillNameBytes  = 64
	MaxSkillDescBytes  = 1024
	MaxSkillBodyBytes  = 32 * 1024
	MaxSkillIndexItems = 30
	MaxSkillIndexBytes = 4000
)

var (
	ErrSkillNotFound    = errors.New("skill not found")
	ErrSkillConflict    = errors.New("skill version conflict or read-only public skill")
	ErrSkillInvalid     = errors.New("invalid skill definition")
	validSkillNameRegex = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

type Skill struct {
	SkillID     string `json:"skill_id"`
	Scope       string `json:"scope"` // "public" | "user"
	OrgID       string `json:"org_id"`
	UserID      string `json:"user_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Body        string `json:"body,omitempty"`
	SHA256      string `json:"sha256"`
	CanUndo     bool   `json:"can_undo"`
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source"`
	UsedByBot   bool   `json:"used_by_bot,omitempty"`
	UsedByCount int    `json:"used_by_count,omitempty"`
	CreatedAtMs int64  `json:"created_at_ms"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

type SaveSkillInput struct {
	SkillID     string `json:"skill_id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Body        string `json:"body"`
	Text        string `json:"text,omitempty"` // optional full SKILL.md (`---` YAML frontmatter + body)
	Enabled     *bool  `json:"enabled,omitempty"`
	Source      string `json:"source,omitempty"`
}

func fromDBSkill(r controldb.BotSkillRecord) Skill {
	return Skill{
		SkillID:     r.SkillID,
		Scope:       r.Scope,
		OrgID:       r.OrgID,
		UserID:      r.UserID,
		Name:        r.Name,
		Description: r.Description,
		Body:        r.Body,
		SHA256:      r.SHA256,
		CanUndo:     r.Scope == SkillScopeUser && r.PrevBody != "",
		Enabled:     r.Enabled != 0,
		Source:      r.Source,
		CreatedAtMs: r.CreatedAtMs,
		UpdatedAtMs: r.UpdatedAtMs,
	}
}

func ValidateSkill(name, desc, body string) (string, string, string, error) {
	n := strings.TrimSpace(name)
	d := strings.Join(strings.Fields(strings.TrimSpace(desc)), " ")
	b := strings.TrimSpace(body)
	if n == "" || len(n) > MaxSkillNameBytes || !validSkillNameRegex.MatchString(n) {
		return "", "", "", fmt.Errorf("%w: 技能名称只能使用小写字母、数字和连字符（1..%d 字符）", ErrSkillInvalid, MaxSkillNameBytes)
	}
	if d == "" || len(d) > MaxSkillDescBytes {
		return "", "", "", fmt.Errorf("%w: 技能描述不能为空且不超过 %d 字节", ErrSkillInvalid, MaxSkillDescBytes)
	}
	if b == "" || len(b) > MaxSkillBodyBytes {
		return "", "", "", fmt.Errorf("%w: 技能正文不能为空且不超过 32KB", ErrSkillInvalid)
	}
	return n, d, b, nil
}

func SkillSHA256(name, desc, body string) string {
	sum := sha256.Sum256([]byte(name + "\n" + desc + "\n" + body))
	return hex.EncodeToString(sum[:])
}

func RenderSkillMarkdown(name, desc, body string) string {
	return "---\nname: " + name + "\ndescription: " + desc + "\n---\n\n" + body + "\n"
}

func ParseSkillMarkdown(text string) (string, string, string, error) {
	t := strings.ReplaceAll(text, "\r\n", "\n")
	t = strings.TrimPrefix(t, "\ufeff")
	t = strings.TrimLeft(t, "\n")
	if !strings.HasPrefix(t, "---\n") {
		return "", "", "", fmt.Errorf("%w: 缺少 --- 围成的 YAML 头部", ErrSkillInvalid)
	}
	rest := t[4:]
	end := strings.Index("\n"+rest, "\n---")
	if end < 0 {
		return "", "", "", fmt.Errorf("%w: 头部未以 --- 结束", ErrSkillInvalid)
	}
	if end == 0 {
		return "", "", "", fmt.Errorf("%w: 头部是空的", ErrSkillInvalid)
	}
	head := ("\n" + rest)[1:end]
	after := ("\n" + rest)[end+4:]
	if i := strings.Index(after, "\n"); i >= 0 {
		after = after[i+1:]
	} else {
		after = ""
	}
	var name, desc string
	for _, ln := range strings.Split(head, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "name":
			name = v
		case "description":
			desc = v
		}
	}
	return ValidateSkill(name, desc, after)
}

// SyncPublicSkillsFromDir loads declarative `skills/*.md` definitions (from `vbot-hub/skills`) into `bot_skills`.
// Following `bot-lite` (`SeedPublicSkills` & `skills.LoadSeeds`):
// - Missing directory is a no-op; malformed individual `.md` files are logged and skipped without blocking startup.
// - Updates `description`/`body`/`sha256` when `source` is `hub:*` or `seed:*` and content changed, preserving admin `enabled` toggle.
// - Never overwrites public skills edited or created online by admins (`source = 'admin'`).
func (s *SQLStore) SyncPublicSkillsFromDir(ctx context.Context, dir string) (int, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	nowMs := time.Now().UnixMilli()
	synced := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".md") || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		rawBytes, rerr := os.ReadFile(filepath.Join(cleanDir, ent.Name()))
		if rerr != nil {
			slog.WarnContext(ctx, "hub skill read error", "file", ent.Name(), "error", rerr)
			continue
		}
		name, desc, body, perr := ParseSkillMarkdown(string(rawBytes))
		if perr != nil {
			slog.WarnContext(ctx, "skipping invalid hub skill", "file", ent.Name(), "error", perr)
			continue
		}
		sum := SkillSHA256(name, desc, body)
		src := "hub:" + strings.TrimSuffix(ent.Name(), ".md")
		id := "sk_pub_" + name

		var cur controldb.BotSkillRecord
		qerr := s.gdb.WithContext(ctx).
			Select("skill_id, source, sha256").
			Where("scope = ? AND name = ?", SkillScopePublic, name).
			First(&cur).Error

		switch {
		case errors.Is(qerr, gorm.ErrRecordNotFound):
			rec := controldb.BotSkillRecord{
				SkillID:     id,
				Scope:       SkillScopePublic,
				OrgID:       "",
				UserID:      "",
				Name:        name,
				Description: desc,
				Body:        body,
				SHA256:      sum,
				Enabled:     1,
				Source:      src,
				CreatedAtMs: nowMs,
				UpdatedAtMs: nowMs,
			}
			if ierr := s.gdb.WithContext(ctx).Create(&rec).Error; ierr != nil {
				return synced, ierr
			}
			synced++

		case qerr != nil:
			return synced, qerr

		case !isHubOrSeedSource(cur.Source):
			// Admin edited (`source = 'admin'`) — preserve online customizations.
			continue

		case cur.SHA256 != sum || cur.Source != src:
			uerr := s.gdb.WithContext(ctx).
				Model(&controldb.BotSkillRecord{}).
				Where("skill_id = ?", cur.SkillID).
				Updates(map[string]any{
					"description":   desc,
					"body":          body,
					"sha256":        sum,
					"source":        src,
					"updated_at_ms": nowMs,
				}).Error
			if uerr != nil {
				return synced, uerr
			}
			synced++
		}
	}
	return synced, nil
}

// RemoveHubPublicSkills deletes tombstoned `vbot-hub` public skills whose source is `hub:*` or `seed:*`,
// preserving any public skill edited or created online by admins (`source = 'admin'`).
func (s *SQLStore) RemoveHubPublicSkills(ctx context.Context, names []string) (int, error) {
	removed := 0
	for _, rawName := range names {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		var cur controldb.BotSkillRecord
		err := s.gdb.WithContext(ctx).
			Select("skill_id, source").
			Where("scope = ? AND name = ?", SkillScopePublic, name).
			First(&cur).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubOrSeedSource(cur.Source) {
			continue
		}
		res := s.gdb.WithContext(ctx).
			Where("skill_id = ? AND source = ?", cur.SkillID, cur.Source).
			Delete(&controldb.BotSkillRecord{})
		if res.Error != nil {
			return removed, res.Error
		}
		if res.RowsAffected > 0 {
			removed++
		}
	}
	return removed, nil
}

func (s *SQLStore) ListVisibleSkills(ctx context.Context, caller tenant.Principal, botID string, includeBody bool) ([]Skill, error) {
	used := map[string]bool{}
	if strings.TrimSpace(botID) != "" {
		var uses []controldb.BotSkillUseRecord
		if err := s.gdb.WithContext(ctx).
			Select("skill_id").
			Where("bot_id = ?", botID).
			Find(&uses).Error; err == nil {
			for _, u := range uses {
				used[u.SkillID] = true
			}
		}
	}

	var rows []controldb.BotSkillRecord
	err := s.gdb.WithContext(ctx).
		Where("(scope = ? AND enabled = 1) OR (scope = ? AND org_id = ? AND user_id = ?)",
			SkillScopePublic, SkillScopeUser, caller.OrgID, caller.UserID).
		Order("CASE WHEN scope = 'user' THEN 0 ELSE 1 END, name ASC").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}

	out := make([]Skill, 0, len(rows))
	for _, r := range rows {
		sk := fromDBSkill(r)
		sk.UsedByBot = used[sk.SkillID]
		if !includeBody {
			sk.Body = ""
		}
		out = append(out, sk)
	}
	return out, nil
}

func (s *SQLStore) GetVisibleSkillByName(ctx context.Context, caller tenant.Principal, name string) (Skill, error) {
	clean := strings.TrimSpace(name)
	var rec controldb.BotSkillRecord
	// User skill takes precedence if enabled, otherwise public skill
	err := s.gdb.WithContext(ctx).
		Where("enabled = 1 AND name = ? AND ((scope = ? AND org_id = ? AND user_id = ?) OR scope = ?)",
			clean, SkillScopeUser, caller.OrgID, caller.UserID, SkillScopePublic).
		Order("CASE WHEN scope = 'user' THEN 0 ELSE 1 END").
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Skill{}, ErrSkillNotFound
	}
	if err != nil {
		return Skill{}, err
	}
	return fromDBSkill(rec), nil
}

func (s *SQLStore) GetSkillByID(ctx context.Context, caller tenant.Principal, skillID string, allowAdminPublic bool) (Skill, error) {
	var rec controldb.BotSkillRecord
	err := s.gdb.WithContext(ctx).
		Where("skill_id = ?", strings.TrimSpace(skillID)).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Skill{}, ErrSkillNotFound
	}
	if err != nil {
		return Skill{}, err
	}
	sk := fromDBSkill(rec)
	if sk.Scope == SkillScopeUser && (sk.OrgID != caller.OrgID || sk.UserID != caller.UserID) {
		return Skill{}, ErrSkillNotFound
	}
	if sk.Scope == SkillScopePublic && !sk.Enabled && !allowAdminPublic {
		return Skill{}, ErrSkillNotFound
	}
	return sk, nil
}

func (s *SQLStore) RecordSkillUse(ctx context.Context, botID, skillID string) {
	if strings.TrimSpace(botID) == "" || strings.TrimSpace(skillID) == "" {
		return
	}
	rec := controldb.BotSkillUseRecord{
		BotID:       botID,
		SkillID:     skillID,
		UpdatedAtMs: time.Now().UnixMilli(),
	}
	_ = s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "bot_id"}, {Name: "skill_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"updated_at_ms"}),
		}).
		Create(&rec).Error
}

func (s *SQLStore) SaveUserSkill(ctx context.Context, caller tenant.Principal, in SaveSkillInput) (Skill, error) {
	name, desc, body, err := ValidateSkill(in.Name, in.Description, in.Body)
	if err != nil {
		return Skill{}, err
	}
	// Do not allow user skill to shadow a read-only public skill name (`bot-lite` parity)
	var pubCount int64
	_ = s.gdb.WithContext(ctx).
		Model(&controldb.BotSkillRecord{}).
		Where("scope = ? AND name = ?", SkillScopePublic, name).
		Limit(1).
		Count(&pubCount).Error
	if pubCount > 0 {
		return Skill{}, fmt.Errorf("%w: 公共技能「%s」只读，请换一个名称保存自建技能", ErrSkillConflict, name)
	}

	nowMs := time.Now().UnixMilli()
	sum := SkillSHA256(name, desc, body)
	enInt := 1
	if in.Enabled != nil && !*in.Enabled {
		enInt = 0
	}
	src := strings.TrimSpace(in.Source)
	if src == "" {
		src = "user"
	}

	var cur controldb.BotSkillRecord
	lookupErr := s.gdb.WithContext(ctx).
		Select("skill_id, name, description, body").
		Where("scope = ? AND org_id = ? AND user_id = ? AND (skill_id = ? OR name = ?)",
			SkillScopeUser, caller.OrgID, caller.UserID, strings.TrimSpace(in.SkillID), name).
		First(&cur).Error

	if lookupErr == nil && cur.SkillID != "" {
		err = s.gdb.WithContext(ctx).
			Model(&controldb.BotSkillRecord{}).
			Where("skill_id = ? AND org_id = ? AND user_id = ?", cur.SkillID, caller.OrgID, caller.UserID).
			Updates(map[string]any{
				"name":             name,
				"description":      desc,
				"body":             body,
				"sha256":           sum,
				"prev_name":        cur.Name,
				"prev_description": cur.Description,
				"prev_body":        cur.Body,
				"enabled":          enInt,
				"source":           src,
				"updated_at_ms":    nowMs,
			}).Error
		if err != nil {
			return Skill{}, err
		}
		return s.GetSkillByID(ctx, caller, cur.SkillID, false)
	}

	newID := "sk_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	rec := controldb.BotSkillRecord{
		SkillID:     newID,
		Scope:       SkillScopeUser,
		OrgID:       caller.OrgID,
		UserID:      caller.UserID,
		Name:        name,
		Description: desc,
		Body:        body,
		SHA256:      sum,
		Enabled:     enInt,
		Source:      src,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}
	if err := s.gdb.WithContext(ctx).Select("*").Create(&rec).Error; err != nil {
		return Skill{}, err
	}
	return s.GetSkillByID(ctx, caller, newID, false)
}

func (s *SQLStore) UndoUserSkill(ctx context.Context, caller tenant.Principal, skillID, expectSHA256 string) (Skill, error) {
	var cur controldb.BotSkillRecord
	err := s.gdb.WithContext(ctx).
		Select("sha256, prev_name, prev_description, prev_body").
		Where("skill_id = ? AND scope = ? AND org_id = ? AND user_id = ?",
			strings.TrimSpace(skillID), SkillScopeUser, caller.OrgID, caller.UserID).
		First(&cur).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Skill{}, ErrSkillNotFound
	}
	if err != nil {
		return Skill{}, err
	}
	if expectSHA256 != "" && expectSHA256 != cur.SHA256 {
		return Skill{}, fmt.Errorf("%w: 技能已被再次修改，无法撤销旧版本", ErrSkillConflict)
	}
	if strings.TrimSpace(cur.PrevBody) == "" {
		return Skill{}, fmt.Errorf("%w: 没有可撤销的上一版本", ErrSkillConflict)
	}
	sum := SkillSHA256(cur.PrevName, cur.PrevDescription, cur.PrevBody)
	err = s.gdb.WithContext(ctx).
		Model(&controldb.BotSkillRecord{}).
		Where("skill_id = ? AND org_id = ? AND user_id = ?", strings.TrimSpace(skillID), caller.OrgID, caller.UserID).
		Updates(map[string]any{
			"name":             cur.PrevName,
			"description":      cur.PrevDescription,
			"body":             cur.PrevBody,
			"sha256":           sum,
			"prev_name":        "",
			"prev_description": "",
			"prev_body":        "",
			"updated_at_ms":    time.Now().UnixMilli(),
		}).Error
	if err != nil {
		return Skill{}, err
	}
	return s.GetSkillByID(ctx, caller, skillID, false)
}

func (s *SQLStore) DeleteUserSkill(ctx context.Context, caller tenant.Principal, idOrName string) error {
	clean := strings.TrimSpace(idOrName)
	res := s.gdb.WithContext(ctx).
		Where("scope = ? AND org_id = ? AND user_id = ? AND (skill_id = ? OR name = ?)",
			SkillScopeUser, caller.OrgID, caller.UserID, clean, clean).
		Delete(&controldb.BotSkillRecord{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrSkillNotFound
	}
	return nil
}

// Admin public skills management (`0004-admin` & `0003-skill`)
func (s *SQLStore) ListPublicSkillsAdmin(ctx context.Context) ([]Skill, error) {
	type pubSkillRow struct {
		controldb.BotSkillRecord
		UsedByCount int `gorm:"column:used_by_count"`
	}
	var rows []pubSkillRow
	err := s.gdb.WithContext(ctx).
		Table("bot_skills AS s").
		Select("s.*, COALESCE((SELECT COUNT(*) FROM bot_skill_uses u WHERE u.skill_id = s.skill_id), 0) AS used_by_count").
		Where("s.scope = ?", SkillScopePublic).
		Order("s.name ASC").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]Skill, 0, len(rows))
	for _, r := range rows {
		sk := fromDBSkill(r.BotSkillRecord)
		sk.UsedByCount = r.UsedByCount
		out = append(out, sk)
	}
	return out, nil
}

func (s *SQLStore) SavePublicSkillAdmin(ctx context.Context, in SaveSkillInput) (Skill, error) {
	var (
		name, desc, body string
		err              error
	)
	if strings.TrimSpace(in.Text) != "" {
		name, desc, body, err = ParseSkillMarkdown(in.Text)
	} else {
		name, desc, body, err = ValidateSkill(in.Name, in.Description, in.Body)
	}
	if err != nil {
		return Skill{}, err
	}
	enInt := 1
	if in.Enabled != nil && !*in.Enabled {
		enInt = 0
	}
	nowMs := time.Now().UnixMilli()
	sum := SkillSHA256(name, desc, body)
	id := strings.TrimSpace(in.SkillID)
	if id == "" {
		id = "sk_pub_" + name
	}
	rec := controldb.BotSkillRecord{
		SkillID:     id,
		Scope:       SkillScopePublic,
		OrgID:       "",
		UserID:      "",
		Name:        name,
		Description: desc,
		Body:        body,
		SHA256:      sum,
		Enabled:     enInt,
		Source:      "admin",
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}
	err = s.gdb.WithContext(ctx).
		Select("*").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "scope"}, {Name: "org_id"}, {Name: "user_id"}, {Name: "name"}},
			DoUpdates: clause.Assignments(map[string]any{
				"description":   desc,
				"body":          body,
				"sha256":        sum,
				"enabled":       enInt,
				"source":        "admin",
				"updated_at_ms": nowMs,
			}),
		}).
		Create(&rec).Error
	if err != nil {
		return Skill{}, err
	}
	var stored controldb.BotSkillRecord
	if err := s.gdb.WithContext(ctx).
		Where("scope = ? AND name = ?", SkillScopePublic, name).
		First(&stored).Error; err != nil {
		return Skill{}, err
	}
	return fromDBSkill(stored), nil
}

func (s *SQLStore) TogglePublicSkillAdmin(ctx context.Context, skillIDOrName string, enabled bool) (Skill, error) {
	clean := strings.TrimSpace(skillIDOrName)
	if clean == "" {
		return Skill{}, ErrSkillNotFound
	}
	enInt := 0
	if enabled {
		enInt = 1
	}
	res := s.gdb.WithContext(ctx).
		Model(&controldb.BotSkillRecord{}).
		Where("scope = ? AND (skill_id = ? OR name = ?)", SkillScopePublic, clean, clean).
		Updates(map[string]any{
			"enabled":       enInt,
			"updated_at_ms": time.Now().UnixMilli(),
		})
	if res.Error != nil {
		return Skill{}, res.Error
	}
	if res.RowsAffected == 0 {
		return Skill{}, ErrSkillNotFound
	}
	var stored controldb.BotSkillRecord
	if err := s.gdb.WithContext(ctx).
		Where("scope = ? AND (skill_id = ? OR name = ?)", SkillScopePublic, clean, clean).
		First(&stored).Error; err != nil {
		return Skill{}, err
	}
	return fromDBSkill(stored), nil
}

func (s *SQLStore) DeletePublicSkillAdmin(ctx context.Context, skillID string) error {
	return s.gdb.WithContext(ctx).
		Where("scope = ? AND (skill_id = ? OR name = ?)", SkillScopePublic, skillID, skillID).
		Delete(&controldb.BotSkillRecord{}).Error
}

func (s *SQLStore) BuildSkillIndexSection(ctx context.Context, b Bot) string {
	caller := tenant.Principal{OrgID: b.OrgID, UserID: b.UserID}
	list, err := s.ListVisibleSkills(ctx, caller, b.BotID, false)
	if err != nil || len(list) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n## 可用云端技能（遇到匹配任务请先调用 skill_load(name) 读取操作规程）\n")
	usedBytes := 0
	shown := 0
	for _, sk := range list {
		if !sk.Enabled {
			continue
		}
		line := fmt.Sprintf("- `%s`：%s\n", sk.Name, sk.Description)
		if shown >= MaxSkillIndexItems || usedBytes+len(line) > MaxSkillIndexBytes {
			break
		}
		sb.WriteString(line)
		usedBytes += len(line)
		shown++
	}
	if rest := len(list) - shown; rest > 0 {
		sb.WriteString(fmt.Sprintf("- （另有 %d 个技能未展开，可调用 skill_list 查看完整目录）\n", rest))
	}
	return sb.String()
}
