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
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
	"github.com/google/uuid"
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
			log.Printf("[bot] hub skill read error (%s): %v", ent.Name(), rerr)
			continue
		}
		name, desc, body, perr := ParseSkillMarkdown(string(rawBytes))
		if perr != nil {
			log.Printf("[bot] skipping invalid hub skill %s: %v", ent.Name(), perr)
			continue
		}
		sum := SkillSHA256(name, desc, body)
		src := "hub:" + strings.TrimSuffix(ent.Name(), ".md")
		id := "sk_pub_" + name

		var curID, curSource, curSHA string
		qerr := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT skill_id, source, sha256 FROM bot_skills WHERE scope = 'public' AND name = ?`),
			name,
		).Scan(&curID, &curSource, &curSHA)

		switch {
		case errors.Is(qerr, sql.ErrNoRows):
			_, ierr := s.db.ExecContext(
				ctx,
				s.rebind(`INSERT INTO bot_skills (skill_id, scope, org_id, user_id, name, description, body, sha256, enabled, source, created_at_ms, updated_at_ms)
					VALUES (?, 'public', '', '', ?, ?, ?, ?, 1, ?, ?, ?)`),
				id, name, desc, body, sum, src, nowMs, nowMs,
			)
			if ierr != nil {
				return synced, ierr
			}
			synced++

		case qerr != nil:
			return synced, qerr

		case !isHubOrSeedSource(curSource):
			// Admin edited (`source = 'admin'`) — preserve online customizations.
			continue

		case curSHA != sum || curSource != src:
			_, uerr := s.db.ExecContext(
				ctx,
				s.rebind(`UPDATE bot_skills SET description = ?, body = ?, sha256 = ?, source = ?, updated_at_ms = ?
					WHERE skill_id = ?`),
				desc, body, sum, src, nowMs, curID,
			)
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
		var skillID, src string
		err := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT skill_id, source FROM bot_skills WHERE scope = 'public' AND name = ?`),
			name,
		).Scan(&skillID, &src)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return removed, err
		}
		if !isHubOrSeedSource(src) {
			continue
		}
		res, derr := s.db.ExecContext(
			ctx,
			s.rebind(`DELETE FROM bot_skills WHERE skill_id = ? AND source = ?`),
			skillID, src,
		)
		if derr != nil {
			return removed, derr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed++
		}
	}
	return removed, nil
}

func (s *SQLStore) ListVisibleSkills(ctx context.Context, caller tenant.Principal, botID string, includeBody bool) ([]Skill, error) {
	used := map[string]bool{}
	if strings.TrimSpace(botID) != "" {
		uRows, err := s.db.QueryContext(ctx, s.rebind(`SELECT skill_id FROM bot_skill_uses WHERE bot_id = ?`), botID)
		if err == nil {
			for uRows.Next() {
				var sid string
				if uRows.Scan(&sid) == nil {
					used[sid] = true
				}
			}
			uRows.Close()
		}
	}

	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT skill_id, scope, org_id, user_id, name, description, body, sha256, prev_body, enabled, source, created_at_ms, updated_at_ms
			FROM bot_skills
			WHERE (scope = 'public' AND enabled = 1)
			   OR (scope = 'user' AND org_id = ? AND user_id = ?)
			ORDER BY CASE WHEN scope = 'user' THEN 0 ELSE 1 END, name ASC`),
		caller.OrgID, caller.UserID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Skill{}
	for rows.Next() {
		var sk Skill
		var prevBody string
		var enInt int
		if err := rows.Scan(
			&sk.SkillID, &sk.Scope, &sk.OrgID, &sk.UserID,
			&sk.Name, &sk.Description, &sk.Body, &sk.SHA256,
			&prevBody, &enInt, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		sk.Enabled = enInt != 0
		sk.CanUndo = sk.Scope == SkillScopeUser && prevBody != ""
		sk.UsedByBot = used[sk.SkillID]
		if !includeBody {
			sk.Body = ""
		}
		out = append(out, sk)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetVisibleSkillByName(ctx context.Context, caller tenant.Principal, name string) (Skill, error) {
	clean := strings.TrimSpace(name)
	var sk Skill
	var prevBody string
	var enInt int
	// User skill takes precedence if enabled, otherwise public skill
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT skill_id, scope, org_id, user_id, name, description, body, sha256, prev_body, enabled, source, created_at_ms, updated_at_ms
			FROM bot_skills
			WHERE enabled = 1 AND name = ?
			  AND ((scope = 'user' AND org_id = ? AND user_id = ?) OR scope = 'public')
			ORDER BY CASE WHEN scope = 'user' THEN 0 ELSE 1 END
			LIMIT 1`),
		clean, caller.OrgID, caller.UserID,
	).Scan(
		&sk.SkillID, &sk.Scope, &sk.OrgID, &sk.UserID,
		&sk.Name, &sk.Description, &sk.Body, &sk.SHA256,
		&prevBody, &enInt, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Skill{}, ErrSkillNotFound
	}
	sk.Enabled = enInt != 0
	sk.CanUndo = sk.Scope == SkillScopeUser && prevBody != ""
	return sk, err
}

func (s *SQLStore) GetSkillByID(ctx context.Context, caller tenant.Principal, skillID string, allowAdminPublic bool) (Skill, error) {
	var sk Skill
	var prevBody string
	var enInt int
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT skill_id, scope, org_id, user_id, name, description, body, sha256, prev_body, enabled, source, created_at_ms, updated_at_ms
			FROM bot_skills WHERE skill_id = ?`),
		strings.TrimSpace(skillID),
	).Scan(
		&sk.SkillID, &sk.Scope, &sk.OrgID, &sk.UserID,
		&sk.Name, &sk.Description, &sk.Body, &sk.SHA256,
		&prevBody, &enInt, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Skill{}, ErrSkillNotFound
	}
	if err != nil {
		return Skill{}, err
	}
	if sk.Scope == SkillScopeUser && (sk.OrgID != caller.OrgID || sk.UserID != caller.UserID) {
		return Skill{}, ErrSkillNotFound
	}
	if sk.Scope == SkillScopePublic && !sk.Enabled && !allowAdminPublic && enInt == 0 {
		return Skill{}, ErrSkillNotFound
	}
	sk.Enabled = enInt != 0
	sk.CanUndo = sk.Scope == SkillScopeUser && prevBody != ""
	return sk, nil
}

func (s *SQLStore) RecordSkillUse(ctx context.Context, botID, skillID string) {
	if strings.TrimSpace(botID) == "" || strings.TrimSpace(skillID) == "" {
		return
	}
	_, _ = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_skill_uses (bot_id, skill_id, updated_at_ms) VALUES (?, ?, ?)
			ON CONFLICT (bot_id, skill_id) DO UPDATE SET updated_at_ms = EXCLUDED.updated_at_ms`),
		botID, skillID, time.Now().UnixMilli(),
	)
}

func (s *SQLStore) SaveUserSkill(ctx context.Context, caller tenant.Principal, in SaveSkillInput) (Skill, error) {
	name, desc, body, err := ValidateSkill(in.Name, in.Description, in.Body)
	if err != nil {
		return Skill{}, err
	}
	// Do not allow user skill to shadow a read-only public skill name (`bot-lite` parity)
	var pubExists int
	_ = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT 1 FROM bot_skills WHERE scope = 'public' AND name = ? LIMIT 1`),
		name,
	).Scan(&pubExists)
	if pubExists == 1 {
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

	var curID, curName, curDesc, curBody string
	lookupErr := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT skill_id, name, description, body FROM bot_skills WHERE scope = 'user' AND org_id = ? AND user_id = ? AND (skill_id = ? OR name = ?) LIMIT 1`),
		caller.OrgID, caller.UserID, strings.TrimSpace(in.SkillID), name,
	).Scan(&curID, &curName, &curDesc, &curBody)

	if lookupErr == nil && curID != "" {
		_, err = s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE bot_skills SET name = ?, description = ?, body = ?, sha256 = ?, prev_name = ?, prev_description = ?, prev_body = ?, enabled = ?, source = ?, updated_at_ms = ?
				WHERE skill_id = ? AND org_id = ? AND user_id = ?`),
			name, desc, body, sum, curName, curDesc, curBody, enInt, src, nowMs, curID, caller.OrgID, caller.UserID,
		)
		if err != nil {
			return Skill{}, err
		}
		return s.GetSkillByID(ctx, caller, curID, false)
	}

	newID := "sk_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_skills (skill_id, scope, org_id, user_id, name, description, body, sha256, enabled, source, created_at_ms, updated_at_ms)
			VALUES (?, 'user', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		newID, caller.OrgID, caller.UserID, name, desc, body, sum, enInt, src, nowMs, nowMs,
	)
	if err != nil {
		return Skill{}, err
	}
	return s.GetSkillByID(ctx, caller, newID, false)
}

func (s *SQLStore) UndoUserSkill(ctx context.Context, caller tenant.Principal, skillID, expectSHA256 string) (Skill, error) {
	var curSHA, prevName, prevDesc, prevBody string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT sha256, prev_name, prev_description, prev_body FROM bot_skills WHERE skill_id = ? AND scope = 'user' AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(skillID), caller.OrgID, caller.UserID,
	).Scan(&curSHA, &prevName, &prevDesc, &prevBody)
	if errors.Is(err, sql.ErrNoRows) {
		return Skill{}, ErrSkillNotFound
	}
	if err != nil {
		return Skill{}, err
	}
	if expectSHA256 != "" && expectSHA256 != curSHA {
		return Skill{}, fmt.Errorf("%w: 技能已被再次修改，无法撤销旧版本", ErrSkillConflict)
	}
	if strings.TrimSpace(prevBody) == "" {
		return Skill{}, fmt.Errorf("%w: 没有可撤销的上一版本", ErrSkillConflict)
	}
	sum := SkillSHA256(prevName, prevDesc, prevBody)
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_skills SET name = ?, description = ?, body = ?, sha256 = ?, prev_name = '', prev_description = '', prev_body = '', updated_at_ms = ?
			WHERE skill_id = ? AND org_id = ? AND user_id = ?`),
		prevName, prevDesc, prevBody, sum, time.Now().UnixMilli(), strings.TrimSpace(skillID), caller.OrgID, caller.UserID,
	)
	if err != nil {
		return Skill{}, err
	}
	return s.GetSkillByID(ctx, caller, skillID, false)
}

func (s *SQLStore) DeleteUserSkill(ctx context.Context, caller tenant.Principal, idOrName string) error {
	clean := strings.TrimSpace(idOrName)
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`DELETE FROM bot_skills WHERE scope = 'user' AND org_id = ? AND user_id = ? AND (skill_id = ? OR name = ?)`),
		caller.OrgID, caller.UserID, clean, clean,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSkillNotFound
	}
	return nil
}

// Admin public skills management (`0004-admin` & `0003-skill`)
func (s *SQLStore) ListPublicSkillsAdmin(ctx context.Context) ([]Skill, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT s.skill_id, s.scope, s.name, s.description, s.body, s.sha256, s.enabled, s.source, s.created_at_ms, s.updated_at_ms,
			COALESCE((SELECT COUNT(*) FROM bot_skill_uses u WHERE u.skill_id = s.skill_id), 0) AS used_by_count
			FROM bot_skills s WHERE s.scope = 'public' ORDER BY s.name ASC`),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Skill{}
	for rows.Next() {
		var sk Skill
		var enInt int
		if err := rows.Scan(&sk.SkillID, &sk.Scope, &sk.Name, &sk.Description, &sk.Body, &sk.SHA256, &enInt, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs, &sk.UsedByCount); err != nil {
			return nil, err
		}
		sk.Enabled = enInt != 0
		out = append(out, sk)
	}
	return out, rows.Err()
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
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO bot_skills (skill_id, scope, org_id, user_id, name, description, body, sha256, enabled, source, created_at_ms, updated_at_ms)
			VALUES (?, 'public', '', '', ?, ?, ?, ?, ?, 'admin', ?, ?)
			ON CONFLICT (scope, org_id, user_id, name) DO UPDATE SET
				description = EXCLUDED.description,
				body = EXCLUDED.body,
				sha256 = EXCLUDED.sha256,
				enabled = EXCLUDED.enabled,
				source = 'admin',
				updated_at_ms = EXCLUDED.updated_at_ms`),
		id, name, desc, body, sum, enInt, nowMs, nowMs,
	)
	if err != nil {
		return Skill{}, err
	}
	var sk Skill
	var gotEn int
	err = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT skill_id, scope, name, description, body, sha256, enabled, source, created_at_ms, updated_at_ms FROM bot_skills WHERE scope = 'public' AND name = ?`),
		name,
	).Scan(&sk.SkillID, &sk.Scope, &sk.Name, &sk.Description, &sk.Body, &sk.SHA256, &gotEn, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs)
	sk.Enabled = gotEn != 0
	return sk, err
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
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE bot_skills SET enabled = ?, updated_at_ms = ? WHERE scope = 'public' AND (skill_id = ? OR name = ?)`),
		enInt, time.Now().UnixMilli(), clean, clean,
	)
	if err != nil {
		return Skill{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Skill{}, ErrSkillNotFound
	}
	var sk Skill
	var gotEn int
	err = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT skill_id, scope, name, description, body, sha256, enabled, source, created_at_ms, updated_at_ms FROM bot_skills WHERE scope = 'public' AND (skill_id = ? OR name = ?) LIMIT 1`),
		clean, clean,
	).Scan(&sk.SkillID, &sk.Scope, &sk.Name, &sk.Description, &sk.Body, &sk.SHA256, &gotEn, &sk.Source, &sk.CreatedAtMs, &sk.UpdatedAtMs)
	sk.Enabled = gotEn != 0
	return sk, err
}

func (s *SQLStore) DeletePublicSkillAdmin(ctx context.Context, skillID string) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM bot_skills WHERE scope = 'public' AND (skill_id = ? OR name = ?)`), skillID, skillID)
	return err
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
