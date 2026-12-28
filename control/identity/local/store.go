// Package localauth manages local PBKDF2 username/password accounts and
// platform user admin controls (disable, admin promotion, user cleanup) via GORM.
package localauth

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	MinLocalPasswordLen = 6
	pbkdf2Iterations    = 120_000
	pbkdf2KeyLen        = 32
)

var (
	validLocalUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{2,32}$`)

	ErrLocalUserExists   = errors.New("用户名已存在")
	ErrLocalUserNotFound = errors.New("用户不存在")
	ErrLocalAuthFailed   = errors.New("用户名或密码错误")
)

// ValidationError represents a user-facing account input validation error.
type ValidationError struct {
	Msg string
}

func (e ValidationError) Error() string {
	return e.Msg
}

func IsValidationError(err error) bool {
	var ve ValidationError
	return errors.As(err, &ve)
}

type LocalAccount struct {
	Username    string `json:"username"`
	IsAdmin     bool   `json:"is_admin"`
	Disabled    bool   `json:"disabled"`
	CreatedAtMs int64  `json:"created_at_ms"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

type AdminUserSummary struct {
	UserID           string `json:"user_id"`
	Username         string `json:"username,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	Email            string `json:"email,omitempty"`
	Department       string `json:"department,omitempty"`
	AuthSource       string `json:"auth_source,omitempty"`
	BotCount         int    `json:"bot_count"`
	SessionCount     int    `json:"session_count"`
	Disabled         bool   `json:"disabled"`
	IsAdmin          bool   `json:"is_admin"`
	HasBYOK          bool   `json:"has_byok"`
	HasLocalPassword bool   `json:"has_local_password,omitempty"`
	DefaultModel     string `json:"default_model,omitempty"`
	LastLoginAtMs    int64  `json:"last_login_at_ms,omitempty"`
	UpdatedAtMs      int64  `json:"updated_at_ms"`
}

// Store persists local password accounts and platform admin control flags via GORM.
type Store struct {
	gdb *gorm.DB
}

func NewStore(gdb *gorm.DB) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("localauth store requires non-nil *gorm.DB")
	}
	return &Store{gdb: gdb}, nil
}

func ValidateLocalUsername(username string) error {
	if !validLocalUsernameRe.MatchString(username) {
		return ValidationError{Msg: "用户名需为 2 到 32 位，且只能包含字母、数字、_ . -"}
	}
	return nil
}

func ValidateLocalPassword(password string) error {
	if len(password) < MinLocalPasswordLen {
		return ValidationError{Msg: "密码长度至少 6 位"}
	}
	return nil
}

func HashLocalPassword(password string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt[:], pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt[:]), hex.EncodeToString(dk)), nil
}

func VerifyLocalPassword(storedHash, password string) bool {
	parts := strings.Split(storedHash, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 10_000 {
		return false
	}
	salt, err := hex.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := hex.DecodeString(parts[4])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// CreateLocalAccount creates a local username/password user and syncs the `users` directory.
func (s *Store) CreateLocalAccount(ctx context.Context, username, password string, isAdmin bool) (LocalAccount, error) {
	cleanUser := strings.TrimSpace(username)
	if err := ValidateLocalUsername(cleanUser); err != nil {
		return LocalAccount{}, err
	}
	if err := ValidateLocalPassword(password); err != nil {
		return LocalAccount{}, err
	}
	lower := strings.ToLower(cleanUser)

	var existing controldb.LocalAccountRecord
	err := s.gdb.WithContext(ctx).
		Select("username").
		Where("username_lower = ?", lower).
		First(&existing).Error
	if err == nil {
		return LocalAccount{}, ErrLocalUserExists
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return LocalAccount{}, err
	}

	passHash, err := HashLocalPassword(password)
	if err != nil {
		return LocalAccount{}, err
	}
	nowMs := time.Now().UnixMilli()
	rec := controldb.LocalAccountRecord{
		UsernameLower: lower,
		Username:      cleanUser,
		PassHash:      passHash,
		CreatedAtMs:   nowMs,
		UpdatedAtMs:   nowMs,
	}
	res := s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "username_lower"}},
			DoNothing: true,
		}).
		Create(&rec)
	if res.Error != nil {
		return LocalAccount{}, res.Error
	}
	if res.RowsAffected == 0 {
		return LocalAccount{}, ErrLocalUserExists
	}

	dis := false
	if err := s.SetUserAdminControl(ctx, cleanUser, &dis, &isAdmin); err != nil {
		return LocalAccount{}, err
	}
	return LocalAccount{
		Username:    cleanUser,
		IsAdmin:     isAdmin,
		Disabled:    false,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}, nil
}

// BootstrapLocalAdmin ensures the initial admin from `ADMIN_USERNAME` + `ADMIN_PASSWORD` exists on startup (`VBOT-9`).
func (s *Store) BootstrapLocalAdmin(ctx context.Context, username, password string) (bool, error) {
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return false, nil
	}
	_, err := s.CreateLocalAccount(ctx, cleanUser, password, true)
	if errors.Is(err, ErrLocalUserExists) {
		var existing controldb.LocalAccountRecord
		_ = s.gdb.WithContext(ctx).
			Select("username").
			Where("username_lower = ?", strings.ToLower(cleanUser)).
			First(&existing).Error
		realUsername := existing.Username
		if realUsername == "" {
			realUsername = cleanUser
		}
		if len(password) >= MinLocalPasswordLen {
			_ = s.SetLocalPasswordAdmin(ctx, realUsername, password)
		}
		adm := true
		dis := false
		_ = s.SetUserAdminControl(ctx, realUsername, &dis, &adm)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// AuthenticateLocalAccount verifies username & password; returns `ErrLocalAuthFailed` on any mismatch or disabled status.
func (s *Store) AuthenticateLocalAccount(ctx context.Context, username, password string) (LocalAccount, error) {
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	var rec controldb.LocalAccountRecord
	err := s.gdb.WithContext(ctx).
		Where("username_lower = ?", strings.ToLower(cleanUser)).
		First(&rec).Error
	if err != nil {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	if !VerifyLocalPassword(rec.PassHash, password) {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	prin := auth.Principal{UserID: rec.Username, Username: rec.Username}
	if s.IsUserDisabled(ctx, prin) {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	return LocalAccount{
		Username:    rec.Username,
		IsAdmin:     s.IsUserAdmin(ctx, prin),
		CreatedAtMs: rec.CreatedAtMs,
		UpdatedAtMs: rec.UpdatedAtMs,
	}, nil
}

func (s *Store) HasLocalPassword(ctx context.Context, caller auth.Principal) bool {
	var rec controldb.LocalAccountRecord
	err := s.gdb.WithContext(ctx).
		Select("pass_hash").
		Where("username_lower = ?", strings.ToLower(strings.TrimSpace(caller.UserID))).
		First(&rec).Error
	return err == nil && rec.PassHash != ""
}

// ChangeLocalPassword verifies `oldPassword` and updates to `newPassword` (`>= 6` chars).
func (s *Store) ChangeLocalPassword(ctx context.Context, caller auth.Principal, oldPassword, newPassword string) error {
	lower := strings.ToLower(strings.TrimSpace(caller.UserID))
	var rec controldb.LocalAccountRecord
	err := s.gdb.WithContext(ctx).
		Select("pass_hash").
		Where("username_lower = ?", lower).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) || rec.PassHash == "" {
		return ValidationError{Msg: "该账号为 SSO 账号或未设置本地密码，无法修改本地密码"}
	}
	if err != nil {
		return err
	}
	if !VerifyLocalPassword(rec.PassHash, oldPassword) {
		return ValidationError{Msg: "原密码不正确"}
	}
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	newHash, err := HashLocalPassword(newPassword)
	if err != nil {
		return err
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.LocalAccountRecord{}).
		Where("username_lower = ?", lower).
		Updates(map[string]any{
			"pass_hash":     newHash,
			"updated_at_ms": time.Now().UnixMilli(),
		}).Error
}

// SetLocalPasswordAdmin allows an admin to set or reset a user's local password (`>= 6` chars).
func (s *Store) SetLocalPasswordAdmin(ctx context.Context, userID, newPassword string) error {
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	cleanUser := strings.TrimSpace(userID)
	if cleanUser == "" {
		return ValidationError{Msg: "user_id is required"}
	}
	newHash, err := HashLocalPassword(newPassword)
	if err != nil {
		return err
	}
	nowMs := time.Now().UnixMilli()
	lower := strings.ToLower(cleanUser)
	res := s.gdb.WithContext(ctx).
		Model(&controldb.LocalAccountRecord{}).
		Where("username_lower = ?", lower).
		Updates(map[string]any{
			"pass_hash":     newHash,
			"updated_at_ms": nowMs,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		if verr := ValidateLocalUsername(cleanUser); verr != nil {
			return verr
		}
		rec := controldb.LocalAccountRecord{
			UsernameLower: lower,
			Username:      cleanUser,
			PassHash:      newHash,
			CreatedAtMs:   nowMs,
			UpdatedAtMs:   nowMs,
		}
		return s.gdb.WithContext(ctx).Create(&rec).Error
	}
	return nil
}

// --- Platform Admin User Controls (`0004-admin` parity) ---

func (s *Store) IsUserDisabled(ctx context.Context, caller auth.Principal) bool {
	var usr controldb.UserRecord
	err := s.gdb.WithContext(ctx).
		Select("disabled").
		Where("user_id = ?", caller.UserID).
		First(&usr).Error
	return err == nil && usr.Disabled != 0
}

func (s *Store) IsUserAdmin(ctx context.Context, caller auth.Principal) bool {
	var usr controldb.UserRecord
	err := s.gdb.WithContext(ctx).
		Select("is_admin").
		Where("user_id = ?", caller.UserID).
		First(&usr).Error
	return err == nil && usr.IsAdmin != 0
}

func (s *Store) SetUserAdminControl(ctx context.Context, userID string, disabled, isAdmin *bool) error {
	var curDis, curAdm int
	var usr controldb.UserRecord
	if err := s.gdb.WithContext(ctx).
		Select("disabled, is_admin").
		Where("user_id = ?", userID).
		First(&usr).Error; err == nil {
		curDis, curAdm = usr.Disabled, usr.IsAdmin
	}
	if disabled != nil {
		if *disabled {
			curDis = 1
		} else {
			curDis = 0
		}
	}
	if isAdmin != nil {
		if *isAdmin {
			curAdm = 1
		} else {
			curAdm = 0
		}
	}
	if err := s.upsertUserControlSync(ctx, userID, curDis != 0, curAdm != 0, ""); err != nil {
		return err
	}
	if disabled != nil && *disabled {
		_, _ = s.RevokeUserSessions(ctx, userID)
	}
	return nil
}

type adminUserRow struct {
	UserID           string `gorm:"column:user_id"`
	Username         string `gorm:"column:username"`
	DisplayName      string `gorm:"column:display_name"`
	Email            string `gorm:"column:email"`
	Department       string `gorm:"column:department"`
	AuthSource       string `gorm:"column:auth_source"`
	BotCount         int    `gorm:"column:bot_count"`
	SessionCount     int    `gorm:"column:session_count"`
	Disabled         int    `gorm:"column:disabled"`
	IsAdmin          int    `gorm:"column:is_admin"`
	HasBYOK          int    `gorm:"column:has_byok"`
	HasLocalPassword int    `gorm:"column:has_local_password"`
	DefaultModel     string `gorm:"column:default_model"`
	LastLoginAtMs    int64  `gorm:"column:last_login_at_ms"`
	UpdatedAtMs      int64  `gorm:"column:greatest_ts"`
}

// ListUsersAdmin lists users from the authoritative `users` directory.
func (s *Store) ListUsersAdmin(ctx context.Context) ([]AdminUserSummary, error) {
	query := `SELECT u.user_id,
			COALESCE(usr.username, '') AS username,
			COALESCE(usr.display_name, '') AS display_name,
			COALESCE(usr.email, '') AS email,
			COALESCE(usr.department, '') AS department,
			COALESCE(usr.auth_source, '') AS auth_source,
			COALESCE((SELECT COUNT(*) FROM bots b WHERE b.user_id = u.user_id), 0) AS bot_count,
			COALESCE((SELECT COUNT(*) FROM agent_sessions se WHERE se.user_id = u.user_id), 0) AS session_count,
			COALESCE(usr.disabled, 0) AS disabled,
			COALESCE(usr.is_admin, 0) AS is_admin,
			CASE WHEN lc.api_key_cipher IS NOT NULL AND lc.api_key_cipher <> '' AND lc.enabled <> 0 THEN 1 ELSE 0 END AS has_byok,
			CASE WHEN la.pass_hash IS NOT NULL AND la.pass_hash <> '' THEN 1 ELSE 0 END AS has_local_password,
			COALESCE(lc.default_model, '') AS default_model,
			COALESCE(usr.last_login_at_ms, 0) AS last_login_at_ms,
			CASE WHEN COALESCE(lc.updated_at_ms, 0) > u.greatest_ts THEN lc.updated_at_ms ELSE u.greatest_ts END AS greatest_ts
		FROM (
			SELECT user_id, MAX(updated_at_ms) AS greatest_ts FROM (
				SELECT user_id, updated_at_ms FROM users
				UNION ALL
				SELECT user_id, updated_at_ms FROM bots
				UNION ALL
				SELECT user_id, updated_at_ms FROM agent_sessions
				UNION ALL
				SELECT username AS user_id, updated_at_ms FROM local_accounts
			) combined GROUP BY user_id
		) u
		LEFT JOIN users usr ON usr.user_id = u.user_id
		LEFT JOIN user_llm_configs lc ON lc.user_id = u.user_id
		LEFT JOIN local_accounts la ON la.username_lower = LOWER(u.user_id)
		ORDER BY greatest_ts DESC`

	var rows []adminUserRow
	if err := s.gdb.WithContext(ctx).Raw(query).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]AdminUserSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, AdminUserSummary{
			UserID:           r.UserID,
			Username:         r.Username,
			DisplayName:      r.DisplayName,
			Email:            r.Email,
			Department:       r.Department,
			AuthSource:       r.AuthSource,
			BotCount:         r.BotCount,
			SessionCount:     r.SessionCount,
			Disabled:         r.Disabled != 0,
			IsAdmin:          r.IsAdmin != 0,
			HasBYOK:          r.HasBYOK != 0,
			HasLocalPassword: r.HasLocalPassword != 0,
			DefaultModel:     r.DefaultModel,
			LastLoginAtMs:    r.LastLoginAtMs,
			UpdatedAtMs:      r.UpdatedAtMs,
		})
	}
	return out, nil
}

func (s *Store) DeleteUserData(ctx context.Context, userID string) error {
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		modelsByUser := []any{
			&controldb.BotAppGrantRecord{},
			&controldb.AppConnectionRecord{},
			&controldb.UserLLMConfigRecord{},
			&controldb.CursorSessionRecord{},
			&controldb.CursorPendingLoginRecord{},
			&controldb.OAuthStateTicketRecord{},
			&controldb.OAuthDeviceFlowRecord{},
			&controldb.FeishuBindCodeRecord{},
			&controldb.FeishuQRScanRecord{},
			&controldb.UserIdentityRecord{},
			&controldb.AuthSessionRecord{},
			&controldb.UserRecord{},
		}
		for _, m := range modelsByUser {
			if err := tx.Where("user_id = ?", userID).Delete(m).Error; err != nil {
				return err
			}
		}
		return tx.Where("username_lower = ?", strings.ToLower(userID)).
			Delete(&controldb.LocalAccountRecord{}).Error
	})
}
