// Package localauth manages local username/password accounts (Argon2id) and
// platform user admin controls (disable, admin promotion, user cleanup) via GORM.
// The `users` table is the single user registry; `user_passwords` holds local
// credentials keyed by the immutable `user_id` (UUIDv7).
package localauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	MinLocalPasswordLen = 6

	// Argon2id parameters (OWASP recommended profile). Stored in each PHC hash string,
	// so changing these later only affects newly written passwords.
	argon2Memory      = 64 * 1024
	argon2Iterations  = 3
	argon2Parallelism = 2
	argon2SaltLen     = 16
	argon2KeyLen      = 32

	// InitialAdminUsername / InitialAdminPassword are the built-in bootstrap account
	// written by EnsureInitialAdmin when no administrator exists yet.
	InitialAdminUsername = "admin"
	InitialAdminPassword = "vbot123456"
)

// Session revocation reasons persisted in auth_sessions.revoked_reason.
const (
	RevokeReasonLogout          = "logout"
	RevokeReasonLogoutAll       = "logout_all"
	RevokeReasonAdminRevoke     = "admin_revoke"
	RevokeReasonUserDisabled    = "user_disabled"
	RevokeReasonPasswordChanged = "password_changed"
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
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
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

// HashLocalPassword returns an Argon2id PHC string:
// `$argon2id$v=19$m=65536,t=3,p=2$<base64_salt>$<base64_key>`.
func HashLocalPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argon2Iterations, argon2Memory, argon2Parallelism, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Iterations, argon2Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyLocalPassword checks a password against a PHC string, using the parameters
// embedded in the string and a constant-time comparison.
func VerifyLocalPassword(storedHash, password string) bool {
	parts := strings.Split(storedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iterations, parallelism int
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false
	}
	if memory <= 0 || iterations <= 0 || parallelism <= 0 || parallelism > 255 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(iterations), uint32(memory), uint8(parallelism), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// newUserID returns a time-ordered UUIDv7 string, the immutable `user_id` of a user.
func newUserID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// CreateLocalAccount creates a `users` row and its `user_passwords` row in one transaction.
// The `user_id` is a newly generated UUIDv7; uniqueness of the username is enforced by
// the partial unique index on `users.username_lower`.
func (s *Store) CreateLocalAccount(ctx context.Context, username, password string, isAdmin bool) (LocalAccount, error) {
	cleanUser := strings.TrimSpace(username)
	if err := ValidateLocalUsername(cleanUser); err != nil {
		return LocalAccount{}, err
	}
	if err := ValidateLocalPassword(password); err != nil {
		return LocalAccount{}, err
	}
	lower := strings.ToLower(cleanUser)
	passHash, err := HashLocalPassword(password)
	if err != nil {
		return LocalAccount{}, err
	}
	nowMs := time.Now().UnixMilli()
	userID, err := newUserID()
	if err != nil {
		return LocalAccount{}, err
	}
	userRec := controldb.UserRecord{
		UserID:        userID,
		Username:      cleanUser,
		UsernameLower: lower,
		DisplayName:   cleanUser,
		IsAdmin:       boolToInt(isAdmin),
		Disabled:      0,
		CreatedAtMs:   nowMs,
		UpdatedAtMs:   nowMs,
	}
	err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&userRec).Error; err != nil {
			return err
		}
		return tx.Create(&controldb.UserPasswordRecord{
			UserID:       userRec.UserID,
			PasswordHash: passHash,
			CreatedAtMs:  nowMs,
			UpdatedAtMs:  nowMs,
		}).Error
	})
	if err != nil {
		if s.usernameTaken(ctx, lower) {
			return LocalAccount{}, ErrLocalUserExists
		}
		return LocalAccount{}, err
	}
	return LocalAccount{
		UserID:      userRec.UserID,
		Username:    cleanUser,
		DisplayName: cleanUser,
		IsAdmin:     isAdmin,
		Disabled:    false,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}, nil
}

func (s *Store) usernameTaken(ctx context.Context, usernameLower string) bool {
	var n int64
	err := s.gdb.WithContext(ctx).Model(&controldb.UserRecord{}).
		Where("username_lower = ?", usernameLower).
		Count(&n).Error
	return err == nil && n > 0
}

// EnsureInitialAdmin writes the built-in administrator when no `users` row has `is_admin = 1`.
// Existing administrators (and their changed passwords) are never overwritten. Concurrent
// startups are made idempotent by the unique index on `users.username_lower`.
// Returns true when the account was created by this call.
func (s *Store) EnsureInitialAdmin(ctx context.Context) (bool, error) {
	missing, err := s.adminMissing(ctx)
	if err != nil {
		return false, err
	}
	if !missing {
		return false, nil
	}
	_, err = s.CreateLocalAccount(ctx, InitialAdminUsername, InitialAdminPassword, true)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrLocalUserExists) {
		// Another replica may have created it concurrently, or a non-admin user already
		// owns the name. Only the former is acceptable.
		missing, merr := s.adminMissing(ctx)
		if merr != nil {
			return false, merr
		}
		if !missing {
			return false, nil
		}
		return false, fmt.Errorf("初始管理员用户名 %q 已被非管理员账号占用，无法自动创建管理员", InitialAdminUsername)
	}
	return false, err
}

func (s *Store) adminMissing(ctx context.Context) (bool, error) {
	var n int64
	if err := s.gdb.WithContext(ctx).Model(&controldb.UserRecord{}).
		Where("is_admin = 1").Count(&n).Error; err != nil {
		return false, err
	}
	return n == 0, nil
}

// AuthenticateLocalAccount verifies username & password; returns `ErrLocalAuthFailed` on any mismatch or disabled status.
func (s *Store) AuthenticateLocalAccount(ctx context.Context, username, password string) (LocalAccount, error) {
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	var usr controldb.UserRecord
	if err := s.gdb.WithContext(ctx).
		Where("username_lower = ?", strings.ToLower(cleanUser)).
		First(&usr).Error; err != nil {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	var pw controldb.UserPasswordRecord
	if err := s.gdb.WithContext(ctx).
		Where("user_id = ?", usr.UserID).
		First(&pw).Error; err != nil {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	if !VerifyLocalPassword(pw.PasswordHash, password) {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	if usr.Disabled != 0 {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	return LocalAccount{
		UserID:      usr.UserID,
		Username:    usr.Username,
		DisplayName: usr.DisplayName,
		Email:       usr.Email,
		IsAdmin:     usr.IsAdmin != 0,
		CreatedAtMs: usr.CreatedAtMs,
		UpdatedAtMs: usr.UpdatedAtMs,
	}, nil
}

func (s *Store) HasLocalPassword(ctx context.Context, caller auth.Principal) bool {
	var n int64
	err := s.gdb.WithContext(ctx).Model(&controldb.UserPasswordRecord{}).
		Where("user_id = ?", caller.UserID).
		Count(&n).Error
	return err == nil && n > 0
}

// ChangeLocalPassword verifies `oldPassword`, stores `newPassword`, and revokes all of the
// caller's sessions so the user must sign in again.
func (s *Store) ChangeLocalPassword(ctx context.Context, caller auth.Principal, oldPassword, newPassword string) error {
	var pw controldb.UserPasswordRecord
	err := s.gdb.WithContext(ctx).Where("user_id = ?", caller.UserID).First(&pw).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ValidationError{Msg: "该账号为 SSO 账号或未设置本地密码，无法修改本地密码"}
	}
	if err != nil {
		return err
	}
	if !VerifyLocalPassword(pw.PasswordHash, oldPassword) {
		return ValidationError{Msg: "原密码不正确"}
	}
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	newHash, err := HashLocalPassword(newPassword)
	if err != nil {
		return err
	}
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&controldb.UserPasswordRecord{}).
			Where("user_id = ?", caller.UserID).
			Updates(map[string]any{
				"password_hash": newHash,
				"updated_at_ms": time.Now().UnixMilli(),
			}).Error; err != nil {
			return err
		}
		return revokeUserSessionsTx(tx, caller.UserID, RevokeReasonPasswordChanged)
	})
}

// SetLocalPasswordAdmin lets an administrator set or reset the local password of an existing
// user (SSO-only users may be given one). All of the user's sessions are revoked.
func (s *Store) SetLocalPasswordAdmin(ctx context.Context, userID, newPassword string) error {
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	cleanID := strings.TrimSpace(userID)
	if cleanID == "" {
		return ValidationError{Msg: "user_id is required"}
	}
	var n int64
	if err := s.gdb.WithContext(ctx).Model(&controldb.UserRecord{}).
		Where("user_id = ?", cleanID).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return ErrLocalUserNotFound
	}
	newHash, err := HashLocalPassword(newPassword)
	if err != nil {
		return err
	}
	nowMs := time.Now().UnixMilli()
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"password_hash", "updated_at_ms"}),
		}).Create(&controldb.UserPasswordRecord{
			UserID:       cleanID,
			PasswordHash: newHash,
			CreatedAtMs:  nowMs,
			UpdatedAtMs:  nowMs,
		}).Error; err != nil {
			return err
		}
		return revokeUserSessionsTx(tx, cleanID, RevokeReasonPasswordChanged)
	})
}

// --- Platform Admin User Controls ---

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

// SetUserAdminControl updates the disabled / admin flags of an existing user.
// Disabling a user revokes all of their sessions.
func (s *Store) SetUserAdminControl(ctx context.Context, userID string, disabled, isAdmin *bool) error {
	cleanID := strings.TrimSpace(userID)
	var usr controldb.UserRecord
	if err := s.gdb.WithContext(ctx).Where("user_id = ?", cleanID).First(&usr).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrLocalUserNotFound
		}
		return err
	}
	updates := map[string]any{"updated_at_ms": time.Now().UnixMilli()}
	if disabled != nil {
		updates["disabled"] = boolToInt(*disabled)
	}
	if isAdmin != nil {
		updates["is_admin"] = boolToInt(*isAdmin)
	}
	return s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&controldb.UserRecord{}).
			Where("user_id = ?", cleanID).
			Updates(updates).Error; err != nil {
			return err
		}
		if disabled != nil && *disabled {
			return revokeUserSessionsTx(tx, cleanID, RevokeReasonUserDisabled)
		}
		return nil
	})
}

// TouchLogin records a successful login for an existing user.
func (s *Store) TouchLogin(ctx context.Context, userID string) error {
	nowMs := time.Now().UnixMilli()
	return s.gdb.WithContext(ctx).Model(&controldb.UserRecord{}).
		Where("user_id = ?", userID).
		Updates(map[string]any{"last_login_at_ms": nowMs}).Error
}

type adminUserRow struct {
	UserID           string `gorm:"column:user_id"`
	Username         string `gorm:"column:username"`
	DisplayName      string `gorm:"column:display_name"`
	Email            string `gorm:"column:email"`
	BotCount         int    `gorm:"column:bot_count"`
	SessionCount     int    `gorm:"column:session_count"`
	Disabled         int    `gorm:"column:disabled"`
	IsAdmin          int    `gorm:"column:is_admin"`
	HasBYOK          int    `gorm:"column:has_byok"`
	HasLocalPassword int    `gorm:"column:has_local_password"`
	HasSSO           int    `gorm:"column:has_sso"`
	DefaultModel     string `gorm:"column:default_model"`
	LastLoginAtMs    int64  `gorm:"column:last_login_at_ms"`
	UpdatedAtMs      int64  `gorm:"column:greatest_ts"`
}

// deriveAuthSource computes the login source from credential rows instead of storing it.
func deriveAuthSource(hasLocalPassword, hasSSO bool) string {
	switch {
	case hasLocalPassword && hasSSO:
		return "hybrid"
	case hasLocalPassword:
		return "local"
	case hasSSO:
		return "sso"
	default:
		return ""
	}
}

// ListUsersAdmin lists every user from the `users` table. Bot and session counts are
// per-user aggregates on the business tables; auth_source is derived from credentials.
func (s *Store) ListUsersAdmin(ctx context.Context) ([]AdminUserSummary, error) {
	query := `SELECT u.user_id,
			u.username,
			u.display_name,
			u.email,
			COALESCE((SELECT COUNT(*) FROM bots b WHERE b.user_id = u.user_id), 0) AS bot_count,
			COALESCE((SELECT COUNT(*) FROM agent_sessions se WHERE se.user_id = u.user_id), 0) AS session_count,
			u.disabled,
			u.is_admin,
			CASE WHEN lc.api_key_cipher IS NOT NULL AND lc.api_key_cipher <> '' AND lc.enabled <> 0 THEN 1 ELSE 0 END AS has_byok,
			CASE WHEN EXISTS (SELECT 1 FROM user_passwords up WHERE up.user_id = u.user_id) THEN 1 ELSE 0 END AS has_local_password,
			CASE WHEN EXISTS (SELECT 1 FROM user_identities ui WHERE ui.user_id = u.user_id) THEN 1 ELSE 0 END AS has_sso,
			COALESCE(lc.default_model, '') AS default_model,
			u.last_login_at_ms,
			CASE WHEN COALESCE(lc.updated_at_ms, 0) > u.updated_at_ms THEN lc.updated_at_ms ELSE u.updated_at_ms END AS greatest_ts
		FROM users u
		LEFT JOIN user_llm_configs lc ON lc.user_id = u.user_id
		ORDER BY greatest_ts DESC`

	var rows []adminUserRow
	if err := s.gdb.WithContext(ctx).Raw(query).Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]AdminUserSummary, 0, len(rows))
	for _, r := range rows {
		hasPw := r.HasLocalPassword != 0
		hasSSO := r.HasSSO != 0
		out = append(out, AdminUserSummary{
			UserID:           r.UserID,
			Username:         r.Username,
			DisplayName:      r.DisplayName,
			Email:            r.Email,
			AuthSource:       deriveAuthSource(hasPw, hasSSO),
			BotCount:         r.BotCount,
			SessionCount:     r.SessionCount,
			Disabled:         r.Disabled != 0,
			IsAdmin:          r.IsAdmin != 0,
			HasBYOK:          r.HasBYOK != 0,
			HasLocalPassword: hasPw,
			DefaultModel:     r.DefaultModel,
			LastLoginAtMs:    r.LastLoginAtMs,
			UpdatedAtMs:      r.UpdatedAtMs,
		})
	}
	return out, nil
}

// DeleteUserData removes a user and its business rows. The credential, SSO binding and
// session rows are removed by ON DELETE CASCADE when the `users` row is deleted.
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
			&controldb.UserRecord{},
		}
		for _, m := range modelsByUser {
			if err := tx.Where("user_id = ?", userID).Delete(m).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
