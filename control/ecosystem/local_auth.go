package ecosystem

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/tenant"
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

type LocalAccount struct {
	OrgID       string `json:"org_id"`
	Username    string `json:"username"`
	IsAdmin     bool   `json:"is_admin"`
	Disabled    bool   `json:"disabled"`
	CreatedAtMs int64  `json:"created_at_ms"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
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

// CreateLocalAccount creates a local username/password user in `orgID` and syncs `user_admin_controls`.
func (s *AppStore) CreateLocalAccount(ctx context.Context, orgID, username, password string, isAdmin bool) (LocalAccount, error) {
	org := strings.TrimSpace(orgID)
	if org == "" {
		org = "local"
	}
	cleanUser := strings.TrimSpace(username)
	if err := ValidateLocalUsername(cleanUser); err != nil {
		return LocalAccount{}, err
	}
	if err := ValidateLocalPassword(password); err != nil {
		return LocalAccount{}, err
	}
	lower := strings.ToLower(cleanUser)

	var existing string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT username FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
		org, lower,
	).Scan(&existing)
	if err == nil {
		return LocalAccount{}, ErrLocalUserExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return LocalAccount{}, err
	}

	passHash, err := HashLocalPassword(password)
	if err != nil {
		return LocalAccount{}, err
	}
	nowMs := time.Now().UnixMilli()
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO local_accounts (org_id, username_lower, username, pass_hash, created_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, ?, ?)`),
		org, lower, cleanUser, passHash, nowMs, nowMs,
	)
	if err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			return LocalAccount{}, ErrLocalUserExists
		}
		return LocalAccount{}, err
	}

	dis := false
	if err := s.SetUserAdminControl(ctx, org, cleanUser, &dis, &isAdmin); err != nil {
		return LocalAccount{}, err
	}
	return LocalAccount{
		OrgID:       org,
		Username:    cleanUser,
		IsAdmin:     isAdmin,
		Disabled:    false,
		CreatedAtMs: nowMs,
		UpdatedAtMs: nowMs,
	}, nil
}

// BootstrapLocalAdmin ensures the initial admin from `ADMIN_USERNAME` + `ADMIN_PASSWORD` exists on startup (`VBOT-9`).
func (s *AppStore) BootstrapLocalAdmin(ctx context.Context, orgID, username, password string) (bool, error) {
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return false, nil
	}
	org := strings.TrimSpace(orgID)
	if org == "" {
		org = "local"
	}
	_, err := s.CreateLocalAccount(ctx, org, cleanUser, password, true)
	if errors.Is(err, ErrLocalUserExists) {
		// Ensure existing bootstrap account retains admin privilege and updated password if rotated in env.
		var realUsername string
		_ = s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT username FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
			org, strings.ToLower(cleanUser),
		).Scan(&realUsername)
		if realUsername == "" {
			realUsername = cleanUser
		}
		if len(password) >= MinLocalPasswordLen {
			_ = s.SetLocalPasswordAdmin(ctx, org, realUsername, password)
		}
		adm := true
		dis := false
		_ = s.SetUserAdminControl(ctx, org, realUsername, &dis, &adm)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// AuthenticateLocalAccount verifies username & password in `orgID`; returns `ErrLocalAuthFailed` ("用户名或密码错误") on any mismatch or disabled status.
func (s *AppStore) AuthenticateLocalAccount(ctx context.Context, orgID, username, password string) (LocalAccount, error) {
	org := strings.TrimSpace(orgID)
	if org == "" {
		org = "local"
	}
	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" || password == "" {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	var acc LocalAccount
	var passHash string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT org_id, username, pass_hash, created_at_ms, updated_at_ms
			FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
		org, strings.ToLower(cleanUser),
	).Scan(&acc.OrgID, &acc.Username, &passHash, &acc.CreatedAtMs, &acc.UpdatedAtMs)
	if err != nil {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	if !VerifyLocalPassword(passHash, password) {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	prin := tenant.Principal{OrgID: acc.OrgID, UserID: acc.Username}
	if s.IsUserDisabled(ctx, prin) {
		return LocalAccount{}, ErrLocalAuthFailed
	}
	acc.IsAdmin = s.IsUserAdmin(ctx, prin)
	return acc, nil
}

func (s *AppStore) HasLocalPassword(ctx context.Context, caller tenant.Principal) bool {
	var hash string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT pass_hash FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
		caller.OrgID, strings.ToLower(strings.TrimSpace(caller.UserID)),
	).Scan(&hash)
	return err == nil && hash != ""
}

// ChangeLocalPassword verifies `oldPassword` and updates to `newPassword` (`>= 6` chars).
func (s *AppStore) ChangeLocalPassword(ctx context.Context, caller tenant.Principal, oldPassword, newPassword string) error {
	var passHash string
	lower := strings.ToLower(strings.TrimSpace(caller.UserID))
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT pass_hash FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
		caller.OrgID, lower,
	).Scan(&passHash)
	if errors.Is(err, sql.ErrNoRows) || passHash == "" {
		return ValidationError{Msg: "该账号为 SSO 账号或未设置本地密码，无法修改本地密码"}
	}
	if err != nil {
		return err
	}
	if !VerifyLocalPassword(passHash, oldPassword) {
		return ValidationError{Msg: "原密码不正确"}
	}
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	newHash, err := HashLocalPassword(newPassword)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE local_accounts SET pass_hash = ?, updated_at_ms = ? WHERE org_id = ? AND username_lower = ?`),
		newHash, time.Now().UnixMilli(), caller.OrgID, lower,
	)
	return err
}

// SetLocalPasswordAdmin allows an admin to set or reset a user's local password (`>= 6` chars).
func (s *AppStore) SetLocalPasswordAdmin(ctx context.Context, orgID, userID, newPassword string) error {
	if verr := ValidateLocalPassword(newPassword); verr != nil {
		return verr
	}
	org := strings.TrimSpace(orgID)
	if org == "" {
		org = "local"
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
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE local_accounts SET pass_hash = ?, updated_at_ms = ? WHERE org_id = ? AND username_lower = ?`),
		newHash, nowMs, org, lower,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if verr := ValidateLocalUsername(cleanUser); verr != nil {
			return verr
		}
		_, err = s.db.ExecContext(
			ctx,
			s.rebind(`INSERT INTO local_accounts (org_id, username_lower, username, pass_hash, created_at_ms, updated_at_ms)
				VALUES (?, ?, ?, ?, ?, ?)`),
			org, lower, cleanUser, newHash, nowMs, nowMs,
		)
		return err
	}
	return nil
}
