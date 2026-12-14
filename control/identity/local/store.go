// Package localauth manages local PBKDF2 username/password accounts and
// platform tenant user admin controls (disable, admin promotion, user cleanup).
package localauth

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

	"github.com/curu-labs/vbot-controld/control/storage/migrations"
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
	OrgID       string `json:"org_id"`
	Username    string `json:"username"`
	IsAdmin     bool   `json:"is_admin"`
	Disabled    bool   `json:"disabled"`
	CreatedAtMs int64  `json:"created_at_ms"`
	UpdatedAtMs int64  `json:"updated_at_ms"`
}

type AdminUserSummary struct {
	OrgID            string `json:"org_id"`
	UserID           string `json:"user_id"`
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

// Store persists local password accounts and tenant-wide admin control flags.
type Store struct {
	db       *sql.DB
	postgres bool
}

func NewStore(db *sql.DB, postgres bool) (*Store, error) {
	if db == nil {
		return nil, errors.New("localauth store requires non-nil *sql.DB")
	}
	if err := migrations.Apply(db, postgres); err != nil {
		return nil, err
	}
	return &Store{db: db, postgres: postgres}, nil
}

func (s *Store) rebind(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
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
func (s *Store) CreateLocalAccount(ctx context.Context, orgID, username, password string, isAdmin bool) (LocalAccount, error) {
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
func (s *Store) BootstrapLocalAdmin(ctx context.Context, orgID, username, password string) (bool, error) {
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

// AuthenticateLocalAccount verifies username & password in `orgID`; returns `ErrLocalAuthFailed` on any mismatch or disabled status.
func (s *Store) AuthenticateLocalAccount(ctx context.Context, orgID, username, password string) (LocalAccount, error) {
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

func (s *Store) HasLocalPassword(ctx context.Context, caller tenant.Principal) bool {
	var hash string
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT pass_hash FROM local_accounts WHERE org_id = ? AND username_lower = ?`),
		caller.OrgID, strings.ToLower(strings.TrimSpace(caller.UserID)),
	).Scan(&hash)
	return err == nil && hash != ""
}

// ChangeLocalPassword verifies `oldPassword` and updates to `newPassword` (`>= 6` chars).
func (s *Store) ChangeLocalPassword(ctx context.Context, caller tenant.Principal, oldPassword, newPassword string) error {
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
func (s *Store) SetLocalPasswordAdmin(ctx context.Context, orgID, userID, newPassword string) error {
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

// --- Platform Admin User Controls (`0004-admin` parity) ---

func (s *Store) IsUserDisabled(ctx context.Context, caller tenant.Principal) bool {
	var dis int
	if err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT disabled FROM users WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&dis); err == nil {
		return dis != 0
	}
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT disabled FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&dis)
	return err == nil && dis != 0
}

func (s *Store) IsUserAdmin(ctx context.Context, caller tenant.Principal) bool {
	var adm int
	if err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT is_admin FROM users WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&adm); err == nil {
		return adm != 0
	}
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT is_admin FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
		caller.OrgID, caller.UserID,
	).Scan(&adm)
	return err == nil && adm != 0
}

func (s *Store) SetUserAdminControl(ctx context.Context, orgID, userID string, disabled, isAdmin *bool) error {
	var curDis, curAdm int
	if err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT disabled, is_admin FROM users WHERE org_id = ? AND user_id = ?`),
		orgID, userID,
	).Scan(&curDis, &curAdm); err != nil {
		_ = s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT disabled, is_admin FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
			orgID, userID,
		).Scan(&curDis, &curAdm)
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
	nowMs := time.Now().UnixMilli()
	if _, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO user_admin_controls (org_id, user_id, disabled, is_admin, updated_at_ms)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (org_id, user_id) DO UPDATE SET
				disabled = EXCLUDED.disabled,
				is_admin = EXCLUDED.is_admin,
				updated_at_ms = EXCLUDED.updated_at_ms`),
		orgID, userID, curDis, curAdm, nowMs,
	); err != nil {
		return err
	}
	if err := s.upsertUserControlSync(ctx, orgID, userID, curDis != 0, curAdm != 0, ""); err != nil {
		return err
	}
	if disabled != nil && *disabled {
		_, _ = s.RevokeUserSessions(ctx, orgID, userID)
	}
	return nil
}

func (s *Store) ListTenantUsersAdmin(ctx context.Context) ([]AdminUserSummary, error) {
	return s.ListUsersForOrgAdmin(ctx, "")
}

// ListUsersForOrgAdmin lists users from the authoritative `users` directory
// (merged with any legacy rows), strictly scoped to `orgID` when non-empty.
func (s *Store) ListUsersForOrgAdmin(ctx context.Context, orgID string) ([]AdminUserSummary, error) {
	orgFilter := strings.TrimSpace(orgID)
	whereClause := ""
	var args []any
	if orgFilter != "" {
		whereClause = "WHERE u.org_id = ?"
		args = append(args, orgFilter)
	}
	query := `SELECT u.org_id, u.user_id,
			COALESCE(usr.display_name, ''),
			COALESCE(usr.email, ''),
			COALESCE(usr.department, ''),
			COALESCE(usr.auth_source, ''),
			COALESCE((SELECT COUNT(*) FROM bots b WHERE b.org_id = u.org_id AND b.user_id = u.user_id), 0) AS bot_count,
			COALESCE((SELECT COUNT(*) FROM agent_sessions se WHERE se.org_id = u.org_id AND se.user_id = u.user_id), 0) AS session_count,
			COALESCE(usr.disabled, ac.disabled, 0),
			COALESCE(usr.is_admin, ac.is_admin, 0),
			CASE WHEN lc.api_key_cipher IS NOT NULL AND lc.api_key_cipher <> '' AND lc.enabled <> 0 THEN 1 ELSE 0 END,
			CASE WHEN la.pass_hash IS NOT NULL AND la.pass_hash <> '' THEN 1 ELSE 0 END,
			COALESCE(lc.default_model, ''),
			COALESCE(usr.last_login_at_ms, 0),
			GREATEST_TS
		FROM (
			SELECT org_id, user_id, MAX(updated_at_ms) AS GREATEST_TS FROM (
				SELECT org_id, user_id, updated_at_ms FROM users
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM bots
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM agent_sessions
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM user_llm_configs
				UNION ALL
				SELECT org_id, user_id, updated_at_ms FROM user_admin_controls
				UNION ALL
				SELECT org_id, username AS user_id, updated_at_ms FROM local_accounts
			) combined GROUP BY org_id, user_id
		) u
		LEFT JOIN users usr ON usr.org_id = u.org_id AND usr.user_id = u.user_id
		LEFT JOIN user_admin_controls ac ON ac.org_id = u.org_id AND ac.user_id = u.user_id
		LEFT JOIN user_llm_configs lc ON lc.org_id = u.org_id AND lc.user_id = u.user_id
		LEFT JOIN local_accounts la ON la.org_id = u.org_id AND la.username_lower = LOWER(u.user_id)
		` + whereClause + `
		ORDER BY u.GREATEST_TS DESC`

	rows, err := s.db.QueryContext(ctx, s.rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AdminUserSummary{}
	for rows.Next() {
		var item AdminUserSummary
		var disInt, admInt, byokInt, localPassInt int
		if err := rows.Scan(
			&item.OrgID, &item.UserID, &item.DisplayName, &item.Email, &item.Department, &item.AuthSource,
			&item.BotCount, &item.SessionCount,
			&disInt, &admInt, &byokInt, &localPassInt, &item.DefaultModel, &item.LastLoginAtMs, &item.UpdatedAtMs,
		); err != nil {
			return nil, err
		}
		item.Disabled = disInt != 0
		item.IsAdmin = admInt != 0
		item.HasBYOK = byokInt != 0
		item.HasLocalPassword = localPassInt != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) DeleteTenantUserData(ctx context.Context, orgID, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM bot_app_grants WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM app_connections WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM user_llm_configs WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM user_admin_controls WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM user_identities WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM auth_sessions WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM users WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM cursor_sessions WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM cursor_pending_logins WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM oauth_state_tickets WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM oauth_device_flows WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM feishu_bind_codes WHERE org_id = ? AND user_id = ?`,
		`DELETE FROM feishu_qr_scans WHERE org_id = ? AND user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, s.rebind(q), orgID, userID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM local_accounts WHERE org_id = ? AND username_lower = LOWER(?)`), orgID, userID); err != nil {
		return err
	}
	return tx.Commit()
}
