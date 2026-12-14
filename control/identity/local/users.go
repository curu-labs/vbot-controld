package localauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrUserDisabled = errors.New("账号已被管理员禁用")

// UserRecord represents a canonical row in the authoritative `users` directory.
type UserRecord struct {
	OrgID         string `json:"org_id"`
	UserID        string `json:"user_id"`
	Username      string `json:"username,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Email         string `json:"email,omitempty"`
	Department    string `json:"department,omitempty"`
	AuthSource    string `json:"auth_source,omitempty"`
	IsAdmin       bool   `json:"is_admin"`
	Disabled      bool   `json:"disabled"`
	CreatedAtMs   int64  `json:"created_at_ms"`
	UpdatedAtMs   int64  `json:"updated_at_ms"`
	LastLoginAtMs int64  `json:"last_login_at_ms,omitempty"`
}

// ExternalIdentityInput captures the verified identity returned by an external
// enterprise IdP (OIDC / internal IAM) before binding it to a permanent user_id.
type ExternalIdentityInput struct {
	Provider        string
	Subject         string // immutable IdP subject or employee ID
	OrgID           string // fixed enterprise org_id
	PreferredUserID string // human-friendly initial user_id when first provisioning
	Username        string
	DisplayName     string
	Email           string
	Department      string
}

// ResolveOrProvisionExternalUser maps an immutable external `(provider, subject)`
// to a permanent `(org_id, user_id)` in `users` + `user_identities`.
//
// Once bound, changing email, username, display name, or department in the
// enterprise IAM updates profile attributes on `users` without changing `user_id`
// or `org_id`, eliminating identity drift and orphaned bots/machines.
// Disabled accounts are rejected before any session or JWT is minted.
func (s *Store) ResolveOrProvisionExternalUser(ctx context.Context, in ExternalIdentityInput) (UserRecord, error) {
	provider := strings.ToLower(strings.TrimSpace(in.Provider))
	if provider == "" {
		provider = "oidc"
	}
	subject := strings.TrimSpace(in.Subject)
	if subject == "" {
		subject = strings.TrimSpace(in.PreferredUserID)
	}
	if subject == "" {
		return UserRecord{}, ValidationError{Msg: "external identity subject is required"}
	}
	org := strings.TrimSpace(in.OrgID)
	if org == "" {
		org = "default"
	}
	preferred := strings.TrimSpace(in.PreferredUserID)
	if preferred == "" {
		preferred = subject
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = preferred
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = username
	}
	email := strings.TrimSpace(in.Email)
	dept := strings.TrimSpace(in.Department)
	nowMs := time.Now().UnixMilli()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return UserRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Check existing immutable external identity binding.
	var boundOrg, boundUser string
	err = tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT org_id, user_id FROM user_identities WHERE provider = ? AND subject = ?`),
		provider, subject,
	).Scan(&boundOrg, &boundUser)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, err
	}
	if err == nil && boundOrg != "" && boundUser != "" {
		rec, found, gerr := s.getUserTx(ctx, tx, boundOrg, boundUser)
		if gerr != nil {
			return UserRecord{}, gerr
		}
		if found && rec.Disabled {
			return UserRecord{}, ErrUserDisabled
		}
		if !found {
			// Rehydrate user row if binding existed without users row.
			rec = UserRecord{
				OrgID:         boundOrg,
				UserID:        boundUser,
				Username:      username,
				DisplayName:   displayName,
				Email:         email,
				Department:    dept,
				AuthSource:    "sso",
				CreatedAtMs:   nowMs,
				UpdatedAtMs:   nowMs,
				LastLoginAtMs: nowMs,
			}
			if err := s.insertUserTx(ctx, tx, rec); err != nil {
				return UserRecord{}, err
			}
		} else {
			if displayName != "" {
				rec.DisplayName = displayName
			}
			if email != "" {
				rec.Email = email
			}
			if dept != "" {
				rec.Department = dept
			}
			if username != "" {
				rec.Username = username
			}
			rec.UpdatedAtMs = nowMs
			rec.LastLoginAtMs = nowMs
			if _, err := tx.ExecContext(
				ctx,
				s.rebind(`UPDATE users
					SET username = ?, display_name = ?, email = ?, department = ?,
					    updated_at_ms = ?, last_login_at_ms = ?
					WHERE org_id = ? AND user_id = ?`),
				rec.Username, rec.DisplayName, rec.Email, rec.Department,
				nowMs, nowMs, rec.OrgID, rec.UserID,
			); err != nil {
				return UserRecord{}, err
			}
		}
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE user_identities
				SET external_username = ?, email = ?, department = ?, updated_at_ms = ?
				WHERE provider = ? AND subject = ?`),
			username, email, dept, nowMs, provider, subject,
		); err != nil {
			return UserRecord{}, err
		}
		if err := tx.Commit(); err != nil {
			return UserRecord{}, err
		}
		return rec, nil
	}

	// 2. First time seeing (provider, subject): check whether the canonical user
	// already exists in the single enterprise org (e.g. pre-created or local user).
	existing, found, err := s.getUserTx(ctx, tx, org, preferred)
	if err != nil {
		return UserRecord{}, err
	}
	var rec UserRecord
	if found {
		if existing.Disabled {
			return UserRecord{}, ErrUserDisabled
		}
		rec = existing
		if rec.AuthSource == "local" {
			rec.AuthSource = "hybrid"
		} else if rec.AuthSource == "" {
			rec.AuthSource = "sso"
		}
		if displayName != "" {
			rec.DisplayName = displayName
		}
		if email != "" {
			rec.Email = email
		}
		if dept != "" {
			rec.Department = dept
		}
		if rec.Username == "" {
			rec.Username = username
		}
		rec.UpdatedAtMs = nowMs
		rec.LastLoginAtMs = nowMs
		if _, err := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE users
				SET username = ?, display_name = ?, email = ?, department = ?, auth_source = ?,
				    updated_at_ms = ?, last_login_at_ms = ?
				WHERE org_id = ? AND user_id = ?`),
			rec.Username, rec.DisplayName, rec.Email, rec.Department, rec.AuthSource,
			nowMs, nowMs, rec.OrgID, rec.UserID,
		); err != nil {
			return UserRecord{}, err
		}
	} else {
		// Honor any pre-existing user_admin_controls flag (e.g. pre-disabled or pre-promoted admin).
		var ctrlDis, ctrlAdm int
		_ = tx.QueryRowContext(
			ctx,
			s.rebind(`SELECT disabled, is_admin FROM user_admin_controls WHERE org_id = ? AND user_id = ?`),
			org, preferred,
		).Scan(&ctrlDis, &ctrlAdm)
		if ctrlDis != 0 {
			return UserRecord{}, ErrUserDisabled
		}
		rec = UserRecord{
			OrgID:         org,
			UserID:        preferred,
			Username:      username,
			DisplayName:   displayName,
			Email:         email,
			Department:    dept,
			AuthSource:    "sso",
			IsAdmin:       ctrlAdm != 0,
			Disabled:      false,
			CreatedAtMs:   nowMs,
			UpdatedAtMs:   nowMs,
			LastLoginAtMs: nowMs,
		}
		if err := s.insertUserTx(ctx, tx, rec); err != nil {
			return UserRecord{}, err
		}
	}

	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO user_identities (
			provider, subject, org_id, user_id, external_username, email, department, created_at_ms, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		provider, subject, rec.OrgID, rec.UserID, username, email, dept, nowMs, nowMs,
	); err != nil {
		return UserRecord{}, err
	}

	if err := tx.Commit(); err != nil {
		return UserRecord{}, err
	}
	return rec, nil
}

// GetUser looks up a user from the authoritative `users` table.
func (s *Store) GetUser(ctx context.Context, orgID, userID string) (UserRecord, bool, error) {
	return s.getUserQuery(ctx, s.db, orgID, userID)
}

func (s *Store) getUserTx(ctx context.Context, tx *sql.Tx, orgID, userID string) (UserRecord, bool, error) {
	return s.getUserQuery(ctx, tx, orgID, userID)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) getUserQuery(ctx context.Context, qr queryRower, orgID, userID string) (UserRecord, bool, error) {
	var rec UserRecord
	var admInt, disInt int
	err := qr.QueryRowContext(
		ctx,
		s.rebind(`SELECT org_id, user_id, username, display_name, email, department, auth_source,
				is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
			FROM users WHERE org_id = ? AND user_id = ?`),
		orgID, userID,
	).Scan(
		&rec.OrgID, &rec.UserID, &rec.Username, &rec.DisplayName, &rec.Email, &rec.Department,
		&rec.AuthSource, &admInt, &disInt, &rec.CreatedAtMs, &rec.UpdatedAtMs, &rec.LastLoginAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, false, nil
	}
	if err != nil {
		return UserRecord{}, false, err
	}
	rec.IsAdmin = admInt != 0
	rec.Disabled = disInt != 0
	return rec, true, nil
}

func (s *Store) insertUserTx(ctx context.Context, tx *sql.Tx, rec UserRecord) error {
	admInt, disInt := 0, 0
	if rec.IsAdmin {
		admInt = 1
	}
	if rec.Disabled {
		disInt = 1
	}
	_, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO users (
			org_id, user_id, username, display_name, email, department, auth_source,
			is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		rec.OrgID, rec.UserID, rec.Username, rec.DisplayName, rec.Email, rec.Department,
		rec.AuthSource, admInt, disInt, rec.CreatedAtMs, rec.UpdatedAtMs, rec.LastLoginAtMs,
	)
	return err
}

func (s *Store) upsertUserControlSync(ctx context.Context, orgID, userID string, disabled, isAdmin bool, authSource string) error {
	nowMs := time.Now().UnixMilli()
	admInt, disInt := 0, 0
	if isAdmin {
		admInt = 1
	}
	if disabled {
		disInt = 1
	}
	if strings.TrimSpace(authSource) == "" {
		authSource = "local"
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO users (
			org_id, user_id, username, display_name, email, department, auth_source,
			is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
		) VALUES (?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, 0)
		ON CONFLICT (org_id, user_id) DO UPDATE SET
			is_admin = EXCLUDED.is_admin,
			disabled = EXCLUDED.disabled,
			updated_at_ms = EXCLUDED.updated_at_ms`),
		orgID, userID, userID, userID, authSource, admInt, disInt, nowMs, nowMs,
	)
	return err
}

// TouchLocalLogin updates `last_login_at_ms` and ensures a `users` row exists for a local account.
func (s *Store) TouchLocalLogin(ctx context.Context, orgID, username string, isAdmin bool) error {
	nowMs := time.Now().UnixMilli()
	admInt := 0
	if isAdmin {
		admInt = 1
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO users (
			org_id, user_id, username, display_name, email, department, auth_source,
			is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
		) VALUES (?, ?, ?, ?, '', '', 'local', ?, 0, ?, ?, ?)
		ON CONFLICT (org_id, user_id) DO UPDATE SET
			last_login_at_ms = EXCLUDED.last_login_at_ms,
			updated_at_ms = EXCLUDED.updated_at_ms`),
		orgID, username, username, username, admInt, nowMs, nowMs, nowMs,
	)
	return err
}
