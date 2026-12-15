package localauth

import (
	"context"
	"errors"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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

func fromDBUserRecord(r controldb.UserRecord) UserRecord {
	return UserRecord{
		OrgID:         r.OrgID,
		UserID:        r.UserID,
		Username:      r.Username,
		DisplayName:   r.DisplayName,
		Email:         r.Email,
		Department:    r.Department,
		AuthSource:    r.AuthSource,
		IsAdmin:       r.IsAdmin != 0,
		Disabled:      r.Disabled != 0,
		CreatedAtMs:   r.CreatedAtMs,
		UpdatedAtMs:   r.UpdatedAtMs,
		LastLoginAtMs: r.LastLoginAtMs,
	}
}

func toDBUserRecord(r UserRecord) controldb.UserRecord {
	adm, dis := 0, 0
	if r.IsAdmin {
		adm = 1
	}
	if r.Disabled {
		dis = 1
	}
	return controldb.UserRecord{
		OrgID:         r.OrgID,
		UserID:        r.UserID,
		Username:      r.Username,
		DisplayName:   r.DisplayName,
		Email:         r.Email,
		Department:    r.Department,
		AuthSource:    r.AuthSource,
		IsAdmin:       adm,
		Disabled:      dis,
		CreatedAtMs:   r.CreatedAtMs,
		UpdatedAtMs:   r.UpdatedAtMs,
		LastLoginAtMs: r.LastLoginAtMs,
	}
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

	var resolved UserRecord
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// 1. Check existing immutable external identity binding.
		var idRec controldb.UserIdentityRecord
		err := tx.Where("provider = ? AND subject = ?", provider, subject).First(&idRec).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err == nil && idRec.OrgID != "" && idRec.UserID != "" {
			rec, found, gerr := getUserGORM(tx, idRec.OrgID, idRec.UserID)
			if gerr != nil {
				return gerr
			}
			if found && rec.Disabled {
				return ErrUserDisabled
			}
			if !found {
				rec = UserRecord{
					OrgID:         idRec.OrgID,
					UserID:        idRec.UserID,
					Username:      username,
					DisplayName:   displayName,
					Email:         email,
					Department:    dept,
					AuthSource:    "sso",
					CreatedAtMs:   nowMs,
					UpdatedAtMs:   nowMs,
					LastLoginAtMs: nowMs,
				}
				dbRec := toDBUserRecord(rec)
				if err := tx.Create(&dbRec).Error; err != nil {
					return err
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
				if err := tx.Model(&controldb.UserRecord{}).
					Where("org_id = ? AND user_id = ?", rec.OrgID, rec.UserID).
					Updates(map[string]any{
						"username":         rec.Username,
						"display_name":     rec.DisplayName,
						"email":            rec.Email,
						"department":       rec.Department,
						"updated_at_ms":    nowMs,
						"last_login_at_ms": nowMs,
					}).Error; err != nil {
					return err
				}
			}
			if err := tx.Model(&controldb.UserIdentityRecord{}).
				Where("provider = ? AND subject = ?", provider, subject).
				Updates(map[string]any{
					"external_username": username,
					"email":             email,
					"department":        dept,
					"updated_at_ms":     nowMs,
				}).Error; err != nil {
				return err
			}
			resolved = rec
			return nil
		}

		// 2. First time seeing (provider, subject): check whether the canonical user
		// already exists in the single enterprise org (e.g. pre-created or local user).
		existing, found, err := getUserGORM(tx, org, preferred)
		if err != nil {
			return err
		}
		var rec UserRecord
		if found {
			if existing.Disabled {
				return ErrUserDisabled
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
			if err := tx.Model(&controldb.UserRecord{}).
				Where("org_id = ? AND user_id = ?", rec.OrgID, rec.UserID).
				Updates(map[string]any{
					"username":         rec.Username,
					"display_name":     rec.DisplayName,
					"email":            rec.Email,
					"department":       rec.Department,
					"auth_source":      rec.AuthSource,
					"updated_at_ms":    nowMs,
					"last_login_at_ms": nowMs,
				}).Error; err != nil {
				return err
			}
		} else {
			var ctrl controldb.UserAdminControlRecord
			_ = tx.Select("disabled, is_admin").
				Where("org_id = ? AND user_id = ?", org, preferred).
				First(&ctrl).Error
			if ctrl.Disabled != 0 {
				return ErrUserDisabled
			}
			rec = UserRecord{
				OrgID:         org,
				UserID:        preferred,
				Username:      username,
				DisplayName:   displayName,
				Email:         email,
				Department:    dept,
				AuthSource:    "sso",
				IsAdmin:       ctrl.IsAdmin != 0,
				Disabled:      false,
				CreatedAtMs:   nowMs,
				UpdatedAtMs:   nowMs,
				LastLoginAtMs: nowMs,
			}
			dbRec := toDBUserRecord(rec)
			if err := tx.Create(&dbRec).Error; err != nil {
				return err
			}
		}

		newID := controldb.UserIdentityRecord{
			Provider:         provider,
			Subject:          subject,
			OrgID:            rec.OrgID,
			UserID:           rec.UserID,
			ExternalUsername: username,
			Email:            email,
			Department:       dept,
			CreatedAtMs:      nowMs,
			UpdatedAtMs:      nowMs,
		}
		if err := tx.Create(&newID).Error; err != nil {
			return err
		}
		resolved = rec
		return nil
	})
	if err != nil {
		return UserRecord{}, err
	}
	return resolved, nil
}

// GetUser looks up a user from the authoritative `users` table.
func (s *Store) GetUser(ctx context.Context, orgID, userID string) (UserRecord, bool, error) {
	return getUserGORM(s.gdb.WithContext(ctx), orgID, userID)
}

func getUserGORM(gdb *gorm.DB, orgID, userID string) (UserRecord, bool, error) {
	var rec controldb.UserRecord
	err := gdb.Where("org_id = ? AND user_id = ?", orgID, userID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return UserRecord{}, false, nil
	}
	if err != nil {
		return UserRecord{}, false, err
	}
	return fromDBUserRecord(rec), true, nil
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
	rec := controldb.UserRecord{
		OrgID:         orgID,
		UserID:        userID,
		Username:      userID,
		DisplayName:   userID,
		AuthSource:    authSource,
		IsAdmin:       admInt,
		Disabled:      disInt,
		CreatedAtMs:   nowMs,
		UpdatedAtMs:   nowMs,
		LastLoginAtMs: 0,
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"is_admin", "disabled", "updated_at_ms"}),
		}).
		Create(&rec).Error
}

// TouchLocalLogin updates `last_login_at_ms` and ensures a `users` row exists for a local account.
func (s *Store) TouchLocalLogin(ctx context.Context, orgID, username string, isAdmin bool) error {
	nowMs := time.Now().UnixMilli()
	admInt := 0
	if isAdmin {
		admInt = 1
	}
	rec := controldb.UserRecord{
		OrgID:         orgID,
		UserID:        username,
		Username:      username,
		DisplayName:   username,
		AuthSource:    "local",
		IsAdmin:       admInt,
		Disabled:      0,
		CreatedAtMs:   nowMs,
		UpdatedAtMs:   nowMs,
		LastLoginAtMs: nowMs,
	}
	return s.gdb.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "org_id"}, {Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"last_login_at_ms", "updated_at_ms"}),
		}).
		Create(&rec).Error
}
