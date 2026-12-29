package localauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
)

var ErrUserDisabled = errors.New("账号已被管理员禁用")

// maxUsernameSuffixAttempts bounds the `name-2`, `name-3`, ... search for a free username.
const maxUsernameSuffixAttempts = 50

// maxExternalProvisionAttempts bounds retries when concurrent first logins race on unique indexes.
const maxExternalProvisionAttempts = 5

// UserRecord is the Go view of a row in the authoritative `users` table.
type UserRecord struct {
	UserID        string `json:"user_id"`
	Username      string `json:"username,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	Email         string `json:"email,omitempty"`
	IsAdmin       bool   `json:"is_admin"`
	Disabled      bool   `json:"disabled"`
	CreatedAtMs   int64  `json:"created_at_ms"`
	UpdatedAtMs   int64  `json:"updated_at_ms"`
	LastLoginAtMs int64  `json:"last_login_at_ms,omitempty"`
}

func fromDBUserRecord(r controldb.UserRecord) UserRecord {
	return UserRecord{
		UserID:        r.UserID,
		Username:      r.Username,
		DisplayName:   r.DisplayName,
		Email:         r.Email,
		IsAdmin:       r.IsAdmin != 0,
		Disabled:      r.Disabled != 0,
		CreatedAtMs:   r.CreatedAtMs,
		UpdatedAtMs:   r.UpdatedAtMs,
		LastLoginAtMs: r.LastLoginAtMs,
	}
}

// ExternalIdentityInput is the identity verified by an external enterprise IdP (OIDC / IAM).
type ExternalIdentityInput struct {
	Issuer       string // OIDC `iss` (normalized by NormalizeIssuer)
	Subject      string // immutable IdP `sub`
	ProviderName string // display name of the IdP; not part of the key
	Username     string
	DisplayName  string
	Email        string
}

// NormalizeIssuer trims whitespace and a trailing slash so the same issuer always maps to one key.
func NormalizeIssuer(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/")
}

// ResolveOrProvisionExternalUser maps an external `(issuer, subject)` to a `user_id`.
//
// It never merges an external identity into an existing user by name: the binding is only
// looked up by `(issuer, subject)`. A new external identity creates a new `users` row with a
// fresh UUIDv7. If the proposed username or email collides with another user, a username gets
// a numeric suffix and an email is left unclaimed (both logged), so a legitimate login is not blocked.
func (s *Store) ResolveOrProvisionExternalUser(ctx context.Context, in ExternalIdentityInput) (UserRecord, error) {
	issuer := NormalizeIssuer(in.Issuer)
	subject := strings.TrimSpace(in.Subject)
	if issuer == "" || subject == "" {
		return UserRecord{}, ValidationError{Msg: "external identity issuer and subject are required"}
	}
	username := strings.TrimSpace(in.Username)
	if username == "" {
		username = subject
	}
	rawDisplayName := strings.TrimSpace(in.DisplayName)
	displayName := rawDisplayName
	if displayName == "" {
		displayName = username
	}
	email := strings.TrimSpace(in.Email)
	providerName := strings.TrimSpace(in.ProviderName)
	nowMs := time.Now().UnixMilli()

	var resolved UserRecord
	var err error
	// Concurrent first logins for the same (issuer, subject) or colliding usernames can lose the
	// unique-key race; bounded retries let losers converge on the committed binding or next free suffix.
	for attempt := 0; attempt < maxExternalProvisionAttempts; attempt++ {
		resolved = UserRecord{}
		err = s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var idRec controldb.UserIdentityRecord
			err := tx.Where("issuer = ? AND subject = ?", issuer, subject).First(&idRec).Error
			switch {
			case err == nil:
				rec, rerr := refreshBoundExternalUserTx(tx, idRec.UserID, username, rawDisplayName, email, nowMs)
				if rerr != nil {
					return rerr
				}
				if err := tx.Model(&controldb.UserIdentityRecord{}).
					Where("issuer = ? AND subject = ?", issuer, subject).
					Updates(map[string]any{
						"provider_name":     providerName,
						"external_username": username,
						"email":             email,
						"last_login_at_ms":  nowMs,
						"updated_at_ms":     nowMs,
					}).Error; err != nil {
					return err
				}
				resolved = rec
				return nil
			case errors.Is(err, gorm.ErrRecordNotFound):
				rec, perr := provisionExternalUserTx(tx, username, displayName, email, nowMs)
				if perr != nil {
					return perr
				}
				if err := tx.Create(&controldb.UserIdentityRecord{
					Issuer:           issuer,
					Subject:          subject,
					UserID:           rec.UserID,
					ProviderName:     providerName,
					ExternalUsername: username,
					Email:            email,
					LastLoginAtMs:    nowMs,
					CreatedAtMs:      nowMs,
					UpdatedAtMs:      nowMs,
				}).Error; err != nil {
					return err
				}
				resolved = rec
				return nil
			default:
				return err
			}
		})
		if err == nil || errors.Is(err, ErrUserDisabled) || IsValidationError(err) {
			break
		}
	}
	if err != nil {
		return UserRecord{}, err
	}
	return resolved, nil
}

// refreshBoundExternalUserTx updates the profile snapshot of an already-bound user.
// Username and email are only written when they do not collide with another user.
func refreshBoundExternalUserTx(tx *gorm.DB, userID, username, displayName, email string, nowMs int64) (UserRecord, error) {
	var usr controldb.UserRecord
	if err := tx.Where("user_id = ?", userID).First(&usr).Error; err != nil {
		return UserRecord{}, err
	}
	if usr.Disabled != 0 {
		return UserRecord{}, ErrUserDisabled
	}
	updates := map[string]any{
		"last_login_at_ms": nowMs,
		"updated_at_ms":    nowMs,
	}
	// IdPs may omit the name on some logins; keep the stored display name in that case.
	if displayName != "" {
		updates["display_name"] = displayName
	}
	if lower := strings.ToLower(username); lower != usr.UsernameLower {
		if free, err := lowerValueFreeTx(tx, "username_lower", lower, userID); err != nil {
			return UserRecord{}, err
		} else if free {
			updates["username"] = username
			updates["username_lower"] = lower
		} else {
			slog.Warn("sso username collides with another user; keeping existing username", "user_id", userID, "username", username)
		}
	}
	if email != "" && strings.ToLower(email) != usr.EmailLower {
		if free, err := lowerValueFreeTx(tx, "email_lower", strings.ToLower(email), userID); err != nil {
			return UserRecord{}, err
		} else if free {
			updates["email"] = email
			updates["email_lower"] = strings.ToLower(email)
		} else {
			slog.Warn("sso email collides with another user; keeping existing email", "user_id", userID)
		}
	}
	if err := tx.Model(&controldb.UserRecord{}).Where("user_id = ?", userID).Updates(updates).Error; err != nil {
		return UserRecord{}, err
	}
	if err := tx.Where("user_id = ?", userID).First(&usr).Error; err != nil {
		return UserRecord{}, err
	}
	return fromDBUserRecord(usr), nil
}

// provisionExternalUserTx creates a new `users` row for a first-time external identity.
func provisionExternalUserTx(tx *gorm.DB, username, displayName, email string, nowMs int64) (UserRecord, error) {
	name, err := pickFreeUsernameTx(tx, username)
	if err != nil {
		return UserRecord{}, err
	}
	userID, err := newUserID()
	if err != nil {
		return UserRecord{}, err
	}
	storedEmail, emailLower := "", ""
	if email != "" {
		if free, ferr := lowerValueFreeTx(tx, "email_lower", strings.ToLower(email), ""); ferr != nil {
			return UserRecord{}, ferr
		} else if free {
			storedEmail, emailLower = email, strings.ToLower(email)
		} else {
			slog.Warn("sso email collides with another user; not claiming it", "username", name)
		}
	}
	rec := controldb.UserRecord{
		UserID:        userID,
		Username:      name,
		UsernameLower: strings.ToLower(name),
		DisplayName:   displayName,
		Email:         storedEmail,
		EmailLower:    emailLower,
		CreatedAtMs:   nowMs,
		UpdatedAtMs:   nowMs,
		LastLoginAtMs: nowMs,
	}
	if err := tx.Create(&rec).Error; err != nil {
		return UserRecord{}, err
	}
	if name != username {
		slog.Warn("sso username collides with an existing user; assigned suffixed username", "requested", username, "assigned", name)
	}
	return fromDBUserRecord(rec), nil
}

// pickFreeUsernameTx returns `base` or the first free `base-N` (N >= 2).
func pickFreeUsernameTx(tx *gorm.DB, base string) (string, error) {
	for i := 1; i <= maxUsernameSuffixAttempts; i++ {
		candidate := base
		if i > 1 {
			candidate = fmt.Sprintf("%s-%d", base, i)
		}
		free, err := lowerValueFreeTx(tx, "username_lower", strings.ToLower(candidate), "")
		if err != nil {
			return "", err
		}
		if free {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no free username for %q after %d attempts", base, maxUsernameSuffixAttempts)
}

// lowerValueFreeTx reports whether no user other than `exceptUserID` holds `value` in `column`.
func lowerValueFreeTx(tx *gorm.DB, column, value, exceptUserID string) (bool, error) {
	var n int64
	err := tx.Model(&controldb.UserRecord{}).
		Where(column+" = ? AND user_id <> ?", value, exceptUserID).
		Count(&n).Error
	return n == 0, err
}

// GetUser looks up a user from the authoritative `users` table.
func (s *Store) GetUser(ctx context.Context, userID string) (UserRecord, bool, error) {
	return getUserGORM(s.gdb.WithContext(ctx), userID)
}

// AuthSourceOf derives the login source of a user from credential rows:
// "local", "sso", "hybrid", or "" when the user has neither.
func (s *Store) AuthSourceOf(ctx context.Context, userID string) string {
	var pwCount, ssoCount int64
	gdb := s.gdb.WithContext(ctx)
	gdb.Model(&controldb.UserPasswordRecord{}).Where("user_id = ?", userID).Count(&pwCount)
	gdb.Model(&controldb.UserIdentityRecord{}).Where("user_id = ?", userID).Count(&ssoCount)
	return deriveAuthSource(pwCount > 0, ssoCount > 0)
}

func getUserGORM(gdb *gorm.DB, userID string) (UserRecord, bool, error) {
	var rec controldb.UserRecord
	err := gdb.Where("user_id = ?", userID).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return UserRecord{}, false, nil
	}
	if err != nil {
		return UserRecord{}, false, err
	}
	return fromDBUserRecord(rec), true, nil
}
