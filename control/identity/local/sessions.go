package localauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
	"gorm.io/gorm"
)

const (
	DefaultAccessTokenTTL  = 24 * time.Hour
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
)

var (
	ErrSessionRevoked = errors.New("登录会话已失效或被吊销，请重新登录")
	ErrInvalidRefresh = errors.New("无效或已过期的刷新令牌")
)

// AuthSession represents a server-tracked, revocable user login session.
type AuthSession struct {
	SessionID    string `json:"session_id"`
	OrgID        string `json:"org_id"`
	UserID       string `json:"user_id"`
	AuthMethod   string `json:"auth_method"`
	UserAgent    string `json:"user_agent,omitempty"`
	CreatedAtMs  int64  `json:"created_at_ms"`
	LastUsedAtMs int64  `json:"last_used_at_ms"`
	ExpiresAtMs  int64  `json:"expires_at_ms"`
	RevokedAtMs  int64  `json:"revoked_at_ms,omitempty"`
}

func randomHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomOpaqueToken(prefix string, nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func hashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// CreateSession persists a revocable server-side session and returns the
// session ID (embedded in JWT `sid`) plus the one-time raw refresh token.
func (s *Store) CreateSession(ctx context.Context, orgID, userID, authMethod, userAgent string, ttl time.Duration) (sessionID, rawRefresh string, expiresAt time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultRefreshTokenTTL
	}
	if strings.TrimSpace(authMethod) == "" {
		authMethod = "sso"
	}
	sidHex, err := randomHexToken(12)
	if err != nil {
		return "", "", time.Time{}, err
	}
	sessionID = "sid_" + sidHex
	rawRefresh, err = randomOpaqueToken("vbrt_", 32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	expiresAt = now.Add(ttl)
	ua := strings.TrimSpace(userAgent)
	if len(ua) > 256 {
		ua = ua[:256]
	}

	_ = s.gdb.WithContext(ctx).Where("expires_at_ms < ?", nowMs).Delete(&controldb.AuthSessionRecord{}).Error
	rec := controldb.AuthSessionRecord{
		SessionID:    sessionID,
		OrgID:        strings.TrimSpace(orgID),
		UserID:       strings.TrimSpace(userID),
		AuthMethod:   authMethod,
		RefreshHash:  hashRefreshToken(rawRefresh),
		UserAgent:    ua,
		CreatedAtMs:  nowMs,
		LastUsedAtMs: nowMs,
		ExpiresAtMs:  expiresAt.UnixMilli(),
		RevokedAtMs:  0,
	}
	if err := s.gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		return "", "", time.Time{}, err
	}
	return sessionID, rawRefresh, expiresAt, nil
}

// IsSessionActive reports whether a server-tracked session exists, belongs to
// `(orgID, userID)`, has not been revoked, and has not expired.
func (s *Store) IsSessionActive(ctx context.Context, sessionID, orgID, userID string) (bool, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return true, nil
	}
	var rec controldb.AuthSessionRecord
	err := s.gdb.WithContext(ctx).
		Select("org_id, user_id, expires_at_ms, revoked_at_ms").
		Where("session_id = ?", sid).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rec.RevokedAtMs != 0 || rec.ExpiresAtMs <= time.Now().UnixMilli() {
		return false, nil
	}
	if rec.OrgID != orgID || rec.UserID != userID {
		return false, nil
	}
	return true, nil
}

// RotateRefreshToken atomically verifies a refresh token, checks the account is
// not disabled, rotates the refresh hash, extends session expiry, and returns
// the session + fresh refresh token.
func (s *Store) RotateRefreshToken(ctx context.Context, rawRefresh string, ttl time.Duration) (AuthSession, UserRecord, string, error) {
	trimmed := strings.TrimSpace(rawRefresh)
	if trimmed == "" {
		return AuthSession{}, UserRecord{}, "", ErrInvalidRefresh
	}
	if ttl <= 0 {
		ttl = DefaultRefreshTokenTTL
	}
	oldHash := hashRefreshToken(trimmed)
	nextRefresh, err := randomOpaqueToken("vbrt_", 32)
	if err != nil {
		return AuthSession{}, UserRecord{}, "", err
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	newExpMs := now.Add(ttl).UnixMilli()

	var sess AuthSession
	var userRec UserRecord
	var disabledSessionID string

	txErr := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rec controldb.AuthSessionRecord
		err := tx.Where("refresh_hash = ?", oldHash).First(&rec).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidRefresh
		}
		if err != nil {
			return err
		}
		if rec.RevokedAtMs != 0 || rec.ExpiresAtMs <= nowMs {
			return ErrSessionRevoked
		}

		uRec, found, uerr := getUserGORM(tx, rec.OrgID, rec.UserID)
		if uerr != nil {
			return uerr
		}
		if found && uRec.Disabled {
			disabledSessionID = rec.SessionID
			return ErrUserDisabled
		}
		if !found {
			var ctrl controldb.UserAdminControlRecord
			_ = tx.Select("disabled").
				Where("org_id = ? AND user_id = ?", rec.OrgID, rec.UserID).
				First(&ctrl).Error
			if ctrl.Disabled != 0 {
				disabledSessionID = rec.SessionID
				return ErrUserDisabled
			}
			uRec = UserRecord{OrgID: rec.OrgID, UserID: rec.UserID, DisplayName: rec.UserID}
		}

		res := tx.Model(&controldb.AuthSessionRecord{}).
			Where("session_id = ? AND refresh_hash = ? AND revoked_at_ms = 0", rec.SessionID, oldHash).
			Updates(map[string]any{
				"refresh_hash":    hashRefreshToken(nextRefresh),
				"last_used_at_ms": nowMs,
				"expires_at_ms":   newExpMs,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrInvalidRefresh
		}

		sess = AuthSession{
			SessionID:    rec.SessionID,
			OrgID:        rec.OrgID,
			UserID:       rec.UserID,
			AuthMethod:   rec.AuthMethod,
			UserAgent:    rec.UserAgent,
			CreatedAtMs:  rec.CreatedAtMs,
			LastUsedAtMs: nowMs,
			ExpiresAtMs:  newExpMs,
			RevokedAtMs:  rec.RevokedAtMs,
		}
		userRec = uRec
		return nil
	})
	if errors.Is(txErr, ErrUserDisabled) && disabledSessionID != "" {
		_ = s.RevokeSession(ctx, disabledSessionID)
	}
	if txErr != nil {
		return AuthSession{}, UserRecord{}, "", txErr
	}
	return sess, userRec, nextRefresh, nil
}

// RevokeSession invalidates a single session by ID.
func (s *Store) RevokeSession(ctx context.Context, sessionID string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.AuthSessionRecord{}).
		Where("session_id = ? AND revoked_at_ms = 0", sid).
		Update("revoked_at_ms", time.Now().UnixMilli()).Error
}

// RevokeSessionByRefreshToken invalidates the session matching rawRefresh.
func (s *Store) RevokeSessionByRefreshToken(ctx context.Context, rawRefresh string) error {
	trimmed := strings.TrimSpace(rawRefresh)
	if trimmed == "" {
		return nil
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.AuthSessionRecord{}).
		Where("refresh_hash = ? AND revoked_at_ms = 0", hashRefreshToken(trimmed)).
		Update("revoked_at_ms", time.Now().UnixMilli()).Error
}

// RevokeUserSessions invalidates every active session owned by `(orgID, userID)`.
func (s *Store) RevokeUserSessions(ctx context.Context, orgID, userID string) (int64, error) {
	res := s.gdb.WithContext(ctx).
		Model(&controldb.AuthSessionRecord{}).
		Where("org_id = ? AND user_id = ? AND revoked_at_ms = 0", strings.TrimSpace(orgID), strings.TrimSpace(userID)).
		Update("revoked_at_ms", time.Now().UnixMilli())
	return res.RowsAffected, res.Error
}
