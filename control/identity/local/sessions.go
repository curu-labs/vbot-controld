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
	// DefaultAbsoluteSessionTTL is the longest lifetime of a session, counted from login.
	// After it, the user must sign in again even if the session keeps refreshing.
	DefaultAbsoluteSessionTTL = 90 * 24 * time.Hour
	// authCleanupBatchSize bounds the rows deleted per statement by PurgeExpiredAuth.
	authCleanupBatchSize = 500
)

var (
	ErrSessionRevoked = errors.New("登录会话已失效或被吊销，请重新登录")
	ErrInvalidRefresh = errors.New("无效或已过期的刷新令牌")
)

// AuthSession represents a server-tracked, revocable user login session.
type AuthSession struct {
	SessionID    string `json:"session_id"`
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

// CreateSession persists a revocable server-side session and returns the session ID
// (embedded in JWT `sid`) plus the one-time raw refresh token.
// `ttl` is the idle lifetime; the absolute lifetime is DefaultAbsoluteSessionTTL.
func (s *Store) CreateSession(ctx context.Context, userID, authMethod, userAgent, ipAddress string, ttl time.Duration) (sessionID, rawRefresh string, expiresAt time.Time, err error) {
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
	absoluteMs := now.Add(DefaultAbsoluteSessionTTL).UnixMilli()
	if expiresAt.UnixMilli() > absoluteMs {
		expiresAt = time.UnixMilli(absoluteMs)
	}
	rec := controldb.AuthSessionRecord{
		SessionID:           sessionID,
		UserID:              strings.TrimSpace(userID),
		AuthMethod:          authMethod,
		RefreshHash:         hashRefreshToken(rawRefresh),
		UserAgent:           truncate(strings.TrimSpace(userAgent), 256),
		IPAddress:           strings.TrimSpace(ipAddress),
		CreatedAtMs:         nowMs,
		LastUsedAtMs:        nowMs,
		ExpiresAtMs:         expiresAt.UnixMilli(),
		AbsoluteExpiresAtMs: absoluteMs,
	}
	if err := s.gdb.WithContext(ctx).Create(&rec).Error; err != nil {
		return "", "", time.Time{}, err
	}
	return sessionID, rawRefresh, expiresAt, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// IsSessionActive reports whether a session exists, belongs to `userID`, is not revoked,
// and is inside both its idle and absolute lifetimes.
func (s *Store) IsSessionActive(ctx context.Context, sessionID, userID string) (bool, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return true, nil
	}
	var rec controldb.AuthSessionRecord
	err := s.gdb.WithContext(ctx).
		Select("user_id, expires_at_ms, absolute_expires_at_ms, revoked_at_ms").
		Where("session_id = ?", sid).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	nowMs := time.Now().UnixMilli()
	if rec.RevokedAtMs != 0 || rec.ExpiresAtMs <= nowMs || rec.AbsoluteExpiresAtMs <= nowMs {
		return false, nil
	}
	return rec.UserID == userID, nil
}

// RotateRefreshToken verifies a refresh token, checks the account is not disabled, rotates
// the refresh hash, and extends the idle expiry up to the absolute expiry. It returns the
// session, the user, and the fresh refresh token.
func (s *Store) RotateRefreshToken(ctx context.Context, rawRefresh, ipAddress string, ttl time.Duration) (AuthSession, UserRecord, string, error) {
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
		if rec.RevokedAtMs != 0 || rec.ExpiresAtMs <= nowMs || rec.AbsoluteExpiresAtMs <= nowMs {
			return ErrSessionRevoked
		}

		uRec, found, uerr := getUserGORM(tx, rec.UserID)
		if uerr != nil {
			return uerr
		}
		if !found {
			return ErrSessionRevoked
		}
		if uRec.Disabled {
			disabledSessionID = rec.SessionID
			return ErrUserDisabled
		}

		newExpMs := now.Add(ttl).UnixMilli()
		if newExpMs > rec.AbsoluteExpiresAtMs {
			newExpMs = rec.AbsoluteExpiresAtMs
		}
		res := tx.Model(&controldb.AuthSessionRecord{}).
			Where("session_id = ? AND refresh_hash = ? AND revoked_at_ms = 0", rec.SessionID, oldHash).
			Updates(map[string]any{
				"refresh_hash":    hashRefreshToken(nextRefresh),
				"last_used_at_ms": nowMs,
				"expires_at_ms":   newExpMs,
				"ip_address":      strings.TrimSpace(ipAddress),
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrInvalidRefresh
		}

		sess = AuthSession{
			SessionID:    rec.SessionID,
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
		_ = s.RevokeSession(ctx, disabledSessionID, RevokeReasonUserDisabled)
	}
	if txErr != nil {
		return AuthSession{}, UserRecord{}, "", txErr
	}
	return sess, userRec, nextRefresh, nil
}

// RevokeSession invalidates a single session by ID, recording why.
func (s *Store) RevokeSession(ctx context.Context, sessionID, reason string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.AuthSessionRecord{}).
		Where("session_id = ? AND revoked_at_ms = 0", sid).
		Updates(map[string]any{
			"revoked_at_ms":  time.Now().UnixMilli(),
			"revoked_reason": reason,
		}).Error
}

// RevokeSessionByRefreshToken invalidates the session matching rawRefresh (logout).
func (s *Store) RevokeSessionByRefreshToken(ctx context.Context, rawRefresh string) error {
	trimmed := strings.TrimSpace(rawRefresh)
	if trimmed == "" {
		return nil
	}
	return s.gdb.WithContext(ctx).
		Model(&controldb.AuthSessionRecord{}).
		Where("refresh_hash = ? AND revoked_at_ms = 0", hashRefreshToken(trimmed)).
		Updates(map[string]any{
			"revoked_at_ms":  time.Now().UnixMilli(),
			"revoked_reason": RevokeReasonLogout,
		}).Error
}

// RevokeUserSessions invalidates every active session owned by `userID`, recording `reason`.
func (s *Store) RevokeUserSessions(ctx context.Context, userID, reason string) (int64, error) {
	var n int64
	err := s.gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		n, err = revokeUserSessionsCountTx(tx, strings.TrimSpace(userID), reason)
		return err
	})
	return n, err
}

// revokeUserSessionsTx is used inside a caller's transaction (password change, disable).
func revokeUserSessionsTx(tx *gorm.DB, userID, reason string) error {
	_, err := revokeUserSessionsCountTx(tx, userID, reason)
	return err
}

func revokeUserSessionsCountTx(tx *gorm.DB, userID, reason string) (int64, error) {
	res := tx.Model(&controldb.AuthSessionRecord{}).
		Where("user_id = ? AND revoked_at_ms = 0", userID).
		Updates(map[string]any{
			"revoked_at_ms":  time.Now().UnixMilli(),
			"revoked_reason": reason,
		})
	return res.RowsAffected, res.Error
}

// PurgeExpiredAuth deletes expired OIDC authorization tickets and sessions that are past
// their idle or absolute expiry, in bounded batches. It is run periodically by a background
// goroutine rather than on each login request.
func (s *Store) PurgeExpiredAuth(ctx context.Context, nowMs int64) error {
	gdb := s.gdb.WithContext(ctx)
	for {
		res := gdb.Where("state_id IN (?)",
			gdb.Model(&controldb.OIDCAuthStateRecord{}).
				Select("state_id").
				Where("expires_at_ms < ?", nowMs).
				Limit(authCleanupBatchSize)).
			Delete(&controldb.OIDCAuthStateRecord{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected < authCleanupBatchSize {
			break
		}
	}
	for {
		res := gdb.Where("session_id IN (?)",
			gdb.Model(&controldb.AuthSessionRecord{}).
				Select("session_id").
				// expires_at_ms <= absolute_expires_at_ms always holds (see CreateSession / RotateRefreshToken),
				// so expiry by the idle deadline alone covers both limits and uses idx_auth_sessions_exp.
				Where("expires_at_ms < ?", nowMs).
				Limit(authCleanupBatchSize)).
			Delete(&controldb.AuthSessionRecord{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected < authCleanupBatchSize {
			break
		}
	}
	return nil
}
