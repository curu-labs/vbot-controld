package localauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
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

	_, _ = s.db.ExecContext(ctx, s.rebind(`DELETE FROM auth_sessions WHERE expires_at_ms < ?`), nowMs)
	_, err = s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO auth_sessions (
			session_id, org_id, user_id, auth_method, refresh_hash, user_agent,
			created_at_ms, last_used_at_ms, expires_at_ms, revoked_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`),
		sessionID, strings.TrimSpace(orgID), strings.TrimSpace(userID), authMethod,
		hashRefreshToken(rawRefresh), ua, nowMs, nowMs, expiresAt.UnixMilli(),
	)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return sessionID, rawRefresh, expiresAt, nil
}

// IsSessionActive reports whether a server-tracked session exists, belongs to
// `(orgID, userID)`, has not been revoked, and has not expired.
func (s *Store) IsSessionActive(ctx context.Context, sessionID, orgID, userID string) (bool, error) {
	return s.IsSessionActiveFor(ctx, sessionID, orgID, userID, nil)
}

// IsSessionActiveFor additionally checks the login method that created the
// session. A user's current profile may differ from the original method.
func (s *Store) IsSessionActiveFor(ctx context.Context, sessionID, orgID, userID string, allowMethod func(string) bool) (bool, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return true, nil
	}
	var dbOrg, dbUser, authMethod string
	var expiresAtMs, revokedAtMs int64
	err := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT org_id, user_id, auth_method, expires_at_ms, revoked_at_ms FROM auth_sessions WHERE session_id = ?`),
		sid,
	).Scan(&dbOrg, &dbUser, &authMethod, &expiresAtMs, &revokedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if revokedAtMs != 0 || expiresAtMs <= time.Now().UnixMilli() {
		return false, nil
	}
	if dbOrg != orgID || dbUser != userID {
		return false, nil
	}
	return allowMethod == nil || allowMethod(authMethod), nil
}

// RotateRefreshToken atomically verifies a refresh token, checks the account is
// not disabled, rotates the refresh hash, extends session expiry, and returns
// the session + fresh refresh token.
func (s *Store) RotateRefreshToken(ctx context.Context, rawRefresh string, ttl time.Duration) (AuthSession, UserRecord, string, error) {
	return s.RotateRefreshTokenFor(ctx, rawRefresh, ttl, nil)
}

// RotateRefreshTokenFor checks the original login method inside the same
// transaction, before consuming the token or extending the session lifetime.
func (s *Store) RotateRefreshTokenFor(ctx context.Context, rawRefresh string, ttl time.Duration, allowMethod func(string) bool) (AuthSession, UserRecord, string, error) {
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

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthSession{}, UserRecord{}, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var sess AuthSession
	err = tx.QueryRowContext(
		ctx,
		s.rebind(`SELECT session_id, org_id, user_id, auth_method, user_agent,
				created_at_ms, last_used_at_ms, expires_at_ms, revoked_at_ms
			FROM auth_sessions WHERE refresh_hash = ?`),
		oldHash,
	).Scan(
		&sess.SessionID, &sess.OrgID, &sess.UserID, &sess.AuthMethod, &sess.UserAgent,
		&sess.CreatedAtMs, &sess.LastUsedAtMs, &sess.ExpiresAtMs, &sess.RevokedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthSession{}, UserRecord{}, "", ErrInvalidRefresh
	}
	if err != nil {
		return AuthSession{}, UserRecord{}, "", err
	}
	if sess.RevokedAtMs != 0 || sess.ExpiresAtMs <= nowMs {
		return AuthSession{}, UserRecord{}, "", ErrSessionRevoked
	}
	if allowMethod != nil && !allowMethod(sess.AuthMethod) {
		return AuthSession{}, UserRecord{}, "", ErrInvalidRefresh
	}

	userRec, found, uerr := s.getUserTx(ctx, tx, sess.OrgID, sess.UserID)
	if uerr != nil {
		return AuthSession{}, UserRecord{}, "", uerr
	}
	if found && userRec.Disabled {
		_, _ = tx.ExecContext(ctx, s.rebind(`UPDATE auth_sessions SET revoked_at_ms = ? WHERE session_id = ?`), nowMs, sess.SessionID)
		_ = tx.Commit()
		return AuthSession{}, UserRecord{}, "", ErrUserDisabled
	}
	if !found {
		// Check legacy user_admin_controls if user row wasn't created yet.
		var dis int
		_ = tx.QueryRowContext(ctx, s.rebind(`SELECT disabled FROM user_admin_controls WHERE org_id = ? AND user_id = ?`), sess.OrgID, sess.UserID).Scan(&dis)
		if dis != 0 {
			return AuthSession{}, UserRecord{}, "", ErrUserDisabled
		}
		userRec = UserRecord{OrgID: sess.OrgID, UserID: sess.UserID, DisplayName: sess.UserID}
	}

	res, err := tx.ExecContext(
		ctx,
		s.rebind(`UPDATE auth_sessions
			SET refresh_hash = ?, last_used_at_ms = ?, expires_at_ms = ?
			WHERE session_id = ? AND refresh_hash = ? AND revoked_at_ms = 0`),
		hashRefreshToken(nextRefresh), nowMs, newExpMs, sess.SessionID, oldHash,
	)
	if err != nil {
		return AuthSession{}, UserRecord{}, "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return AuthSession{}, UserRecord{}, "", ErrInvalidRefresh
	}
	if err := tx.Commit(); err != nil {
		return AuthSession{}, UserRecord{}, "", err
	}
	sess.LastUsedAtMs = nowMs
	sess.ExpiresAtMs = newExpMs
	return sess, userRec, nextRefresh, nil
}

// RevokeSession invalidates a single session by ID.
func (s *Store) RevokeSession(ctx context.Context, sessionID string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE auth_sessions SET revoked_at_ms = ? WHERE session_id = ? AND revoked_at_ms = 0`),
		time.Now().UnixMilli(), sid,
	)
	return err
}

// RevokeSessionByRefreshToken invalidates the session matching rawRefresh.
func (s *Store) RevokeSessionByRefreshToken(ctx context.Context, rawRefresh string) error {
	trimmed := strings.TrimSpace(rawRefresh)
	if trimmed == "" {
		return nil
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE auth_sessions SET revoked_at_ms = ? WHERE refresh_hash = ? AND revoked_at_ms = 0`),
		time.Now().UnixMilli(), hashRefreshToken(trimmed),
	)
	return err
}

// RevokeUserSessions invalidates every active session owned by `(orgID, userID)`.
func (s *Store) RevokeUserSessions(ctx context.Context, orgID, userID string) (int64, error) {
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE auth_sessions SET revoked_at_ms = ? WHERE org_id = ? AND user_id = ? AND revoked_at_ms = 0`),
		time.Now().UnixMilli(), strings.TrimSpace(orgID), strings.TrimSpace(userID),
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
