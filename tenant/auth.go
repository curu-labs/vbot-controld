package tenant

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrUnauthorized  = errors.New("unauthorized: missing or invalid credentials")
	ErrForbidden     = errors.New("forbidden: cross-tenant or cross-user access denied")
	ErrQuotaExceeded = errors.New("quota exceeded")
)

type ctxKey struct{}

// Principal identifies an authenticated enterprise user or runner device.
type Principal struct {
	OrgID       string `json:"org_id"`
	UserID      string `json:"user_id"`
	Username    string `json:"username,omitempty"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"name,omitempty"`
	Department  string `json:"dept,omitempty"`
	SessionID   string `json:"sid,omitempty"`
	RunnerID    string `json:"runner_id,omitempty"` // non-empty for device tokens
	ExpUnix     int64  `json:"exp,omitempty"`
}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func LookupContext(ctx context.Context) (Principal, bool) {
	if p, ok := ctx.Value(ctxKey{}).(Principal); ok && p.OrgID != "" && p.UserID != "" {
		return p, true
	}
	return Principal{}, false
}

// TokenVerifier authenticates bearer/device tokens into a tenant Principal.
type TokenVerifier interface {
	Enabled() bool
	VerifyBearer(rawAuthHeaderOrToken string) (Principal, error)
}

// Authenticator verifies HMAC-SHA256 signed JWTs (for Web/Desktop/CLI users and Runner devices).
// It fails closed: without a secret every token is rejected.
type Authenticator struct {
	secret []byte
}

func NewAuthenticator(secret string) *Authenticator {
	return &Authenticator{secret: []byte(secret)}
}

func (a *Authenticator) Enabled() bool {
	return len(a.secret) > 0
}

func (a *Authenticator) SignToken(p Principal) (string, error) {
	if len(a.secret) == 0 {
		return "", errors.New("authenticator secret is empty")
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	bodyBytes, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(bodyBytes)
	signingInput := hdr + "." + payload
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func (a *Authenticator) VerifyBearer(rawAuthHeaderOrToken string) (Principal, error) {
	tok := strings.TrimSpace(rawAuthHeaderOrToken)
	if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
		tok = strings.TrimSpace(tok[7:])
	}
	if !a.Enabled() || tok == "" {
		return Principal{}, ErrUnauthorized
	}

	segs := strings.Split(tok, ".")
	if len(segs) != 3 {
		return Principal{}, ErrUnauthorized
	}
	signingInput := segs[0] + "." + segs[1]
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(segs[2])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return Principal{}, ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	var envelope struct {
		Principal
		Aud string `json:"aud,omitempty"`
	}
	if err := json.Unmarshal(payloadBytes, &envelope); err != nil || envelope.OrgID == "" || envelope.UserID == "" {
		return Principal{}, ErrUnauthorized
	}
	if envelope.Aud != "" {
		return Principal{}, ErrUnauthorized
	}
	p := envelope.Principal
	if p.ExpUnix > 0 && time.Now().Unix() > p.ExpUnix {
		return Principal{}, fmt.Errorf("%w: token expired", ErrUnauthorized)
	}
	return p, nil
}

// SignScopedToken signs an HMAC-SHA256 JWT carrying arbitrary JSON claims with a required `aud`
// scope and `exp` unix timestamp. Tokens with non-empty `aud` are rejected by `VerifyBearer`.
func (a *Authenticator) SignScopedToken(claims any) (string, error) {
	if a == nil || len(a.secret) == 0 {
		return "", errors.New("authenticator secret is empty")
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	bodyBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(bodyBytes)
	signingInput := hdr + "." + payload
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// VerifyScopedToken verifies an HMAC-SHA256 JWT signed by `SignScopedToken`, checks that `aud`
// equals `expectedAud` and `exp` is present and unexpired, then unmarshals claims into `dst`.
func (a *Authenticator) VerifyScopedToken(rawToken, expectedAud string, dst any) error {
	tok := strings.TrimSpace(rawToken)
	if a == nil || !a.Enabled() || tok == "" || expectedAud == "" {
		return ErrUnauthorized
	}
	segs := strings.Split(tok, ".")
	if len(segs) != 3 {
		return ErrUnauthorized
	}
	signingInput := segs[0] + "." + segs[1]
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(segs[2])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		return ErrUnauthorized
	}
	var meta struct {
		Aud     string `json:"aud"`
		ExpUnix int64  `json:"exp"`
	}
	if err := json.Unmarshal(payloadBytes, &meta); err != nil {
		return ErrUnauthorized
	}
	if meta.Aud != expectedAud || meta.ExpUnix <= 0 || time.Now().Unix() > meta.ExpUnix {
		return ErrUnauthorized
	}
	if dst != nil {
		if err := json.Unmarshal(payloadBytes, dst); err != nil {
			return ErrUnauthorized
		}
	}
	return nil
}
