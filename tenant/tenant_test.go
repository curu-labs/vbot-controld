package tenant

import (
	"errors"
	"testing"
	"time"
)

func TestJWTSignVerify(t *testing.T) {
	auth := NewAuthenticator("super-secret-enterprise-hmac-key")
	tok, err := auth.SignToken(Principal{
		OrgID:   "acme",
		UserID:  "eng_alice",
		ExpUnix: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	got, err := auth.VerifyBearer("Bearer " + tok)
	if err != nil || got.OrgID != "acme" || got.UserID != "eng_alice" {
		t.Fatalf("VerifyBearer failed: %+v, err=%v", got, err)
	}

	if _, err := auth.VerifyBearer("Bearer tampered." + tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on tampered token, got %v", err)
	}
}

func TestScopedTokenSignVerifyAndIsolation(t *testing.T) {
	auth := NewAuthenticator("super-secret-enterprise-hmac-key")
	type scopedClaims struct {
		Aud       string `json:"aud"`
		OrgID     string `json:"org_id"`
		UserID    string `json:"user_id"`
		SandboxID string `json:"sandbox_id"`
		ExpUnix   int64  `json:"exp"`
	}

	tok, err := auth.SignScopedToken(scopedClaims{
		Aud:       "desktop_ticket",
		OrgID:     "acme",
		UserID:    "u1",
		SandboxID: "vbot-sandbox-u1",
		ExpUnix:   time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignScopedToken: %v", err)
	}

	var got scopedClaims
	if err := auth.VerifyScopedToken(tok, "desktop_ticket", &got); err != nil {
		t.Fatalf("VerifyScopedToken valid: %v", err)
	}
	if got.OrgID != "acme" || got.UserID != "u1" || got.SandboxID != "vbot-sandbox-u1" {
		t.Fatalf("unexpected claims: %+v", got)
	}

	if err := auth.VerifyScopedToken(tok, "desktop_session", &got); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong aud, got %v", err)
	}

	if _, err := auth.VerifyBearer("Bearer " + tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected VerifyBearer to reject scoped token, got %v", err)
	}

	expiredTok, err := auth.SignScopedToken(scopedClaims{
		Aud:       "desktop_ticket",
		OrgID:     "acme",
		UserID:    "u1",
		SandboxID: "vbot-sandbox-u1",
		ExpUnix:   time.Now().Add(-time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("SignScopedToken expired: %v", err)
	}
	if err := auth.VerifyScopedToken(expiredTok, "desktop_ticket", &got); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}
}
