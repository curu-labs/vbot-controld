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
