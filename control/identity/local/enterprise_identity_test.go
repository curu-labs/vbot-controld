package localauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestEnterpriseUsers_ImmutableIdentityBindingAndNameCollisions(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	st, err := NewStore(gdb)
	if err != nil {
		t.Fatal(err)
	}

	// 1. First IAM login provisions a users row with a fresh UUIDv7 user_id.
	u1, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:       "https://iam.corp.internal",
		Subject:      "emp_10086",
		ProviderName: "企业 IAM",
		Username:     "alice.chen",
		DisplayName:  "陈爱丽",
		Email:        "alice.chen@corp.internal",
	})
	if err != nil {
		t.Fatalf("first IAM login failed: %v", err)
	}
	if u1.UserID == "" || u1.UserID == "alice.chen" || u1.Username != "alice.chen" || u1.LastLoginAtMs == 0 {
		t.Fatalf("unexpected first user record: %+v", u1)
	}

	listed, err := st.ListUsersAdmin(ctx)
	if err != nil || len(listed) != 1 || listed[0].UserID != u1.UserID || listed[0].AuthSource != "sso" {
		t.Fatalf("expected IAM user visible with auth_source=sso, got %+v err=%v", listed, err)
	}

	// 2. Username and email change in IAM. A trailing slash on the issuer must map to the same key.
	u2, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:      "https://iam.corp.internal/",
		Subject:     "emp_10086",
		Username:    "alice.new",
		DisplayName: "陈爱丽（平台）",
		Email:       "alice.new@corp.internal",
	})
	if err != nil {
		t.Fatalf("second IAM login failed: %v", err)
	}
	if u2.UserID != u1.UserID {
		t.Fatalf("identity drifted on username/email change! want %s, got %s", u1.UserID, u2.UserID)
	}
	if u2.Username != "alice.new" || u2.Email != "alice.new@corp.internal" || u2.DisplayName != "陈爱丽（平台）" {
		t.Fatalf("expected profile attributes updated, got %+v", u2)
	}

	// 3. A local account with the same name must not be merged with an SSO identity.
	bobLocal, err := st.CreateLocalAccount(ctx, "bob", "secret123", false)
	if err != nil {
		t.Fatalf("CreateLocalAccount bob: %v", err)
	}
	bobSSO, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:      "https://iam.corp.internal",
		Subject:     "emp_20001",
		Username:    "bob",
		DisplayName: "鲍勃",
		Email:       "bob@corp.internal",
	})
	if err != nil {
		t.Fatalf("SSO login for colliding username failed: %v", err)
	}
	if bobSSO.UserID == bobLocal.UserID || bobSSO.Username != "bob-2" {
		t.Fatalf("expected separate user with suffixed username, got %+v (local %s)", bobSSO, bobLocal.UserID)
	}

	// 4. An email already held by another user is not claimed by a new SSO user.
	stranger, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:   "https://iam.corp.internal",
		Subject:  "emp_30002",
		Username: "dave",
		Email:    "alice.new@corp.internal",
	})
	if err != nil {
		t.Fatalf("SSO login with colliding email failed: %v", err)
	}
	if stranger.Email != "" {
		t.Fatalf("expected colliding email not to be claimed, got %q", stranger.Email)
	}

	listed2, err := st.ListUsersAdmin(ctx)
	if err != nil || len(listed2) != 4 {
		t.Fatalf("expected 4 users (alice, bob local, bob-2, dave), got %d err=%v", len(listed2), err)
	}
}

func TestAuthSessions_RefreshRotationAndDisableRevocation(t *testing.T) {
	ctx := context.Background()
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	st, err := NewStore(gdb)
	if err != nil {
		t.Fatal(err)
	}

	u, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:  "https://iam.corp.internal",
		Subject: "emp_30001",
		Email:   "carol@corp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}

	sid, rt1, _, err := st.CreateSession(ctx, u.UserID, "sso", "vbot-desktop/0.4", "10.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if active, err := st.IsSessionActive(ctx, sid, u.UserID); err != nil || !active {
		t.Fatalf("expected active session, got active=%v err=%v", active, err)
	}

	// Rotate refresh token: succeeds once, old token cannot be replayed.
	sess, rec, rt2, err := st.RotateRefreshToken(ctx, rt1, "10.0.0.2", 2*time.Hour)
	if err != nil || sess.SessionID != sid || rec.UserID != u.UserID || rt2 == "" || rt2 == rt1 {
		t.Fatalf("RotateRefreshToken failed: sess=%+v rec=%+v rt2=%q err=%v", sess, rec, rt2, err)
	}
	if _, _, _, err := st.RotateRefreshToken(ctx, rt1, "", time.Hour); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("expected old refresh token replay to fail with ErrInvalidRefresh, got %v", err)
	}

	// Disabling the user revokes all sessions and blocks refresh and new external logins.
	dis := true
	if err := st.SetUserAdminControl(ctx, u.UserID, &dis, nil); err != nil {
		t.Fatal(err)
	}
	if !st.IsUserDisabled(ctx, auth.Principal{UserID: u.UserID}) {
		t.Fatal("expected user marked disabled")
	}
	if active, err := st.IsSessionActive(ctx, sid, u.UserID); err != nil || active {
		t.Fatalf("expected session revoked upon disable, got active=%v err=%v", active, err)
	}
	if _, _, _, err := st.RotateRefreshToken(ctx, rt2, "", time.Hour); !errors.Is(err, ErrSessionRevoked) && !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("expected refresh rejected for disabled user, got %v", err)
	}
	if _, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Issuer:  "https://iam.corp.internal",
		Subject: "emp_30001",
	}); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("expected disabled user rejected at external identity resolution, got %v", err)
	}
}

func TestLocalPassword_ArgonRoundTrip(t *testing.T) {
	hash, err := HashLocalPassword("secret123")
	if err != nil {
		t.Fatal(err)
	}
	if len(hash) < len("$argon2id$") || hash[:10] != "$argon2id$" {
		t.Fatalf("expected Argon2id PHC string, got %q", hash)
	}
	if !VerifyLocalPassword(hash, "secret123") {
		t.Fatal("correct password rejected")
	}
	if VerifyLocalPassword(hash, "wrong-pass") {
		t.Fatal("wrong password accepted")
	}
}
