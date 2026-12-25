package localauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestEnterpriseUsers_ImmutableIdentityBindingAndDepartmentUpdates(t *testing.T) {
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

	// 1. First IAM login provisions authoritative users + user_identities rows.
	u1, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Provider:        "oidc:https://iam.corp.internal",
		Subject:         "emp_10086",
		PreferredUserID: "alice.chen",
		Username:        "alice.chen",
		DisplayName:     "陈爱丽",
		Email:           "alice.chen@corp.internal",
		Department:      "研发一部",
	})
	if err != nil {
		t.Fatalf("first IAM login failed: %v", err)
	}
	if u1.UserID != "alice.chen" || u1.Department != "研发一部" || u1.AuthSource != "sso" || u1.LastLoginAtMs == 0 {
		t.Fatalf("unexpected first user record: %+v", u1)
	}

	// Immediately visible in admin listing even with 0 bots / 0 sessions.
	listed, err := st.ListUsersAdmin(ctx)
	if err != nil || len(listed) != 1 || listed[0].UserID != "alice.chen" || listed[0].Department != "研发一部" || listed[0].AuthSource != "sso" {
		t.Fatalf("expected IAM user visible immediately in listing, got %+v err=%v", listed, err)
	}

	// 2. Employee transfers department and changes email/username in IAM.
	// Same immutable (provider, subject) MUST bind back to the exact same user_id!
	u2, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Provider:        "oidc:https://iam.corp.internal",
		Subject:         "emp_10086",
		PreferredUserID: "alice.new",
		Username:        "alice.new",
		DisplayName:     "陈爱丽（平台）",
		Email:           "alice.new@corp.internal",
		Department:      "基础平台部",
	})
	if err != nil {
		t.Fatalf("second IAM login after dept transfer failed: %v", err)
	}
	if u2.UserID != "alice.chen" {
		t.Fatalf("identity drifted on dept/email change! want alice.chen, got %s", u2.UserID)
	}
	if u2.Department != "基础平台部" || u2.Email != "alice.new@corp.internal" || u2.DisplayName != "陈爱丽（平台）" {
		t.Fatalf("expected profile attributes updated, got %+v", u2)
	}

	// Still only 1 user in the enterprise directory (no duplicate created).
	listed2, err := st.ListUsersAdmin(ctx)
	if err != nil || len(listed2) != 1 {
		t.Fatalf("expected still 1 user after dept/email change, got %+v err=%v", listed2, err)
	}

	// 3. Existing local account binding to IAM upgrades auth_source to "hybrid" without losing user_id.
	if _, err := st.CreateLocalAccount(ctx, "bob", "secret123", false); err != nil {
		t.Fatalf("CreateLocalAccount bob: %v", err)
	}
	bobHybrid, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Provider:        "oidc:https://iam.corp.internal",
		Subject:         "emp_20001",
		PreferredUserID: "bob",
		DisplayName:     "鲍勃",
		Email:           "bob@corp.internal",
		Department:      "安全部",
	})
	if err != nil || bobHybrid.UserID != "bob" || bobHybrid.AuthSource != "hybrid" {
		t.Fatalf("expected local account upgraded to hybrid, got %+v err=%v", bobHybrid, err)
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
		Provider:        "oidc:https://iam.corp.internal",
		Subject:         "emp_30001",
		PreferredUserID: "carol",
		Email:           "carol@corp.internal",
	})
	if err != nil {
		t.Fatal(err)
	}

	sid, rt1, _, err := st.CreateSession(ctx, u.UserID, "sso", "vbot-desktop/0.4", time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if active, err := st.IsSessionActive(ctx, sid, u.UserID); err != nil || !active {
		t.Fatalf("expected active session, got active=%v err=%v", active, err)
	}

	// Rotate refresh token: succeeds once, old token cannot be replayed.
	sess, rec, rt2, err := st.RotateRefreshToken(ctx, rt1, 2*time.Hour)
	if err != nil || sess.SessionID != sid || rec.UserID != "carol" || rt2 == "" || rt2 == rt1 {
		t.Fatalf("RotateRefreshToken failed: sess=%+v rec=%+v rt2=%q err=%v", sess, rec, rt2, err)
	}
	if _, _, _, err := st.RotateRefreshToken(ctx, rt1, time.Hour); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("expected old refresh token replay to fail with ErrInvalidRefresh, got %v", err)
	}

	// Disabling user revokes all sessions and blocks both refresh and new external logins.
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
	if _, _, _, err := st.RotateRefreshToken(ctx, rt2, time.Hour); !errors.Is(err, ErrSessionRevoked) && !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("expected refresh rejected for disabled user, got %v", err)
	}
	if _, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{
		Provider:        "oidc:https://iam.corp.internal",
		Subject:         "emp_30001",
		PreferredUserID: "carol",
	}); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("expected disabled user rejected at external identity resolution, got %v", err)
	}
}
