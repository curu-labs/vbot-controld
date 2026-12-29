package localauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func openGuaranteeStore(t *testing.T) (*Store, func()) {
	t.Helper()
	gdb, rawDB, _, err := controldb.Open(context.Background(), controldb.Config{DSN: ":memory:"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(gdb)
	if err != nil {
		t.Fatal(err)
	}
	return st, func() { _ = rawDB.Close() }
}

func TestForeignKeys_RejectOrphanChildrenAndCascadeOnDelete(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	// The engine must actually enforce foreign keys (SQLite needs the per-connection pragma).
	if st.gdb.Dialector.Name() == "sqlite" {
		var fk int
		if err := st.gdb.Raw("PRAGMA foreign_keys").Scan(&fk).Error; err != nil || fk != 1 {
			t.Fatalf("PRAGMA foreign_keys = %d, err=%v; expected 1", fk, err)
		}
	}

	acc, err := st.CreateLocalAccount(ctx, "fkuser", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "10.0.0.1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ResolveOrProvisionExternalUser(ctx, ExternalIdentityInput{Issuer: "https://iam.test", Subject: "fk-sub", Username: "fk.sso"}); err != nil {
		t.Fatal(err)
	}

	orphan := controldb.UserPasswordRecord{UserID: "no-such-user", PasswordHash: "x", CreatedAtMs: 1, UpdatedAtMs: 1}
	if err := st.gdb.Create(&orphan).Error; err == nil {
		t.Fatal("expected foreign key violation for user_passwords row without a users row")
	}

	if err := st.DeleteUserData(ctx, acc.UserID); err != nil {
		t.Fatal(err)
	}
	var n int64
	st.gdb.Model(&controldb.UserPasswordRecord{}).Where("user_id = ?", acc.UserID).Count(&n)
	if n != 0 {
		t.Fatalf("user_passwords not cascaded on delete: %d rows left", n)
	}
	st.gdb.Model(&controldb.AuthSessionRecord{}).Where("user_id = ?", acc.UserID).Count(&n)
	if n != 0 {
		t.Fatalf("auth_sessions not cascaded on delete: %d rows left", n)
	}
}

func TestSessions_AbsoluteLifetimeCapAndRevokeReasons(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	acc, err := st.CreateLocalAccount(ctx, "sessuser", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}

	// A one-year idle TTL must be capped at the absolute lifetime.
	sid, raw, exp, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "10.0.0.1", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if exp.After(time.Now().Add(DefaultAbsoluteSessionTTL + time.Minute)) {
		t.Fatalf("idle expiry %v exceeds absolute lifetime", exp)
	}
	var rec controldb.AuthSessionRecord
	if err := st.gdb.Where("session_id = ?", sid).First(&rec).Error; err != nil {
		t.Fatal(err)
	}
	if rec.ExpiresAtMs > rec.AbsoluteExpiresAtMs {
		t.Fatalf("expires_at_ms %d > absolute_expires_at_ms %d", rec.ExpiresAtMs, rec.AbsoluteExpiresAtMs)
	}

	// Refresh rotation cannot extend past the absolute deadline and records the client IP.
	_, _, raw2, err := st.RotateRefreshToken(ctx, raw, "10.0.0.2", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.gdb.Where("session_id = ?", sid).First(&rec).Error; err != nil {
		t.Fatal(err)
	}
	if rec.ExpiresAtMs > rec.AbsoluteExpiresAtMs || rec.IPAddress != "10.0.0.2" {
		t.Fatalf("after rotation: expires=%d absolute=%d ip=%q", rec.ExpiresAtMs, rec.AbsoluteExpiresAtMs, rec.IPAddress)
	}

	// Once the absolute deadline has passed, the session is inactive and cannot refresh.
	past := time.Now().Add(-time.Minute).UnixMilli()
	if err := st.gdb.Model(&controldb.AuthSessionRecord{}).Where("session_id = ?", sid).
		Updates(map[string]any{"expires_at_ms": past, "absolute_expires_at_ms": past}).Error; err != nil {
		t.Fatal(err)
	}
	if active, err := st.IsSessionActive(ctx, sid, acc.UserID); err != nil || active {
		t.Fatalf("session past absolute deadline must be inactive, got active=%v err=%v", active, err)
	}
	if _, _, _, err := st.RotateRefreshToken(ctx, raw2, "", time.Hour); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked past absolute deadline, got %v", err)
	}

	// Password change revokes every session with reason password_changed.
	sidPw, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeLocalPassword(ctx, auth.Principal{UserID: acc.UserID}, "secret123", "newpass456"); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, st, sidPw, RevokeReasonPasswordChanged)

	// Admin reset revokes with the same reason.
	sidReset, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetLocalPasswordAdmin(ctx, acc.UserID, "adminset789"); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, st, sidReset, RevokeReasonPasswordChanged)

	// Disabling the user revokes with reason user_disabled.
	sidDis, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dis := true
	if err := st.SetUserAdminControl(ctx, acc.UserID, &dis, nil); err != nil {
		t.Fatal(err)
	}
	assertRevoked(t, st, sidDis, RevokeReasonUserDisabled)
}

func assertRevoked(t *testing.T, st *Store, sid, wantReason string) {
	t.Helper()
	var rec controldb.AuthSessionRecord
	if err := st.gdb.Where("session_id = ?", sid).First(&rec).Error; err != nil {
		t.Fatal(err)
	}
	if rec.RevokedAtMs == 0 || rec.RevokedReason != wantReason {
		t.Fatalf("session %s: revoked_at=%d reason=%q, want reason %q", sid, rec.RevokedAtMs, rec.RevokedReason, wantReason)
	}
}

func TestEnsureInitialAdmin_CreatesOnlyWhenNoAdminExists(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	created, err := st.EnsureInitialAdmin(ctx)
	if err != nil || !created {
		t.Fatalf("empty database: created=%v err=%v", created, err)
	}
	acc, err := st.AuthenticateLocalAccount(ctx, InitialAdminUsername, InitialAdminPassword)
	if err != nil || !acc.IsAdmin {
		t.Fatalf("built-in admin must log in as admin: acc=%+v err=%v", acc, err)
	}

	// An administrator changes the password; restarts must not restore the default.
	if err := st.SetLocalPasswordAdmin(ctx, acc.UserID, "changed-pass-1"); err != nil {
		t.Fatal(err)
	}
	created, err = st.EnsureInitialAdmin(ctx)
	if err != nil || created {
		t.Fatalf("second call must skip: created=%v err=%v", created, err)
	}
	if _, err := st.AuthenticateLocalAccount(ctx, InitialAdminUsername, "changed-pass-1"); err != nil {
		t.Fatalf("changed password must survive EnsureInitialAdmin: %v", err)
	}
	if _, err := st.AuthenticateLocalAccount(ctx, InitialAdminUsername, InitialAdminPassword); !errors.Is(err, ErrLocalAuthFailed) {
		t.Fatalf("default password must no longer work, got %v", err)
	}
}

func TestEnsureInitialAdmin_FailsWhenNameTakenByNonAdmin(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	if _, err := st.CreateLocalAccount(ctx, InitialAdminUsername, "secret123", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureInitialAdmin(ctx); err == nil {
		t.Fatal("expected an error when the admin name is held by a non-admin user")
	}
}

func TestPurgeExpiredAuth_RemovesExpiredTicketsAndSessions(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	acc, err := st.CreateLocalAccount(ctx, "purgeuser", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	sidOld, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sidNew, _, _, err := st.CreateSession(ctx, acc.UserID, "local", "ua", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).UnixMilli()
	if err := st.gdb.Model(&controldb.AuthSessionRecord{}).Where("session_id = ?", sidOld).
		Updates(map[string]any{"expires_at_ms": past, "absolute_expires_at_ms": past}).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.gdb.Create(&controldb.OIDCAuthStateRecord{StateID: "st_expired", CreatedAtMs: 1, ExpiresAtMs: past}).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.gdb.Create(&controldb.OIDCAuthStateRecord{StateID: "st_live", CreatedAtMs: 1, ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli()}).Error; err != nil {
		t.Fatal(err)
	}

	if err := st.PurgeExpiredAuth(ctx, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}

	count := func(model any, column, value string) int64 {
		var n int64
		st.gdb.Model(model).Where(column+" = ?", value).Count(&n)
		return n
	}
	if n := count(&controldb.AuthSessionRecord{}, "session_id", sidOld); n != 0 {
		t.Fatalf("expired session not purged")
	}
	if n := count(&controldb.AuthSessionRecord{}, "session_id", sidNew); n != 1 {
		t.Fatalf("live session wrongly purged")
	}
	if n := count(&controldb.OIDCAuthStateRecord{}, "state_id", "st_expired"); n != 0 {
		t.Fatalf("expired OIDC state not purged")
	}
	if n := count(&controldb.OIDCAuthStateRecord{}, "state_id", "st_live"); n != 1 {
		t.Fatalf("live OIDC state wrongly purged")
	}
}

func TestForeignKeys_FileBackedSQLiteEnforcesPragmaAndFilename(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vbot.sqlite")
	gdb, rawDB, _, err := controldb.Open(ctx, controldb.Config{DSN: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected sqlite file at %s, stat err=%v", dbPath, err)
	}
	var fk int
	if err := gdb.Raw("PRAGMA foreign_keys").Scan(&fk).Error; err != nil || fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, err=%v; expected 1", fk, err)
	}
	orphan := controldb.UserPasswordRecord{UserID: "no-such-user", PasswordHash: "x", CreatedAtMs: 1, UpdatedAtMs: 1}
	if err := gdb.Create(&orphan).Error; err == nil {
		t.Fatal("expected foreign key violation on file-backed SQLite")
	}
}
