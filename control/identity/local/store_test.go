package localauth

import (
	"context"
	"errors"
	"testing"

	"github.com/curu-labs/vbot-controld/auth"
	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestStore_LocalAccountAuthDisableAndPasswordChange(t *testing.T) {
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

	acc, err := st.CreateLocalAccount(ctx, "local", "alice", "secret123", false)
	if err != nil || acc.Username != "alice" || acc.IsAdmin {
		t.Fatalf("CreateLocalAccount: acc=%+v err=%v", acc, err)
	}
	if _, err := st.CreateLocalAccount(ctx, "local", "ALICE", "secret123", false); !errors.Is(err, ErrLocalUserExists) {
		t.Fatalf("expected ErrLocalUserExists for case-insensitive duplicate, got %v", err)
	}

	if _, err := st.AuthenticateLocalAccount(ctx, "local", "alice", "wrongpass"); !errors.Is(err, ErrLocalAuthFailed) {
		t.Fatalf("expected ErrLocalAuthFailed for bad password, got %v", err)
	}
	if _, err := st.AuthenticateLocalAccount(ctx, "local", "alice", "secret123"); err != nil {
		t.Fatalf("AuthenticateLocalAccount failed: %v", err)
	}

	alice := auth.Principal{OrgID: "local", UserID: "alice"}
	if err := st.ChangeLocalPassword(ctx, alice, "secret123", "newpass456"); err != nil {
		t.Fatalf("ChangeLocalPassword: %v", err)
	}
	if _, err := st.AuthenticateLocalAccount(ctx, "local", "alice", "newpass456"); err != nil {
		t.Fatalf("AuthenticateLocalAccount(newpass): %v", err)
	}

	// Disabling account blocks local authentication.
	dis := true
	if err := st.SetUserAdminControl(ctx, "local", "alice", &dis, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AuthenticateLocalAccount(ctx, "local", "alice", "newpass456"); !errors.Is(err, ErrLocalAuthFailed) {
		t.Fatalf("expected disabled user login to fail, got %v", err)
	}
}
