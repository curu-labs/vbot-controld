package localauth

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestPurgeExpiredAuth_DeletesInBatchesBeyondOneBatch(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	acc, err := st.CreateLocalAccount(ctx, "batchuser", "secret123", false)
	if err != nil {
		t.Fatal(err)
	}
	// More rows than one cleanup batch, so the loop must run more than once.
	const expired = authCleanupBatchSize*2 + 37
	past := time.Now().Add(-time.Hour).UnixMilli()
	sessions := make([]controldb.AuthSessionRecord, 0, expired)
	states := make([]controldb.OIDCAuthStateRecord, 0, expired)
	for i := 0; i < expired; i++ {
		sessions = append(sessions, controldb.AuthSessionRecord{
			SessionID:           fmt.Sprintf("sid_batch_%d", i),
			UserID:              acc.UserID,
			AuthMethod:          "local",
			RefreshHash:         fmt.Sprintf("hash_batch_%d", i),
			CreatedAtMs:         past,
			LastUsedAtMs:        past,
			ExpiresAtMs:         past,
			AbsoluteExpiresAtMs: past,
		})
		states = append(states, controldb.OIDCAuthStateRecord{
			StateID:     fmt.Sprintf("st_batch_%d", i),
			CreatedAtMs: past,
			ExpiresAtMs: past,
		})
	}
	if err := st.gdb.CreateInBatches(&sessions, 200).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.gdb.CreateInBatches(&states, 200).Error; err != nil {
		t.Fatal(err)
	}

	if err := st.PurgeExpiredAuth(ctx, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var n int64
	st.gdb.Model(&controldb.AuthSessionRecord{}).Where("session_id LIKE ?", "sid_batch_%").Count(&n)
	if n != 0 {
		t.Fatalf("%d expired sessions left after purge", n)
	}
	st.gdb.Model(&controldb.OIDCAuthStateRecord{}).Where("state_id LIKE ?", "st_batch_%").Count(&n)
	if n != 0 {
		t.Fatalf("%d expired OIDC states left after purge", n)
	}
}

// Concurrent first logins for the same (issuer, subject) must converge on one identity and one user.
func TestResolveOrProvision_ConcurrentFirstLoginConvergesOnOneUser(t *testing.T) {
	ctx := context.Background()
	st, done := openGuaranteeStore(t)
	defer done()

	const workers = 8
	in := ExternalIdentityInput{Issuer: "https://iam.race.test", Subject: "race-sub-1", Username: "racer", Email: "racer@corp.test"}
	var wg sync.WaitGroup
	results := make([]UserRecord, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = st.ResolveOrProvisionExternalUser(ctx, in)
		}(i)
	}
	wg.Wait()

	var failed int
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			failed++
		}
	}
	if failed > 0 {
		// A losing racer may surface the unique conflict; a retry must have made the rest succeed.
		t.Fatalf("%d of %d concurrent first logins returned an error; the retry must absorb the unique-key race", failed, workers)
	}
	var winner string
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			continue
		}
		if winner == "" {
			winner = results[i].UserID
		} else if results[i].UserID != winner {
			t.Fatalf("concurrent logins produced different user_ids: %q vs %q", winner, results[i].UserID)
		}
	}
	if winner == "" {
		t.Fatal("no concurrent first login succeeded")
	}
	var users, idents int64
	st.gdb.Model(&controldb.UserRecord{}).Where("username_lower LIKE ?", "racer%").Count(&users)
	st.gdb.Model(&controldb.UserIdentityRecord{}).Where("issuer = ? AND subject = ?", "https://iam.race.test", "race-sub-1").Count(&idents)
	if idents != 1 || users != 1 {
		t.Fatalf("expected one identity and one user, got identities=%d users=%d", idents, users)
	}
}
