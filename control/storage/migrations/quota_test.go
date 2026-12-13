package migrations_test

import (
	"errors"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/storage/quota"
	"github.com/curu-labs/vbot-controld/tenant"
)

func TestAccountAdmission(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			db := database(t, pg)
			one, err := agent.NewStore(db, pg, nil)
			if err != nil {
				t.Fatal(err)
			}
			two, err := agent.NewStore(db, pg, nil)
			if err != nil {
				t.Fatal(err)
			}
			user := tenant.Principal{OrgID: "org", UserID: "alice"}
			newSession := func(org, user string) string {
				t.Helper()
				m, err := one.CreateSession(ctx, agent.Session{OrgID: org, UserID: user})
				if err != nil {
					t.Fatal(err)
				}
				return m.SessionID
			}
			ids := make([]string, 12)
			for i := range ids {
				ids[i] = newSession(user.OrgID, user.UserID)
			}
			held := make(chan string, len(ids))
			for i, id := range ids {
				go func() {
					st := []*agent.Store{one, two}[i%2]
					ok, err := st.TryAcquireLimited(ctx, id, "owner", 60000, 3)
					if err != nil {
						t.Error(err)
					}
					if !ok {
						held <- ""
						return
					}
					held <- id
				}()
			}
			var owners []string
			for range ids {
				if id := <-held; id != "" {
					owners = append(owners, id)
				}
			}
			if len(owners) != 3 {
				t.Fatal(owners)
			}
			acquire := func(id string, expect bool) {
				t.Helper()
				ok, err := two.TryAcquireLimited(ctx, id, "new", 60000, 3)
				if err != nil || ok != expect {
					t.Fatalf("acquire %v: %v", ok, err)
				}
			}
			acquire(newSession("org", "bob"), true)
			acquire(newSession("other", "alice"), true)
			next := newSession("org", "alice")
			acquire(next, false)
			if _, err := db.Exec("UPDATE agent_sessions SET lease_until_ms=1 WHERE session_id=$1", owners[0]); err != nil {
				t.Fatal(err)
			}
			acquire(next, true)
			if ok, _, err := one.Renew(ctx, owners[0], "owner", 60000); err != nil || ok {
				t.Fatal("expired lease revived", err)
			}

			// Millisecond values in a CASE expression must not be inferred as int4.
			if err := one.RequestResume(ctx, owners[1]); err != nil {
				t.Fatal(err)
			}
			if err := one.ResetBackoff(ctx, owners[1]); err != nil {
				t.Fatal(err)
			}
			if err := one.ClearResume(ctx, owners[1], "owner"); err != nil {
				t.Fatal(err)
			}
			var resume int64
			if err := db.QueryRow("SELECT resume_at_ms FROM agent_sessions WHERE session_id=$1", owners[1]).Scan(&resume); err != nil || resume != 0 {
				t.Fatalf("loop would be woken repeatedly %d: %v", resume, err)
			}
			limits := quota.Limits{PerOrg: 100, PerUser: 60}
			now := time.Unix(1800000000, 0)
			var reservations []quota.Reservation
			done := make(chan quota.Reservation, 12)
			for range 12 {
				go func() {
					r, cap, err := limits.Reserve(ctx, db, user, now, 5, 5)
					if err != nil && !errors.Is(err, tenant.ErrQuotaExceeded) {
						t.Error(err)
					}
					if err == nil && cap != 5 {
						t.Error(cap)
					}
					done <- r
				}()
			}
			for range 12 {
				if r := <-done; r != (quota.Reservation{}) {
					reservations = append(reservations, r)
				}
			}
			if len(reservations) != 6 {
				t.Fatal("per-user admission", len(reservations))
			}
			bob := tenant.Principal{OrgID: user.OrgID, UserID: "bob"}
			if _, cap, err := limits.Reserve(ctx, db, bob, now, 5, 100); err != nil || cap != 35 {
				t.Fatalf("org output cap %d %v", cap, err)
			}
			if _, _, err := limits.Reserve(ctx, db, bob, now, 1, 1); !errors.Is(err, tenant.ErrQuotaExceeded) {
				t.Fatal("org limit", err)
			}
			if err := reservations[0].Settle(ctx, 6); err != nil {
				t.Fatal(err)
			}
			if _, cap, err := limits.Reserve(ctx, db, bob, now, 1, 99); err != nil || cap != 3 {
				t.Fatalf("settled cap %d %v", cap, err)
			}
			later := now.Add(time.Minute)
			if _, _, err := limits.Reserve(ctx, db, user, later, 10, 50); err != nil {
				t.Fatal(err)
			}
			if err := reservations[1].Settle(ctx, 0); err != nil {
				t.Fatal(err)
			}
			if _, _, err := limits.Reserve(ctx, db, user, later, 1, 1); !errors.Is(err, tenant.ErrQuotaExceeded) {
				t.Fatal("late refund", err)
			}
		})
	}
}
