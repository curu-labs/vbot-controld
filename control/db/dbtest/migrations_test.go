package dbtest_test

import (
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/agent"
	controldb "github.com/curu-labs/vbot-controld/control/db"
	localauth "github.com/curu-labs/vbot-controld/control/identity/local"
	"github.com/curu-labs/vbot-controld/control/storage/jobs"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func database(t *testing.T, pg bool) *gorm.DB {
	t.Helper()
	if !pg {
		gdb, rawDB, _, err := controldb.OpenDialector(controldb.Config{DSN: ":memory:"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rawDB.Close() })
		return gdb
	}
	dsn := os.Getenv("VBOT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("set VBOT_TEST_POSTGRES_URL to run PostgreSQL tests")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, adminRaw, _, err := controldb.OpenDialector(controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	schema := "migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer adminRaw.Close()
		if err := admin.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	gdb, rawDB, _, err := controldb.OpenDialector(controldb.Config{DSN: u.String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawDB.Close() })
	return gdb
}

func TestMigrations(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			t.Run("concurrent_install", func(t *testing.T) {
				gdb := database(t, pg)
				results := make(chan error, 4)
				for range 4 {
					go func() { results <- controldb.Migrate(t.Context(), gdb) }()
				}
				for range 4 {
					if err := <-results; err != nil {
						t.Error(err)
					}
				}
				local, err := localauth.NewStore(gdb)
				if err != nil {
					t.Fatal(err)
				}
				users, err := local.ListUsersAdmin(t.Context())
				if err != nil || len(users) != 0 {
					t.Fatalf("users %v: %v", users, err)
				}
			})
			t.Run("declarative_evolution", func(t *testing.T) {
				ctx := t.Context()
				gdb := database(t, pg)
				for range 2 {
					if err := controldb.Migrate(ctx, gdb); err != nil {
						t.Fatal(err)
					}
				}
				if err := gdb.Exec("ALTER TABLE bots DROP COLUMN first_skill").Error; err != nil {
					t.Fatal(err)
				}
				if err := controldb.Migrate(ctx, gdb); err != nil {
					t.Fatal(err)
				}
				if !gdb.Migrator().HasColumn(&controldb.BotRecord{}, "first_skill") {
					t.Fatal("expected AutoMigrate to restore dropped column first_skill")
				}
				store, err := agent.NewStore(gdb, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := gdb.Create(&controldb.UserRecord{UserID: "u", Username: "tester", UsernameLower: "tester", CreatedAtMs: 1, UpdatedAtMs: 1}).Error; err != nil {
					t.Fatal(err)
				}
				if _, err := store.CreateSession(ctx, agent.Session{
					SessionID: "s",
					UserID:    "u",
					BotID:     "b",
				}); err != nil {
					t.Fatal(err)
				}
				s, err := store.GetSession(ctx, "s")
				if err != nil || s.BotID != "b" || s.UserID != "u" || s.Status != "idle" {
					t.Fatalf("session %+v: %v", s, err)
				}
				local, err := localauth.NewStore(gdb)
				if err != nil {
					t.Fatal(err)
				}
				users, err := local.ListUsersAdmin(ctx)
				if err != nil || len(users) != 1 || users[0].SessionCount != 1 {
					t.Fatalf("users %v: %v", users, err)
				}
			})
		})
	}
}

func TestDurableJobs(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			gdb := database(t, pg)
			if err := controldb.Migrate(t.Context(), gdb); err != nil {
				t.Fatal(err)
			}
			q := jobs.Queue{GDB: gdb}
			ctx := t.Context()
			now := time.Now()
			enqueue := func(rev string, at time.Time) {
				t.Helper()
				if err := q.Schedule(ctx, jobs.Memory, "session", rev, at, false); err != nil {
					t.Fatal(err)
				}
			}
			check := func(at time.Time, want int) {
				t.Helper()
				keys, err := q.Due(ctx, jobs.Memory, at, 8)
				if err != nil || len(keys) != want {
					t.Fatalf("due %v, want %d: %v", keys, want, err)
				}
			}
			enqueue("a", now)
			enqueue("b", now.Add(time.Second))
			check(now, 0)
			now = now.Add(time.Second)
			winners := make(chan jobs.Job, 8)
			for range 8 {
				go func(at time.Time) {
					j, ok, err := q.Claim(ctx, jobs.Memory, "session", at)
					if err != nil {
						t.Error(err)
					}
					if !ok {
						j = jobs.Job{}
					}
					winners <- j
				}(now)
			}
			var first jobs.Job
			count := 0
			for range 8 {
				if j := <-winners; j.Kind != "" {
					count++
					first = j
				}
			}
			if count != 1 || first.Revision != "b" {
				t.Fatalf("got %d owners %+v", count, first)
			}
			now = now.Add(3 * time.Minute)
			second, ok, err := q.Claim(ctx, jobs.Memory, "session", now)
			if !ok || err != nil {
				t.Fatal("no crash recovery", err)
			}
			if err := q.Finish(ctx, first, now, "late", false); !errors.Is(err, jobs.ErrLost) {
				t.Fatalf("stale finish %v", err)
			}
			enqueue("c", now.Add(time.Second))
			if err := q.Finish(ctx, second, now, "", false); err != nil {
				t.Fatal(err)
			}
			check(now, 0)
			now = now.Add(time.Second)
			check(now, 1)
			third, ok, err := q.Claim(ctx, jobs.Memory, "session", now)
			if err != nil || !ok || third.Revision != "c" {
				t.Fatal(third, err)
			}
			if err := q.Finish(ctx, third, now, "", true); err != nil {
				t.Fatal(err)
			}
			enqueue("c", now)
			check(now, 0)
			check(now.Add(time.Minute), 1)
		})
	}
}
