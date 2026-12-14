package migrations_test

import (
	"database/sql"
	_ "embed"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vbot-controld/control/storage/jobs"

	"github.com/curu-labs/vbot-controld/control/agent"
	"github.com/curu-labs/vbot-controld/control/ecosystem"
	"github.com/curu-labs/vbot-controld/control/storage/migrations"
	"github.com/curu-labs/vbot-controld/control/storage/postgres"
	"github.com/curu-labs/vbot-controld/control/storage/sqlite"
	"github.com/google/uuid"
)

//go:embed testdata/legacy.sql
var legacy string

func database(t *testing.T, pg bool) *sql.DB {
	t.Helper()
	if !pg {
		db, err := sqlite.OpenDB(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	dsn := os.Getenv("VBOT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("set VBOT_TEST_POSTGRES_URL to run PostgreSQL tests")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := postgres.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "migration_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := postgres.OpenDB(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestMigrations(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			t.Run("concurrent_install", func(t *testing.T) {
				db := database(t, pg)
				results := make(chan error, 4)
				for range 4 {
					go func() { results <- migrations.Apply(db, pg) }()
				}
				for range 4 {
					if err := <-results; err != nil {
						t.Error(err)
					}
				}
				app, err := ecosystem.NewAppStore(db, pg, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				users, err := app.ListTenantUsersAdmin(t.Context())
				if err != nil || len(users) != 0 {
					t.Fatalf("users %v: %v", users, err)
				}
			})
			t.Run("upgrade_and_retry", func(t *testing.T) {
				ctx := t.Context()
				db := database(t, pg)
				exec := func(q string) {
					t.Helper()
					if _, err := db.Exec(q); err != nil {
						t.Fatal(err)
					}
				}
				exec(legacy)
				exec("ALTER TABLE bots DROP COLUMN first_skill")
				exec("UPDATE sessions SET user_id='wrong' WHERE session_id='s'")
				if err := migrations.Apply(db, pg); err == nil || !strings.Contains(err.Error(), "inconsistent") {
					t.Fatalf("cross-tenant upgrade: %v", err)
				}
				exec("UPDATE sessions SET user_id='u' WHERE session_id='s'")
				exec("UPDATE entries SET blocks_json='oops' WHERE id='c'")
				if err := migrations.Apply(db, pg); err == nil || !strings.Contains(err.Error(), "legacy entry c") {
					t.Fatalf("bad history: %v", err)
				}
				if _, err := db.Exec("SELECT 1 FROM agent_sessions"); err == nil {
					t.Fatal("partial migration was committed")
				}
				exec(`UPDATE entries SET blocks_json='[{"type":"tool_result","content":"private"}]' WHERE id='c'`)
				for range 2 {
					if err := migrations.Apply(db, pg); err != nil {
						t.Fatal(err)
					}
				}
				store, err := agent.NewStore(db, pg, nil)
				if err != nil {
					t.Fatal(err)
				}
				s, err := store.GetSession(ctx, "s")
				if err != nil || s.BotID != "b" || s.UserID != "u" || s.WindowStartSeq != 4 {
					t.Fatalf("session %+v: %v", s, err)
				}
				msgs, err := store.ListMessages(ctx, "s", "user", "", 0, 10)
				if err != nil || len(msgs) != 3 {
					t.Fatalf("messages %+v: %v", msgs, err)
				}
				found := map[string]string{}
				for _, msg := range msgs {
					found[msg.Text] = msg.Direction
				}
				if found["请整理报告"] != "in" || found["已完成"] != "out" || found["待处理"] != "in" {
					t.Fatal(found)
				}
				pending, err := store.PendingInbox(ctx, "s")
				if err != nil || len(pending) != 1 || pending[0].Text != "待处理" {
					t.Fatalf("inbox %+v: %v", pending, err)
				}
				actions, err := store.PendingActionsForUser(ctx, "o", "u")
				if err != nil || len(actions) != 2 {
					t.Fatalf("actions %+v: %v", actions, err)
				}
				for _, a := range actions {
					if a.Kind != "question" || len(agent.QuestionsOf(a)) != 1 || strings.Contains(string(a.Preview), "private") {
						t.Fatalf("unsafe action %+v", a)
					}
				}
				app, err := ecosystem.NewAppStore(db, pg, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				users, err := app.ListTenantUsersAdmin(ctx)
				if err != nil || len(users) != 1 || users[0].BotCount != 1 || users[0].SessionCount != 1 {
					t.Fatalf("users %v: %v", users, err)
				}
				var n int
				if err := db.QueryRow("SELECT COUNT(*) FROM entries").Scan(&n); err != nil || n != 5 {
					t.Fatalf("legacy entries %d: %v", n, err)
				}
			})
		})
	}
}

func TestDurableJobs(t *testing.T) {
	for name, pg := range map[string]bool{"SQLite": false, "PostgreSQL": true} {
		t.Run(name, func(t *testing.T) {
			db := database(t, pg)
			if err := migrations.Apply(db, pg); err != nil {
				t.Fatal(err)
			}
			q := jobs.Queue{DB: db}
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
