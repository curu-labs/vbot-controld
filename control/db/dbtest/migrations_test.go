package dbtest_test

import (
	_ "embed"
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

//go:embed testdata/legacy.sql
var legacy string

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
				users, err := local.ListTenantUsersAdmin(t.Context())
				if err != nil || len(users) != 0 {
					t.Fatalf("users %v: %v", users, err)
				}
			})
			t.Run("upgrade_and_retry", func(t *testing.T) {
				ctx := t.Context()
				gdb := database(t, pg)
				rawDB, err := gdb.DB()
				if err != nil {
					t.Fatal(err)
				}
				exec := func(q string) {
					t.Helper()
					if _, err := rawDB.Exec(q); err != nil {
						t.Fatal(err)
					}
				}
				exec(legacy)
				exec("ALTER TABLE bots DROP COLUMN first_skill")
				exec("UPDATE sessions SET user_id='wrong' WHERE session_id='s'")
				if err := controldb.Migrate(ctx, gdb); err == nil || !strings.Contains(err.Error(), "inconsistent") {
					t.Fatalf("cross-tenant upgrade: %v", err)
				}
				exec("UPDATE sessions SET user_id='u' WHERE session_id='s'")
				exec("UPDATE entries SET blocks_json='oops' WHERE id='c'")
				if err := controldb.Migrate(ctx, gdb); err == nil || !strings.Contains(err.Error(), "legacy entry c") {
					t.Fatalf("bad history: %v", err)
				}
				if _, err := rawDB.Exec("SELECT 1 FROM agent_sessions"); err == nil {
					t.Fatal("partial migration was committed")
				}
				exec(`UPDATE entries SET blocks_json='[{"type":"tool_result","content":"private"}]' WHERE id='c'`)
				for range 2 {
					if err := controldb.Migrate(ctx, gdb); err != nil {
						t.Fatal(err)
					}
				}
				store, err := agent.NewStore(gdb, nil)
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
				local, err := localauth.NewStore(gdb)
				if err != nil {
					t.Fatal(err)
				}
				users, err := local.ListTenantUsersAdmin(ctx)
				if err != nil || len(users) != 1 || users[0].BotCount != 1 || users[0].SessionCount != 1 {
					t.Fatalf("users %v: %v", users, err)
				}
				var n int64
				if err := gdb.Table("entries").Count(&n).Error; err != nil || n != 5 {
					t.Fatalf("legacy entries %d: %v", n, err)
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
