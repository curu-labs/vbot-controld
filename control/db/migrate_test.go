package db_test

import (
	"context"
	"path/filepath"
	"testing"

	controldb "github.com/curu-labs/vbot-controld/control/db"
)

func TestDetectDialectAndMigrateSQLite(t *testing.T) {
	if got := controldb.DetectDialect("postgres://user:pass@localhost:5432/vbot"); got != controldb.DialectPostgres {
		t.Fatalf("expected postgres dialect, got %q", got)
	}
	if got := controldb.DetectDialect("host=127.0.0.1 dbname=vbot sslmode=disable"); got != controldb.DialectPostgres {
		t.Fatalf("expected postgres dialect for kv dsn, got %q", got)
	}
	if got := controldb.DetectDialect(":memory:"); got != controldb.DialectSQLite {
		t.Fatalf("expected sqlite dialect, got %q", got)
	}

	dsn := filepath.Join(t.TempDir(), "controld.sqlite")
	gdb, rawDB, dialect, err := controldb.OpenDialector(controldb.Config{DSN: dsn})
	if err != nil {
		t.Fatalf("OpenDialector: %v", err)
	}
	defer rawDB.Close()
	if dialect != controldb.DialectSQLite {
		t.Fatalf("unexpected dialect %q", dialect)
	}

	ctx := context.Background()
	for range 2 {
		if err := controldb.Migrate(ctx, gdb); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
	}

	// Verify partial unique index `idx_agent_inbox_dedupe` allows multiple empty dedupe_key rows
	// while rejecting duplicate non-empty dedupe_key values.
	for _, id := range []string{"in_empty_1", "in_empty_2"} {
		if _, err := rawDB.Exec(
			`INSERT INTO agent_inbox (id, session_id, kind, sender, text, deliver_at_ms, dedupe_key, status, created_at_ms) VALUES ($1, 's1', 'message', 'user', 'hi', 1, '', 'pending', 1)`,
			id,
		); err != nil {
			t.Fatalf("empty dedupe_key insert %s failed: %v", id, err)
		}
	}
	if _, err := rawDB.Exec(
		`INSERT INTO agent_inbox (id, session_id, kind, sender, text, deliver_at_ms, dedupe_key, status, created_at_ms) VALUES ('in_dup_1', 's1', 'message', 'user', 'hi', 1, 'k1', 'pending', 1)`,
	); err != nil {
		t.Fatalf("first non-empty dedupe_key insert failed: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO agent_inbox (id, session_id, kind, sender, text, deliver_at_ms, dedupe_key, status, created_at_ms) VALUES ('in_dup_2', 's1', 'message', 'user', 'hi', 1, 'k1', 'pending', 1)`,
	); err == nil {
		t.Fatal("expected duplicate non-empty dedupe_key to fail unique partial index")
	}

	// Verify `user_devices.grant_mode` CHECK constraint.
	if _, err := rawDB.Exec(
		`INSERT INTO user_devices (org_id, user_id, runner_id, hostname, os, arch, workspace_key, grant_mode, revision, last_seen_ms) VALUES ('o', 'u', 'r1', 'h', 'linux', 'amd64', 'wk', 'invalid_mode', 'rev1', 1)`,
	); err == nil {
		t.Fatal("expected invalid grant_mode to be rejected by CHECK constraint")
	}

	// Verify declarative schema evolution runs even when `vbot_schema_versions` is already at `currentSchemaStamp`:
	// dropping a column on an already-stamped database and re-running `Migrate` must restore the column without bumping any version constant.
	if _, err := rawDB.Exec(`ALTER TABLE bots DROP COLUMN first_skill`); err != nil {
		t.Fatalf("drop column on stamped sqlite db: %v", err)
	}
	if err := controldb.Migrate(ctx, gdb); err != nil {
		t.Fatalf("re-Migrate after column drop: %v", err)
	}
	if !gdb.Migrator().HasColumn(&controldb.BotRecord{}, "first_skill") {
		t.Fatal("expected declarative Migrate to re-add dropped column `first_skill` without version bump")
	}
}
