package db_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	providerdb "github.com/curu-labs/vbot-controld/sandbox-provider/db"
	"github.com/curu-labs/vbot-controld/sandbox-provider/model"
	_ "modernc.org/sqlite"
)

func TestAutoMigrate_UpgradesLegacyTableMissingColumnsAndIndexes(t *testing.T) {
	ctx := context.Background()
	dbFile := filepath.Join(t.TempDir(), "legacy.sqlite")

	// 1. Simulate an older schema version missing `persistent`, `repo_url`, `git_branch`, `workspace_dir`, and new indexes
	rawDB, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer rawDB.Close()
	rawDB.SetMaxOpenConns(1)

	_, err = rawDB.Exec(`CREATE TABLE cloud_sandboxes (
		sandbox_id TEXT PRIMARY KEY,
		org_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		driver TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at_ms BIGINT NOT NULL,
		last_active_ms BIGINT NOT NULL,
		expires_at_ms BIGINT NOT NULL
	);`)
	if err != nil {
		t.Fatalf("seed legacy table: %v", err)
	}
	_, err = rawDB.Exec(`INSERT INTO cloud_sandboxes (sandbox_id, org_id, owner_user_id, driver, status, created_at_ms, last_active_ms, expires_at_ms)
		VALUES ('sbx-legacy-01', 'org_acme', 'alice', 'k8s', 'ready', 1000, 1000, 5000);`)
	if err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	// 2. Initialize SQLMetadataStore: GORM AutoMigrate + postMigrateHooks should add all missing columns & backfill workspace_dir
	store, err := providerdb.NewSQLMetadataStore(rawDB, false)
	if err != nil {
		t.Fatalf("NewSQLMetadataStore auto-migrate upgrade failed: %v", err)
	}

	migrator := store.GORM().Migrator()
	for _, col := range []string{"persistent", "repo_url", "git_branch", "workspace_dir"} {
		if !migrator.HasColumn(&providerdb.SandboxRecord{}, col) {
			t.Fatalf("expected AutoMigrate to add missing column %q", col)
		}
	}
	for _, idx := range []string{"idx_cloud_sandboxes_owner", "idx_cloud_sandboxes_reap"} {
		if !migrator.HasIndex(&providerdb.SandboxRecord{}, idx) {
			t.Fatalf("expected AutoMigrate to create index %q", idx)
		}
	}

	// 3. Existing row must remain readable with default values populated
	got, ok, err := store.GetSandbox(ctx, "sbx-legacy-01")
	if err != nil || !ok {
		t.Fatalf("GetSandbox legacy row: ok=%v err=%v", ok, err)
	}
	if got.Persistent || got.WorkspaceDir != "/workspace" || got.OwnerUserID != "alice" {
		t.Fatalf("unexpected upgraded legacy row: %+v", got)
	}

	// 4. Upsert & Dialect auto-detection check
	if providerdb.DetectDialect("postgres://user:pass@127.0.0.1:5432/vbot") != providerdb.DialectPostgres {
		t.Fatalf("expected postgres dialect detection")
	}
	if providerdb.DetectDialect(dbFile) != providerdb.DialectSQLite {
		t.Fatalf("expected sqlite dialect detection")
	}

	got.Persistent = true
	got.Status = model.StatusStopped
	if err := store.SaveSandbox(ctx, got); err != nil {
		t.Fatalf("SaveSandbox upsert: %v", err)
	}
	updated, ok, err := store.GetSandbox(ctx, "sbx-legacy-01")
	if err != nil || !ok || !updated.Persistent || updated.Status != model.StatusStopped {
		t.Fatalf("expected upserted persistent=true & stopped, got %+v (ok=%v err=%v)", updated, ok, err)
	}
}
