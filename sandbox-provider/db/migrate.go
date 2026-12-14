package db

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

// pgMigrationAdvisoryLockID serializes concurrent multi-Pod startup DDL on PostgreSQL
// (`hashtext('vbot_sandbox_provider_migrate')`-style fixed int64 key).
const pgMigrationAdvisoryLockID int64 = 0x76626f745f73706d

// schemaModels lists all GORM models managed by `sandbox-provider/db` in dependency order.
var schemaModels = []any{
	&SandboxRecord{},
	&SandboxLockRecord{},
}

// Migrate synchronizes the database schema with all registered GORM models (`AutoMigrate`)
// and runs idempotent pre/post evolution hooks across PostgreSQL and SQLite:
//  1. On PostgreSQL, acquires a transaction-scoped advisory lock so rolling K8s Pod startups
//     never race on `ALTER TABLE` / `CREATE INDEX`.
//  2. Runs `preMigrateHooks` via `gorm.Migrator` (for column renames or type fixes prior to AutoMigrate).
//  3. Runs `AutoMigrate` to create missing tables, add new columns, and create missing indexes.
//  4. Runs `postMigrateHooks` for any data backfills on newly introduced columns.
func Migrate(ctx context.Context, gdb *gorm.DB) error {
	if gdb == nil {
		return fmt.Errorf("sandbox-provider/db: nil gorm.DB")
	}
	dbCtx := gdb.WithContext(ctx)

	if dbCtx.Dialector.Name() == string(DialectPostgres) {
		return dbCtx.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", pgMigrationAdvisoryLockID).Error; err != nil {
				return fmt.Errorf("acquire postgres migration advisory lock: %w", err)
			}
			return runMigrationPipeline(tx)
		})
	}
	return runMigrationPipeline(dbCtx)
}

func runMigrationPipeline(tx *gorm.DB) error {
	if err := preMigrateHooks(tx); err != nil {
		return fmt.Errorf("pre-migrate hooks: %w", err)
	}
	if err := tx.AutoMigrate(schemaModels...); err != nil {
		return fmt.Errorf("auto-migrate schema: %w", err)
	}
	if err := postMigrateHooks(tx); err != nil {
		return fmt.Errorf("post-migrate hooks: %w", err)
	}
	return nil
}

// preMigrateHooks runs idempotent `tx.Migrator()` checks before `AutoMigrate`
// (e.g. `if tx.Migrator().HasColumn(&SandboxRecord{}, "old_name") { ... }`).
func preMigrateHooks(_ *gorm.DB) error {
	return nil
}

// postMigrateHooks runs idempotent data backfills after `AutoMigrate` adds new columns.
func postMigrateHooks(tx *gorm.DB) error {
	// Ensure any legacy row with an empty workspace_dir defaults to `/workspace`.
	return tx.Model(&SandboxRecord{}).
		Where("workspace_dir = ''").
		Update("workspace_dir", "/workspace").Error
}
