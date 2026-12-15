package db

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

// pgMigrationAdvisoryLockID serializes concurrent multi-Pod startup DDL on PostgreSQL
// (matches the historical `876209571465` lock key so rolling upgrades never race).
const pgMigrationAdvisoryLockID int64 = 876209571465

// currentSchemaStamp marks completion of historical one-way data projections
// (`importLegacy` and `backfillEnterpriseUsers`) in `vbot_schema_versions`.
const currentSchemaStamp = 12

// schemaModels lists all 45 declarative GORM models managed by `control/db` in dependency order.
//
// Schema Evolution Guide (aligned with `sandbox-provider/db`):
//   - Adding a new table, column, or standard index: add/update the struct in `entity_*.go` with
//     explicit `gorm:"..."` tags (always specify `not null;default:...` or nullable semantics for
//     rolling-upgrade safety). `Migrate()` automatically runs `CREATE TABLE` / `ALTER TABLE ADD COLUMN`
//     / `CREATE INDEX` on both PostgreSQL and SQLite.
//   - Partial conditional indexes (`WHERE ...`), column renames, or one-time data backfills:
//     register an idempotent step in `preMigrateHooks` / `postMigrateHooks` below.
var schemaModels = []any{
	// Schema version ledger
	&VBotSchemaVersionRecord{},

	// Enterprise identity & accounts
	&UserRecord{},
	&UserIdentityRecord{},
	&AuthSessionRecord{},
	&OIDCAuthStateRecord{},
	&OIDCConsumedStateRecord{},
	&LocalAccountRecord{},
	&UserAdminControlRecord{},

	// Digital employee runtime (`control/agent`)
	&AgentSessionRecord{},
	&AgentEntryRecord{},
	&AgentMessageRecord{},
	&AgentEventRecord{},
	&AgentInboxRecord{},
	&AgentTaskRecord{},
	&AgentActionRecord{},

	// Bot roster, dual-layer memory, skills, schedules, usage & market (`control/bot`)
	&BotRecord{},
	&UserFactRecord{},
	&BotMemoryRecord{},
	&BotMemoryJournalRecord{},
	&BotMemoryReviewCursorRecord{},
	&BotScheduleRecord{},
	&BotDeliverableRecord{},
	&BotUsageDailyRecord{},
	&BotUsageCallRecord{},
	&BotBudgetRecord{},
	&BotExportDraftRecord{},
	&BotShareRecord{},
	&BotMarketTemplateRecord{},
	&BotSkillRecord{},
	&BotSkillUseRecord{},
	&BotAuthorizationRecord{},

	// Ecosystem MCP apps, OAuth tickets, BYOK LLM & desktop devices (`control/{ecosystem,models,devices}`)
	&AppConnectionRecord{},
	&BotAppGrantRecord{},
	&AppCatalogRecord{},
	&OAuthStateTicketRecord{},
	&OAuthDeviceFlowRecord{},
	&MCPSessionRecord{},
	&CursorSessionRecord{},
	&CursorPendingLoginRecord{},
	&UserLLMConfigRecord{},
	&UserDeviceRecord{},
	&DeviceRuleRecord{},
	&DesktopTakeoverRecord{},

	// Feishu channel, durable jobs, token quotas & sandbox distributed locks
	&FeishuConfigRecord{},
	&FeishuEventDedupRecord{},
	&FeishuApprovalCardRecord{},
	&FeishuBindCodeRecord{},
	&FeishuQRScanRecord{},
	&VBotJobRecord{},
	&VBotTokenLimitRecord{},
	&CloudSandboxLockRecord{},
}

// Migrate synchronizes the control-plane database schema with all registered GORM models
// (`AutoMigrate`) and executes idempotent pre/post evolution hooks inside a single
// atomic database transaction across PostgreSQL and SQLite:
//  1. Acquires `pg_advisory_xact_lock` on PostgreSQL (or writer lock on SQLite) so concurrent
//     K8s Pod startups never race on DDL.
//  2. Runs `preMigrateHooks` via `tx.Migrator()`.
//  3. Runs `tx.AutoMigrate(schemaModels...)` to create missing tables, add new columns, and create standard indexes.
//  4. Runs one-way legacy session/transcript projection (`importLegacy`) when upgrading pre-agent databases;
//     any validation or JSON corruption error aborts and rolls back the entire transaction (including newly created tables).
//  5. Runs `postMigrateHooks` to ensure partial conditional indexes and enterprise `users` directory backfills.
func Migrate(ctx context.Context, gdb *gorm.DB) error {
	if gdb == nil {
		return fmt.Errorf("control/db: nil gorm.DB")
	}
	isPostgres := gdb.Dialector.Name() == string(DialectPostgres)
	return gdb.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if isPostgres {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", pgMigrationAdvisoryLockID).Error; err != nil {
				return fmt.Errorf("acquire postgres migration advisory lock: %w", err)
			}
		} else {
			var hasVersions int
			if err := tx.Raw("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='vbot_schema_versions'").Scan(&hasVersions).Error; err == nil && hasVersions > 0 {
				var fastStamp int
				if err := tx.Raw("SELECT COALESCE(MAX(version), 0) FROM vbot_schema_versions").Scan(&fastStamp).Error; err == nil && fastStamp == currentSchemaStamp {
					return nil
				}
			}
		}

		// Ensure schema stamp ledger exists and obtain SQLite's writer lock up front.
		if err := tx.AutoMigrate(&VBotSchemaVersionRecord{}); err != nil {
			return fmt.Errorf("init schema version table: %w", err)
		}
		if !isPostgres {
			if err := tx.Exec("UPDATE vbot_schema_versions SET version = version WHERE 0").Error; err != nil {
				return fmt.Errorf("acquire sqlite writer lock: %w", err)
			}
		}

		var prevStamp int
		if err := tx.Raw("SELECT COALESCE(MAX(version), 0) FROM vbot_schema_versions").Scan(&prevStamp).Error; err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		if prevStamp > currentSchemaStamp {
			return fmt.Errorf("database schema v%d is newer than supported v%d", prevStamp, currentSchemaStamp)
		}

		if err := preMigrateHooks(tx); err != nil {
			return fmt.Errorf("pre-migrate hooks: %w", err)
		}
		if err := tx.AutoMigrate(schemaModels...); err != nil {
			return fmt.Errorf("auto-migrate schema: %w", err)
		}
		if prevStamp < 2 {
			if err := importLegacy(tx, isPostgres); err != nil {
				return fmt.Errorf("legacy upgrade projection: %w", err)
			}
		}
		if err := postMigrateHooks(tx, prevStamp); err != nil {
			return fmt.Errorf("post-migrate hooks: %w", err)
		}

		if prevStamp < currentSchemaStamp {
			if err := tx.Exec(
				"INSERT INTO vbot_schema_versions (version) VALUES (?) ON CONFLICT (version) DO NOTHING",
				currentSchemaStamp,
			).Error; err != nil {
				return fmt.Errorf("record schema stamp: %w", err)
			}
		}
		return nil
	})
}

func preMigrateHooks(_ *gorm.DB) error {
	return nil
}

var partialIndexStatements = []string{
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_inbox_dedupe ON agent_inbox (dedupe_key) WHERE dedupe_key <> ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_active_shell ON agent_tasks (session_id, runner_id) WHERE status = 'running' AND runner_id <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_vbot_jobs_due ON vbot_jobs (kind, due_ms, lease_until_ms) WHERE due_ms > 0`,
	`CREATE INDEX IF NOT EXISTS idx_agent_sessions_active ON agent_sessions (org_id, user_id, lease_until_ms) WHERE loop_owner <> ''`,
}

func postMigrateHooks(tx *gorm.DB, prevStamp int) error {
	for _, ddl := range partialIndexStatements {
		if err := tx.Exec(ddl).Error; err != nil {
			return fmt.Errorf("ensure partial index (%s): %w", ddl, err)
		}
	}
	if prevStamp < 10 {
		if err := backfillEnterpriseUsers(tx); err != nil {
			return fmt.Errorf("backfill enterprise users: %w", err)
		}
	}
	return nil
}

func backfillEnterpriseUsers(tx *gorm.DB) error {
	if err := tx.Exec(`
INSERT INTO users (
    org_id, user_id, username, display_name, email, department, auth_source,
    is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
)
SELECT
    la.org_id,
    la.username,
    la.username,
    la.username,
    '',
    '',
    'local',
    COALESCE(ac.is_admin, 0),
    COALESCE(ac.disabled, 0),
    la.created_at_ms,
    la.updated_at_ms,
    0
FROM local_accounts la
LEFT JOIN user_admin_controls ac ON ac.org_id = la.org_id AND ac.user_id = la.username
WHERE 1 = 1
ON CONFLICT (org_id, user_id) DO NOTHING`).Error; err != nil {
		return err
	}

	return tx.Exec(`
INSERT INTO users (
    org_id, user_id, username, display_name, email, department, auth_source,
    is_admin, disabled, created_at_ms, updated_at_ms, last_login_at_ms
)
SELECT
    u.org_id,
    u.user_id,
    u.user_id,
    u.user_id,
    '',
    '',
    'sso',
    COALESCE(ac.is_admin, 0),
    COALESCE(ac.disabled, 0),
    u.ts,
    u.ts,
    0
FROM (
    SELECT org_id, user_id, MAX(updated_at_ms) AS ts FROM (
        SELECT org_id, user_id, updated_at_ms FROM bots
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM agent_sessions
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM user_llm_configs
        UNION ALL
        SELECT org_id, user_id, updated_at_ms FROM user_admin_controls
    ) combined
    GROUP BY org_id, user_id
) u
LEFT JOIN user_admin_controls ac ON ac.org_id = u.org_id AND ac.user_id = u.user_id
WHERE 1 = 1
ON CONFLICT (org_id, user_id) DO NOTHING`).Error
}
