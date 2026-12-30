package db

import (
	"context"
	"fmt"

	"gorm.io/gorm"
)

// pgMigrationAdvisoryLockID serializes concurrent multi-Pod startup DDL on PostgreSQL
// (`hashtext('vbot_control_plane_migrate')`-style fixed int64 key).
const pgMigrationAdvisoryLockID int64 = 876209571465

// schemaModels lists all declarative GORM models managed by `control/db` in dependency order.
//
// Schema Evolution Guide (aligned with `sandbox-provider/db`):
//   - Adding a new table, column, or standard index: add/update the struct in `entity_*.go` with
//     explicit `gorm:"..."` tags (always specify `not null;default:...` or nullable semantics for
//     rolling-upgrade safety). `Migrate()` automatically runs `CREATE TABLE` / `ALTER TABLE ADD COLUMN`
//     / `CREATE INDEX` on both PostgreSQL and SQLite.
//   - Partial conditional indexes (`WHERE ...`), column renames, or data backfills:
//     register an idempotent step in `preMigrateHooks` / `postMigrateHooks` below.
var schemaModels = []any{
	// Enterprise identity & accounts
	&UserRecord{},
	&UserPasswordRecord{},
	&UserIdentityRecord{},
	&AuthSessionRecord{},
	&OIDCAuthStateRecord{},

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
	&PluginDeclarationRecord{},
	&OAuthStateTicketRecord{},
	&OAuthDeviceFlowRecord{},
	&MCPSessionRecord{},
	&CursorSessionRecord{},
	&CursorPendingLoginRecord{},
	&UserLLMConfigRecord{},
	&UserDeviceRecord{},
	&DeviceRuleRecord{},
	&DesktopTakeoverRecord{},

	// Feishu channel, durable jobs & token quotas
	&FeishuConfigRecord{},
	&FeishuEventDedupRecord{},
	&FeishuApprovalCardRecord{},
	&FeishuBindCodeRecord{},
	&FeishuQRScanRecord{},
	&VBotJobRecord{},
	&VBotTokenLimitRecord{},
	&PlatformSettingRecord{},
	&AdminAuditLogRecord{},
}

// Migrate synchronizes the control-plane database schema with all registered GORM models
// (`AutoMigrate`) and executes idempotent pre/post evolution hooks inside a single
// atomic database transaction across PostgreSQL and SQLite:
//  1. Acquires `pg_advisory_xact_lock` on PostgreSQL so concurrent K8s Pod startups never race on DDL.
//  2. Runs `preMigrateHooks` via `tx.Migrator()`.
//  3. Runs `tx.AutoMigrate(schemaModels...)` to create missing tables, add new columns, and create standard indexes.
//  4. Runs `postMigrateHooks` to ensure partial conditional indexes.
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
		}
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
	})
}

func preMigrateHooks(_ *gorm.DB) error {
	return nil
}

var partialIndexStatements = []string{
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (username_lower) WHERE username_lower <> ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (email_lower) WHERE email_lower <> ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_inbox_dedupe ON agent_inbox (dedupe_key) WHERE dedupe_key <> ''`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_active_shell ON agent_tasks (session_id, runner_id) WHERE status = 'running' AND runner_id <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_vbot_jobs_due ON vbot_jobs (kind, due_ms, lease_until_ms) WHERE due_ms > 0`,
	`CREATE INDEX IF NOT EXISTS idx_agent_sessions_active ON agent_sessions (user_id, lease_until_ms) WHERE loop_owner <> ''`,
}

// pluginKindMigrationStatements fold the legacy github/gitea connection kinds
// into the single `plugin` kind. It is idempotent: once no legacy rows remain
// the UPDATE affects zero rows. slug is untouched, so grants, declarations
// lookup and the dispatch forge_kind mapping all keep working; only the kind
// label changes. There is no production data yet, so no reverse migration is
// shipped — a rollback restores from the pre-release snapshot.
var pluginKindMigrationStatements = []string{
	`UPDATE app_connections SET kind = 'plugin' WHERE kind IN ('github', 'gitea')`,
}

func postMigrateHooks(tx *gorm.DB) error {
	for _, ddl := range partialIndexStatements {
		if err := tx.Exec(ddl).Error; err != nil {
			return fmt.Errorf("ensure partial index (%s): %w", ddl, err)
		}
	}
	for _, stmt := range pluginKindMigrationStatements {
		if err := tx.Exec(stmt).Error; err != nil {
			return fmt.Errorf("fold legacy connection kinds (%s): %w", stmt, err)
		}
	}
	return nil
}
