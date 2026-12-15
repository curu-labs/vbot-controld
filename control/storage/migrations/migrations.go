// Package migrations owns the shared SQLite and PostgreSQL schema. Every
// version and its data changes commit together, including the version stamp.
package migrations

import (
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed 001_tables.sql
var tables string

//go:embed 001_columns.sql
var columns string

//go:embed 001_indexes.sql
var indexes string

//go:embed 003_permissions.sql
var permissions string

func (m migration) permissions() error {
	_, err := m.Exec(permissions)
	return err
}

//go:embed 004_tasks.sql
var tasks string

func (m migration) tasks() error {
	_, err := m.Exec(tasks)
	return err
}

//go:embed 005_usage.sql
var usage string

func (m migration) usage() error {
	_, err := m.Exec(usage)
	return err
}

//go:embed 006_jobs.sql
var jobs string

func (m migration) jobs() error {
	_, err := m.Exec(jobs)
	return err
}

//go:embed 007_token_limits.sql
var tokenLimits string

func (m migration) tokenLimits() error {
	_, err := m.Exec(tokenLimits)
	return err
}

//go:embed 008_poll.sql
var poll string

func (m migration) poll() error {
	_, err := m.Exec(poll)
	return err
}

//go:embed 009_cluster_state.sql
var clusterState string

func (m migration) clusterState() error {
	_, err := m.Exec(clusterState)
	return err
}

//go:embed 010_enterprise_identity.sql
var enterpriseIdentity string

func (m migration) enterpriseIdentity() error {
	_, err := m.Exec(enterpriseIdentity)
	return err
}

//go:embed 011_feishu_push_policy.sql
var feishuPushPolicy string

func (m migration) feishuPushPolicy() error {
	_, err := m.Exec(feishuPushPolicy)
	return err
}

//go:embed 012_components.sql
var components string

func (m migration) components() error {
	_, err := m.Exec(components)
	return err
}

//go:embed 013_admin_platform.sql
var adminPlatform string

func (m migration) adminPlatform() error {
	_, err := m.Exec(adminPlatform)
	return err
}

//go:embed 014_managed_mcp.sql
var managedMCP string

func (m migration) managedMCP() error {
	_, err := m.Exec(managedMCP)
	return err
}

type migration struct {
	*sql.Tx
	postgres bool
}

// Apply also supports stores opened on their own in tools and tests.
func Apply(db *sql.DB, postgres bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if postgres {
		// Serialize concurrent boot before even creating the version table.
		if _, err = tx.Exec("SELECT pg_advisory_xact_lock(876209571465)"); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS vbot_schema_versions (version INTEGER PRIMARY KEY, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return err
	}
	if !postgres {
		// Obtain SQLite's writer lock before reading the current version.
		if _, err = tx.Exec("UPDATE vbot_schema_versions SET version=version WHERE 0"); err != nil {
			return err
		}
	}
	var current int
	if err = tx.QueryRow("SELECT COALESCE(MAX(version),0) FROM vbot_schema_versions").Scan(&current); err != nil {
		return err
	}
	m := migration{tx, postgres}
	steps := []func() error{m.baseline, m.importLegacy, m.permissions, m.tasks, m.usage, m.jobs, m.tokenLimits, m.poll, m.clusterState, m.enterpriseIdentity, m.feishuPushPolicy, m.components, m.adminPlatform, m.managedMCP}
	if current > len(steps) {
		return fmt.Errorf("database schema v%d is newer than supported v%d", current, len(steps))
	}
	for i, step := range steps {
		if i < current {
			continue
		}
		if err = step(); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err = tx.Exec("INSERT INTO vbot_schema_versions (version) VALUES ($1)", i+1); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (m migration) baseline() error {
	if _, err := m.Exec(tables); err != nil {
		return err
	}
	for _, stmt := range strings.Split(columns, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if m.postgres {
			stmt = strings.Replace(stmt, "ADD COLUMN ", "ADD COLUMN IF NOT EXISTS ", 1)
		} else {
			// SQLite does not support ADD COLUMN IF NOT EXISTS. Only the
			// embedded, fixed 001 ALTER TABLE statements are used here.
			fields := strings.Fields(stmt)
			var present bool
			if err := m.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info($1) WHERE name=$2)", fields[2], fields[5]).Scan(&present); err != nil {
				return err
			}
			if present {
				continue
			}
		}
		if _, err := m.Exec(stmt); err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	_, err := m.Exec(indexes)
	return err
}
