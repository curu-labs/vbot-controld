// Package db provides the GORM dual-dialect (PostgreSQL + pure-Go SQLite)
// connection pool, declarative schema models, and transactional schema evolution
// pipeline for the vbot-controld control plane.
package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ncruces/go-sqlite3/gormlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	_ "modernc.org/sqlite"
)

// Dialect enumerates the two supported relational engines (`postgres` and `sqlite`).
type Dialect string

const (
	DialectPostgres Dialect = "postgres"
	DialectSQLite   Dialect = "sqlite"
)

// Config configures `Open` / `OpenDialector` when opening a control-plane
// database handle via DSN.
type Config struct {
	// DSN selects the backend automatically by prefix:
	//   - `postgres://...`, `postgresql://...`, or key-value `host=... dbname=...` -> PostgreSQL
	//   - empty / `:memory:` / file path / `file:...` -> pure-Go SQLite (`modernc.org/sqlite`)
	DSN             string
	MaxIdleConns    int
	MaxOpenConns    int
	ConnMaxLifetime time.Duration
	SkipAutoMigrate bool
	LogQueries      bool
}

// DetectDialect inspects a DSN string and returns `DialectPostgres` or `DialectSQLite`.
func DetectDialect(dsn string) Dialect {
	trimmed := strings.TrimSpace(dsn)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "postgres://") ||
		strings.HasPrefix(lower, "postgresql://") ||
		(strings.Contains(lower, "host=") && strings.Contains(lower, "dbname=")) {
		return DialectPostgres
	}
	return DialectSQLite
}

func gormConfig(logQueries bool) *gorm.Config {
	lvl := logger.Silent
	if logQueries {
		lvl = logger.Info
	}
	return &gorm.Config{
		Logger:                 logger.Default.LogMode(lvl),
		SkipDefaultTransaction: true,
		PrepareStmt:            false,
	}
}

func openPostgresSQLDB(pgDSN string, maxOpen, maxIdle int, maxLifetime time.Duration) (*sql.DB, error) {
	rawDB, err := sql.Open("pgx", strings.TrimSpace(pgDSN))
	if err != nil {
		return nil, err
	}
	if maxOpen <= 0 {
		maxOpen = 32
	}
	if maxIdle <= 0 {
		maxIdle = 8
	}
	rawDB.SetMaxOpenConns(maxOpen)
	rawDB.SetMaxIdleConns(maxIdle)
	if maxLifetime > 0 {
		rawDB.SetConnMaxLifetime(maxLifetime)
	}
	return rawDB, nil
}

func openSQLiteSQLDB(dsn string, maxOpen int) (*sql.DB, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" || trimmed == "local" {
		trimmed = ":memory:"
	}
	rawDB, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, err
	}
	if maxOpen <= 0 {
		maxOpen = 1
	}
	rawDB.SetMaxOpenConns(maxOpen)
	return rawDB, nil
}

func openSQLDB(cfg Config) (*sql.DB, Dialect, error) {
	dialect := DetectDialect(cfg.DSN)
	if dialect == DialectPostgres {
		rawDB, err := openPostgresSQLDB(cfg.DSN, cfg.MaxOpenConns, cfg.MaxIdleConns, cfg.ConnMaxLifetime)
		return rawDB, dialect, err
	}
	rawDB, err := openSQLiteSQLDB(cfg.DSN, cfg.MaxOpenConns)
	return rawDB, dialect, err
}

// Open opens a `*gorm.DB` (alongside its underlying `*sql.DB` and `Dialect`)
// and runs `Migrate` unless `cfg.SkipAutoMigrate` is set.
func Open(ctx context.Context, cfg Config) (*gorm.DB, *sql.DB, Dialect, error) {
	gdb, rawDB, dialect, err := OpenDialector(cfg)
	if err != nil {
		return nil, nil, dialect, err
	}
	if !cfg.SkipAutoMigrate {
		if err := Migrate(ctx, gdb); err != nil {
			_ = rawDB.Close()
			return nil, nil, dialect, err
		}
	}
	return gdb, rawDB, dialect, nil
}

// OpenDialector opens a `*gorm.DB` (alongside its underlying `*sql.DB` and `Dialect`)
// by auto-detecting PostgreSQL vs SQLite from `cfg.DSN`.
func OpenDialector(cfg Config) (*gorm.DB, *sql.DB, Dialect, error) {
	rawDB, dialect, err := openSQLDB(cfg)
	if err != nil {
		return nil, nil, dialect, err
	}
	gdb, _, err := wrapSQLDB(rawDB, dialect == DialectPostgres, cfg.LogQueries)
	if err != nil {
		_ = rawDB.Close()
		return nil, nil, dialect, err
	}
	return gdb, rawDB, dialect, nil
}

func wrapSQLDB(rawDB *sql.DB, isPostgres bool, logQueries bool) (*gorm.DB, Dialect, error) {
	if rawDB == nil {
		return nil, "", errors.New("control/db: nil database handle")
	}
	if isPostgres {
		gdb, err := gorm.Open(postgres.New(postgres.Config{
			Conn:                 rawDB,
			PreferSimpleProtocol: true,
		}), gormConfig(logQueries))
		return gdb, DialectPostgres, err
	}
	gdb, err := gorm.Open(gormlite.OpenDB(rawDB), gormConfig(logQueries))
	return gdb, DialectSQLite, err
}
