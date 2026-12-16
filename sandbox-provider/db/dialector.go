package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/curu-labs/vbot-controld/telemetry/gormotel"
	"github.com/ncruces/go-sqlite3/gormlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"
)

// Dialect enumerates the two supported relational engines (`postgres` and `sqlite`).
type Dialect string

const (
	DialectPostgres Dialect = "postgres"
	DialectSQLite   Dialect = "sqlite"
)

// Config configures `Open` when opening a standalone GORM database handle via DSN
// (inspired by `new-api`'s `chooseDB` auto-routing).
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

func gormConfig(dbSystem string, logQueries bool) *gorm.Config {
	return &gorm.Config{
		Logger:                 gormotel.NewLogger(dbSystem, logQueries, 0),
		SkipDefaultTransaction: true,
		PrepareStmt:            false,
	}
}

// OpenDialector opens a `*gorm.DB` by auto-detecting PostgreSQL vs SQLite from `cfg.DSN`
// and applying connection pool settings.
func OpenDialector(cfg Config) (*gorm.DB, Dialect, error) {
	dialect := DetectDialect(cfg.DSN)
	dsn := strings.TrimSpace(cfg.DSN)

	if dialect == DialectPostgres {
		gdb, err := gorm.Open(postgres.New(postgres.Config{
			DSN:                  dsn,
			PreferSimpleProtocol: true,
		}), gormConfig("postgresql", cfg.LogQueries))
		if err != nil {
			return nil, dialect, err
		}
		_ = gdb.Use(gormotel.NewPlugin("postgresql"))
		rawDB, err := gdb.DB()
		if err != nil {
			return nil, dialect, err
		}
		if cfg.MaxIdleConns > 0 {
			rawDB.SetMaxIdleConns(cfg.MaxIdleConns)
		}
		if cfg.MaxOpenConns > 0 {
			rawDB.SetMaxOpenConns(cfg.MaxOpenConns)
		}
		if cfg.ConnMaxLifetime > 0 {
			rawDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
		}
		return gdb, dialect, nil
	}

	if dsn == "" || dsn == "local" {
		dsn = ":memory:"
	}
	rawDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, dialect, err
	}
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 1
	}
	rawDB.SetMaxOpenConns(maxOpen)

	gdb, err := gorm.Open(gormlite.OpenDB(rawDB), gormConfig("sqlite", cfg.LogQueries))
	if err != nil {
		_ = rawDB.Close()
		return nil, dialect, err
	}
	_ = gdb.Use(gormotel.NewPlugin("sqlite"))
	return gdb, dialect, nil
}

// WrapSQLDB wraps an existing `*sql.DB` pool (such as `controld`'s shared handle) in GORM.
func WrapSQLDB(rawDB *sql.DB, isPostgres bool) (*gorm.DB, Dialect, error) {
	if rawDB == nil {
		return nil, "", errors.New("nil database handle")
	}
	if isPostgres {
		gdb, err := gorm.Open(postgres.New(postgres.Config{
			Conn:                 rawDB,
			PreferSimpleProtocol: true,
		}), gormConfig("postgresql", false))
		if err == nil {
			_ = gdb.Use(gormotel.NewPlugin("postgresql"))
		}
		return gdb, DialectPostgres, err
	}
	gdb, err := gorm.Open(gormlite.OpenDB(rawDB), gormConfig("sqlite", false))
	if err == nil {
		_ = gdb.Use(gormotel.NewPlugin("sqlite"))
	}
	return gdb, DialectSQLite, err
}
