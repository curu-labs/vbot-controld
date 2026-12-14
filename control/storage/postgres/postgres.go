// Package postgres opens the PostgreSQL database used by controld.
package postgres

import (
	"database/sql"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// OpenDB opens and configures a PostgreSQL *sql.DB owned by vbot-controld.
func OpenDB(pgDSN string) (*sql.DB, error) {
	db, err := sql.Open("pgx", pgDSN)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(8)
	return db, nil
}
