// Package sqlite opens the SQLite database used by controld.
package sqlite

import (
	"database/sql"

	_ "modernc.org/sqlite"
)

// OpenDB opens and configures a SQLite *sql.DB owned by vbot-controld.
func OpenDB(dsn string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
