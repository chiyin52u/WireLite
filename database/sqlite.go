package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schemaVersion = "3"

// DB wraps the SQLite connection used by WireLite.
type DB struct {
	sql *sql.DB
}

// Open creates the database file and parent directory, then applies the schema.
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetConnMaxLifetime(0)

	db := &DB{sql: sqlDB}
	if err := db.ping(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	if err := db.migrate(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	return db, nil
}

// Ping checks that SQLite is reachable.
func (db *DB) Ping() error {
	return db.ping()
}

// Close releases the SQLite connection.
func (db *DB) Close() error {
	if db == nil || db.sql == nil {
		return nil
	}
	return db.sql.Close()
}

// SQL exposes the underlying connection for later phases.
func (db *DB) SQL() *sql.DB {
	return db.sql
}

func (db *DB) ping() error {
	if err := db.sql.Ping(); err != nil {
		return fmt.Errorf("ping sqlite: %w", err)
	}
	return nil
}

func (db *DB) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS schema_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS server_keys (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	public_key TEXT NOT NULL,
	private_key TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	public_key TEXT NOT NULL UNIQUE,
	private_key TEXT NOT NULL,
	address TEXT NOT NULL UNIQUE,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_counters (
	client_id INTEGER PRIMARY KEY,
	last_rx INTEGER NOT NULL DEFAULT 0,
	last_tx INTEGER NOT NULL DEFAULT 0,
	total_rx INTEGER NOT NULL DEFAULT 0,
	total_tx INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	sampled_at TEXT NOT NULL,
	upload_bytes INTEGER NOT NULL,
	download_bytes INTEGER NOT NULL
);
`
	if _, err := db.sql.Exec(schema); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	_, err := db.sql.Exec(
		`INSERT INTO schema_meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		"schema_version",
		schemaVersion,
	)
	if err != nil {
		return fmt.Errorf("write schema version: %w", err)
	}
	_, err = db.sql.Exec(
		`INSERT INTO schema_meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO NOTHING`,
		"initialized_at",
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("write init time: %w", err)
	}
	return nil
}
