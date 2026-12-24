package database

import (
	"database/sql"
	"fmt"
	"time"
)

// Client is a stored WireGuard peer.
type Client struct {
	ID         int64
	Name       string
	PublicKey  string
	PrivateKey string
	Address    string
	Enabled    bool
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ServerKeys holds the WireGuard server key pair.
type ServerKeys struct {
	PublicKey  string
	PrivateKey string
}

// GetServerKeys returns the stored server key pair.
func (db *DB) GetServerKeys() (*ServerKeys, error) {
	var keys ServerKeys
	err := db.sql.QueryRow(`SELECT public_key, private_key FROM server_keys WHERE id = 1`).Scan(&keys.PublicKey, &keys.PrivateKey)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get server keys: %w", err)
	}
	return &keys, nil
}

// SaveServerKeys stores the server key pair once.
func (db *DB) SaveServerKeys(keys ServerKeys) error {
	_, err := db.sql.Exec(
		`INSERT INTO server_keys(id, public_key, private_key, created_at) VALUES(1, ?, ?, ?)`,
		keys.PublicKey,
		keys.PrivateKey,
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("save server keys: %w", err)
	}
	return nil
}

// ListClients returns clients ordered by id.
func (db *DB) ListClients() ([]Client, error) {
	rows, err := db.sql.Query(`SELECT id, name, public_key, private_key, address, enabled, created_at, updated_at FROM clients ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	defer rows.Close()

	var clients []Client
	for rows.Next() {
		client, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

// GetClient returns one client by id.
func (db *DB) GetClient(id int64) (*Client, error) {
	row := db.sql.QueryRow(`SELECT id, name, public_key, private_key, address, enabled, created_at, updated_at FROM clients WHERE id = ?`, id)
	client, err := scanClient(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// InsertClient stores a new client and returns its id.
func (db *DB) InsertClient(client Client) (int64, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := db.sql.Exec(
		`INSERT INTO clients(name, public_key, private_key, address, enabled, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		client.Name,
		client.PublicKey,
		client.PrivateKey,
		client.Address,
		boolToInt(client.Enabled),
		now,
		now,
	)
	if err != nil {
		return 0, fmt.Errorf("insert client: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("client id: %w", err)
	}
	return id, nil
}

// SetClientEnabled updates the enabled flag.
func (db *DB) SetClientEnabled(id int64, enabled bool) error {
	res, err := db.sql.Exec(
		`UPDATE clients SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled),
		time.Now().UTC().Format(time.RFC3339),
		id,
	)
	if err != nil {
		return fmt.Errorf("update client: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update client: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteClient removes a client record.
func (db *DB) DeleteClient(id int64) error {
	res, err := db.sql.Exec(`DELETE FROM clients WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete client: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete client: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UsedAddresses returns allocated client VPN addresses.
func (db *DB) UsedAddresses() ([]string, error) {
	rows, err := db.sql.Query(`SELECT address FROM clients`)
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	defer rows.Close()

	var addresses []string
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, fmt.Errorf("scan address: %w", err)
		}
		addresses = append(addresses, address)
	}
	return addresses, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanClient(s scanner) (Client, error) {
	var client Client
	var enabled int
	var created, updated string
	if err := s.Scan(&client.ID, &client.Name, &client.PublicKey, &client.PrivateKey, &client.Address, &enabled, &created, &updated); err != nil {
		return Client{}, err
	}
	client.Enabled = enabled == 1
	client.CreatedAt, _ = time.Parse(time.RFC3339, created)
	client.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return client, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
