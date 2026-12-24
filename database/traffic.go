package database

import (
	"database/sql"
	"fmt"
	"time"
)

// TrafficCounter stores the last seen WireGuard counters and accumulated totals.
type TrafficCounter struct {
	ClientID  int64
	LastRx    int64
	LastTx    int64
	TotalRx   int64
	TotalTx   int64
	UpdatedAt time.Time
}

// TrafficSample is one historical traffic snapshot.
type TrafficSample struct {
	SampledAt     time.Time
	UploadBytes   int64
	DownloadBytes int64
}

// GetTrafficCounter returns the stored counter row for a client.
func (db *DB) GetTrafficCounter(clientID int64) (*TrafficCounter, error) {
	var item TrafficCounter
	var updated string
	err := db.sql.QueryRow(
		`SELECT client_id, last_rx, last_tx, total_rx, total_tx, updated_at FROM traffic_counters WHERE client_id = ?`,
		clientID,
	).Scan(&item.ClientID, &item.LastRx, &item.LastTx, &item.TotalRx, &item.TotalTx, &updated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get traffic counter: %w", err)
	}
	item.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return &item, nil
}

// SaveTrafficCounter upserts a client's traffic counters.
func (db *DB) SaveTrafficCounter(item TrafficCounter) error {
	_, err := db.sql.Exec(
		`INSERT INTO traffic_counters(client_id, last_rx, last_tx, total_rx, total_tx, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(client_id) DO UPDATE SET
		 last_rx = excluded.last_rx,
		 last_tx = excluded.last_tx,
		 total_rx = excluded.total_rx,
		 total_tx = excluded.total_tx,
		 updated_at = excluded.updated_at`,
		item.ClientID,
		item.LastRx,
		item.LastTx,
		item.TotalRx,
		item.TotalTx,
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("save traffic counter: %w", err)
	}
	return nil
}

// ListTrafficCounters returns all stored client totals.
func (db *DB) ListTrafficCounters() ([]TrafficCounter, error) {
	rows, err := db.sql.Query(`SELECT client_id, last_rx, last_tx, total_rx, total_tx, updated_at FROM traffic_counters`)
	if err != nil {
		return nil, fmt.Errorf("list traffic counters: %w", err)
	}
	defer rows.Close()

	var items []TrafficCounter
	for rows.Next() {
		var item TrafficCounter
		var updated string
		if err := rows.Scan(&item.ClientID, &item.LastRx, &item.LastTx, &item.TotalRx, &item.TotalTx, &updated); err != nil {
			return nil, fmt.Errorf("scan traffic counter: %w", err)
		}
		item.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteTrafficCounter removes counters for a deleted client.
func (db *DB) DeleteTrafficCounter(clientID int64) error {
	_, err := db.sql.Exec(`DELETE FROM traffic_counters WHERE client_id = ?`, clientID)
	if err != nil {
		return fmt.Errorf("delete traffic counter: %w", err)
	}
	return nil
}

// InsertTrafficSample stores one history point.
func (db *DB) InsertTrafficSample(sample TrafficSample) error {
	_, err := db.sql.Exec(
		`INSERT INTO traffic_history(sampled_at, upload_bytes, download_bytes) VALUES(?, ?, ?)`,
		sample.SampledAt.UTC().Format(time.RFC3339),
		sample.UploadBytes,
		sample.DownloadBytes,
	)
	if err != nil {
		return fmt.Errorf("insert traffic sample: %w", err)
	}
	return nil
}

// ListTrafficHistory returns samples since the given time.
func (db *DB) ListTrafficHistory(since time.Time) ([]TrafficSample, error) {
	rows, err := db.sql.Query(
		`SELECT sampled_at, upload_bytes, download_bytes FROM traffic_history WHERE sampled_at >= ? ORDER BY sampled_at`,
		since.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return nil, fmt.Errorf("list traffic history: %w", err)
	}
	defer rows.Close()

	var items []TrafficSample
	for rows.Next() {
		var item TrafficSample
		var sampled string
		if err := rows.Scan(&sampled, &item.UploadBytes, &item.DownloadBytes); err != nil {
			return nil, fmt.Errorf("scan traffic history: %w", err)
		}
		item.SampledAt, _ = time.Parse(time.RFC3339, sampled)
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteTrafficHistoryBefore removes old samples.
func (db *DB) DeleteTrafficHistoryBefore(before time.Time) error {
	_, err := db.sql.Exec(`DELETE FROM traffic_history WHERE sampled_at < ?`, before.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("delete traffic history: %w", err)
	}
	return nil
}
