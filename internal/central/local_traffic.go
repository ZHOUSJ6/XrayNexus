//go:build standalone

package central

// Standalone SQLite traffic storage for the single local node. This module
// mirrors the central PostgreSQL pipeline (batch validation, cursor advance,
// minute facts, hour series, gap records) on one embedded database. It is
// compiled only with the standalone build tag and only touches *sql.DB.
//
// Timestamps are stored as UTC Unix milliseconds in INTEGER columns so no
// driver-side time parsing participates in correctness. Live flows are kept
// as the same JSON the central cursor column holds.
//
// The connection is owned by the caller: WAL, FULL synchronisation,
// busy_timeout and MaxOpenConns(1) are configured before initTraffic runs.
// With a single pooled connection every transaction must run all of its
// statements through the *sql.Tx handle — never s.db — or the pool deadlocks.

import (
	"context"
	"database/sql"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver; registered for the standalone build
)

var localTrafficSchema = []string{
	`CREATE TABLE IF NOT EXISTS traffic_meta (
		singleton INTEGER PRIMARY KEY CHECK(singleton=1),
		name TEXT NOT NULL,
		role TEXT NOT NULL,
		public_host TEXT NOT NULL DEFAULT '',
		plan TEXT NOT NULL DEFAULT '',
		created_ms INTEGER NOT NULL,
		last_seen_ms INTEGER,
		connections INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS traffic_subjects (
		node_id TEXT NOT NULL,
		kind TEXT NOT NULL CHECK(kind IN ('ip','user')),
		subject TEXT NOT NULL,
		usage INTEGER NOT NULL DEFAULT 0 CHECK(usage>=0),
		uplink INTEGER NOT NULL DEFAULT 0 CHECK(uplink>=0),
		downlink INTEGER NOT NULL DEFAULT 0 CHECK(downlink>=0),
		first_ms INTEGER NOT NULL,
		last_ms INTEGER NOT NULL,
		PRIMARY KEY(node_id,kind,subject)
	)`,
	`CREATE TABLE IF NOT EXISTS traffic_epochs (
		node_id TEXT NOT NULL,
		epoch TEXT NOT NULL,
		PRIMARY KEY(node_id,epoch)
	)`,
	`CREATE TABLE IF NOT EXISTS traffic_cursors (
		node_id TEXT PRIMARY KEY,
		epoch TEXT NOT NULL,
		seq INTEGER NOT NULL,
		last_id INTEGER NOT NULL,
		observed_ms INTEGER NOT NULL,
		skipped INTEGER NOT NULL,
		live TEXT NOT NULL,
		policy TEXT NOT NULL DEFAULT '',
		FOREIGN KEY(node_id,epoch) REFERENCES traffic_epochs(node_id,epoch)
	)`,
	`CREATE TABLE IF NOT EXISTS traffic_batch_receipts (
		node_id TEXT NOT NULL,
		epoch TEXT NOT NULL,
		seq INTEGER NOT NULL,
		digest BLOB NOT NULL CHECK(length(digest)=32),
		received_ms INTEGER NOT NULL,
		PRIMARY KEY(node_id,epoch,seq),
		FOREIGN KEY(node_id,epoch) REFERENCES traffic_epochs(node_id,epoch)
	)`,
	`CREATE INDEX IF NOT EXISTS batch_receipts_age ON traffic_batch_receipts(received_ms)`,
	`CREATE TABLE IF NOT EXISTS traffic_gaps (
		node_id TEXT NOT NULL,
		observed_ms INTEGER NOT NULL,
		reason TEXT NOT NULL,
		affected INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS gaps_time ON traffic_gaps(node_id,observed_ms)`,
	`CREATE TABLE IF NOT EXISTS traffic_minute (
		node_id TEXT NOT NULL,
		bucket_ms INTEGER NOT NULL,
		source_ip TEXT NOT NULL,
		user_id TEXT NOT NULL,
		domain TEXT NOT NULL,
		target_ip TEXT NOT NULL,
		inbound TEXT NOT NULL,
		outbound TEXT NOT NULL,
		network TEXT NOT NULL,
		category TEXT NOT NULL,
		service TEXT NOT NULL,
		rule_version TEXT NOT NULL,
		partial INTEGER NOT NULL,
		grain INTEGER NOT NULL DEFAULT 0 CHECK(grain BETWEEN 0 AND 2),
		uplink INTEGER NOT NULL CHECK(uplink>=0),
		downlink INTEGER NOT NULL CHECK(downlink>=0),
		starts INTEGER NOT NULL CHECK(starts>=0),
		first_ms INTEGER NOT NULL,
		last_ms INTEGER NOT NULL,
		rule_id TEXT NOT NULL DEFAULT '',
		source_geo TEXT NOT NULL DEFAULT '{}',
		target_geo TEXT NOT NULL DEFAULT '{}',
		PRIMARY KEY(node_id,bucket_ms,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain)
	)`,
	`CREATE INDEX IF NOT EXISTS minute_time ON traffic_minute(bucket_ms)`,
	`CREATE TABLE IF NOT EXISTS traffic_node_hour (
		node_id TEXT NOT NULL,
		bucket_ms INTEGER NOT NULL,
		uplink INTEGER NOT NULL CHECK(uplink>=0),
		downlink INTEGER NOT NULL CHECK(downlink>=0),
		PRIMARY KEY(node_id,bucket_ms)
	)`,
	`CREATE INDEX IF NOT EXISTS node_hour_time ON traffic_node_hour(bucket_ms)`,
}

// initTraffic creates the schema and seeds the single-node meta row. The
// local machine is always a known entry node; its identity comes from the
// caller-provided node UUID. Safe to call again; existing rows are kept.
func (s *localServer) initTraffic() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hasSubjects bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='traffic_subjects')`).Scan(&hasSubjects); err != nil {
		return err
	}
	for _, ddl := range localTrafficSchema {
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	var hasHost bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('traffic_meta') WHERE name='public_host')`).Scan(&hasHost); err != nil {
		return err
	}
	if !hasHost {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE traffic_meta ADD COLUMN public_host TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	var hasPlan bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('traffic_meta') WHERE name='plan')`).Scan(&hasPlan); err != nil {
		return err
	}
	if !hasPlan {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE traffic_meta ADD COLUMN plan TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	// Older databases have minute facts but no subject ledger. Seed it once,
	// atomically with table creation, so reopening never counts traffic twice.
	if !hasSubjects {
		for _, col := range []struct{ kind, field string }{{"ip", "source_ip"}, {"user", "user_id"}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_subjects(node_id,kind,subject,usage,uplink,downlink,first_ms,last_ms)
				SELECT node_id,?,`+col.field+`,sum(uplink+downlink),sum(uplink),sum(downlink),min(first_ms),max(last_ms)
				FROM traffic_minute WHERE `+col.field+`<>'' GROUP BY node_id,`+col.field, col.kind); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO traffic_meta(singleton,name,role,created_ms)
		VALUES(1,'本机','entry',?)`, time.Now().UTC().UnixMilli()); err != nil {
		return err
	}
	if err := fillLocalPublicHost(ctx, tx, detectLocalPublicIP("")); err != nil {
		return err
	}
	return tx.Commit()
}

func fillLocalPublicHost(ctx context.Context, tx *sql.Tx, ip string) error {
	if ip == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, "UPDATE traffic_meta SET public_host=? WHERE singleton=1 AND public_host=''", ip)
	return err
}

func localBool(v bool) int {
	if v {
		return 1
	}
	return 0
}
