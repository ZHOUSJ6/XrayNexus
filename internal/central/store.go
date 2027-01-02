package central

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed *.sql
var migrationFiles embed.FS

func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(791834111);
            CREATE SCHEMA IF NOT EXISTS control;
            CREATE TABLE IF NOT EXISTS control.nexus_migrations (
                version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
            )`); err != nil {
			return err
		}
		var version, count int
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(version),0),count(*) FROM control.nexus_migrations").Scan(&version, &count); err != nil {
			return err
		}
		migrations, err := migrationFiles.ReadDir(".")
		if err != nil {
			return err
		}
		if count != version {
			return errors.New("database migration history is incomplete")
		}
		for i, m := range migrations {
			if m.Name() != fmt.Sprintf("%03d.sql", i+1) {
				return errors.New("missing migration file")
			}
		}
		if version < 0 || version > len(migrations) {
			return fmt.Errorf("unsupported schema version %d", version)
		}
		for i := version; i < len(migrations); i++ {
			sql, err := migrationFiles.ReadFile(migrations[i].Name())
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %d: %w", i+1, err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO control.nexus_migrations(version) VALUES ($1)", i+1); err != nil {
				return err
			}
		}
		return nil
	})
}

type Node struct {
	PublicHost string     `json:"public_host"`
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Created    time.Time  `json:"created_at"`
	LastSeen   *time.Time `json:"last_seen"`
	Revoked    bool       `json:"revoked"`
	Deleted    bool       `json:"deleted,omitempty"`
	Online     bool       `json:"online"`
	Role       string     `json:"role"`
	Active     int        `json:"active_connections"`
	Up         int64      `json:"uplink_bytes"`
	Down       int64      `json:"downlink_bytes"`
	Entry      int64      `json:"entry_bytes"`
	Relay      int64      `json:"relay_bytes"`
}
type Bucket struct {
	At       time.Time `json:"at"`
	Reported bool      `json:"reported"`
	Up       int64     `json:"uplink_bytes"`
	Down     int64     `json:"downlink_bytes"`
}
type Operation struct {
	Revision *int64    `json:"revision,omitempty"`
	FlowID   *int64    `json:"flow_id,omitempty"`
	Outcome  *string   `json:"outcome,omitempty"`
	At       time.Time `json:"at"`
	Name     string    `json:"node"`
	Action   string    `json:"action"`
}
type Snapshot struct {
	Now          time.Time   `json:"now"`
	Nodes        []Node      `json:"nodes"`
	DeletedNodes []Node      `json:"deleted_nodes,omitempty"`
	Series       []Bucket    `json:"series"`
	Operations   []Operation `json:"operations"`
}

var (
	errToken    = errors.New("invalid node token")
	errConflict = errors.New("report ID conflict")
	errVersion  = errors.New("node already reports through v2 batches")
)

func (s *Server) changeNode(ctx context.Context, id uuid.UUID, name, action string) (string, error) {
	token := ""
	var key []byte
	if action != "revoke" {
		token = "nx_" + randomKey()
		digest := sha256.Sum256([]byte(token))
		key = digest[:]
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if action == "create" {
			if _, err := tx.Exec(ctx, "INSERT INTO control.nodes (id,name,token_sha) VALUES ($1,$2,$3)", id, name, key); err != nil {
				return err
			}
		} else {
			result, err := tx.Exec(ctx, "UPDATE control.nodes SET token_sha=$1, last_seen=NULL, connections=0 WHERE id=$2 AND deleted_at IS NULL", key, id)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE control.operations SET outcome='interrupted' WHERE node_id=$1 AND outcome IN ('pending','queued')", id); err != nil {
				return err
			}
			if action == "revoke" {
				if _, err := tx.Exec(ctx, "UPDATE control.subscriptions SET token_sha=NULL WHERE node_id=$1", id); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "UPDATE control.managed SET token_sha=NULL,last_seen=NULL WHERE node_id=$1", id); err != nil {
					return err
				}
			}
			if result.RowsAffected() != 1 {
				return pgx.ErrNoRows
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES ($1,$2)", id, action)
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// deleteNode removes a node (active or already revoked) from active node lists
// while preserving its traffic history, audit operations, identities and closed
// alert records. All node credentials and legacy subscriptions are revoked
// immediately, user bindings on the node are removed, open alerts are closed,
// and cross-node dynamic subscriptions drop explicit targets for this node (or
// are revoked if this was their only explicit target so a user-scoped
// subscription can never silently widen to other nodes).
func (s *Server) deleteNode(ctx context.Context, id uuid.UUID) error {
	nodeText := id.String()
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Follow the global lock order: lock the node row first so concurrent
		// ingestion, control sync, user sync and config edits serialize here.
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM control.nodes WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", id).Scan(&locked); err != nil {
			return err
		}
		// Serialize alert incident closure with alerts.evaluate(), which never
		// row-locks control.nodes.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(791834113)"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE control.nodes SET token_sha=NULL, last_seen=NULL, connections=0, deleted_at=now() WHERE id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE control.operations SET outcome='interrupted' WHERE node_id=$1 AND outcome IN ('pending','queued')", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE control.subscriptions SET token_sha=NULL WHERE node_id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE control.managed SET token_sha=NULL, last_seen=NULL WHERE node_id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM control.user_bindings WHERE node_id=$1", id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `WITH affected AS (
			SELECT d.id,
				coalesce(
					(SELECT jsonb_agg(elem ORDER BY ord)
					 FROM jsonb_array_elements(d.targets) WITH ORDINALITY AS t(elem, ord)
					 WHERE elem->>'node_id' IS DISTINCT FROM $1),
					'[]'::jsonb
				) AS remaining
			FROM control.dynamic_subscriptions d
			WHERE d.token_sha IS NOT NULL
			  AND jsonb_array_length(d.targets) > 0
			  AND EXISTS (
				  SELECT 1 FROM jsonb_array_elements(d.targets) elem
				  WHERE elem->>'node_id' = $1
			  )
		)
		UPDATE control.dynamic_subscriptions d
		SET targets = CASE WHEN jsonb_array_length(a.remaining) > 0 THEN a.remaining ELSE d.targets END,
			token_sha = CASE WHEN jsonb_array_length(a.remaining) > 0 THEN d.token_sha ELSE NULL END,
			updated_at = now()
		FROM affected a
		WHERE d.id = a.id`, nodeText); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE control.incidents SET closed=now() WHERE object=$1 AND closed IS NULL", nodeText); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM control.deliveries WHERE sent_at IS NULL AND incident IN (SELECT id FROM control.incidents WHERE object=$1)", nodeText); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES ($1,'delete')", id)
		return err
	})
}

// Bytes are deltas for a reporting interval, never lifetime counters.
type Report struct {
	ID     uuid.UUID `json:"report_id"`
	Up     int64     `json:"uplink_bytes"`
	Down   int64     `json:"downlink_bytes"`
	Active int       `json:"active_connections"`
}

func (r Report) valid() bool {
	return r.ID != uuid.Nil && r.Up >= 0 && r.Down >= 0 && r.Up <= 1<<50 && r.Down <= 1<<50 && r.Active >= 0 && r.Active <= 10000000
}

func (s *Server) ingest(ctx context.Context, token string, report Report) (bool, error) {
	return s.ingestWithHost(ctx, token, report, nil)
}

func (s *Server) ingestWithHost(ctx context.Context, token string, report Report, r *http.Request) (bool, error) {
	hash := sha256.Sum256([]byte(token))
	encoded, _ := json.Marshal(report)
	digest := sha256.Sum256(encoded)
	duplicate := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Serialize a node's updates with credential rotation. Different nodes can report concurrently.
		var node uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM control.nodes WHERE token_sha=$1 FOR UPDATE", hash[:]).Scan(&node); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errToken
			}
			return err
		}
		// Console verification submits an empty heartbeat from the administrator's browser.
		if r != nil && (report.Up > 0 || report.Down > 0 || report.Active > 0) {
			if err := fillPublicHost(ctx, tx, node, requestPublicIP(r)); err != nil {
				return err
			}
		}
		// A node migrated to v2 batches keeps v1 only as an idempotent retry
		// channel. New v1 intervals would double-count bytes the batches
		// already booked, so they are refused without a receipt; even a
		// retry acknowledges but writes nothing, leaving the live
		// connection count to the cursor.
		var migrated bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM traffic.cursors WHERE node_id=$1)", node).Scan(&migrated); err != nil {
			return err
		}
		if migrated {
			var previous []byte
			if err := tx.QueryRow(ctx, "SELECT digest FROM traffic.receipts WHERE node_id=$1 AND report_id=$2", node, report.ID).Scan(&previous); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return errVersion
				}
				return err
			}
			if !bytes.Equal(previous, digest[:]) {
				return errConflict
			}
			duplicate = true
			return nil
		}
		var at time.Time
		err := tx.QueryRow(ctx, `INSERT INTO traffic.receipts(node_id,report_id,digest,accepted_at)
            VALUES ($1,$2,$3,clock_timestamp()) ON CONFLICT DO NOTHING RETURNING accepted_at`, node, report.ID, digest[:]).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			var previous []byte
			if err := tx.QueryRow(ctx, "SELECT digest FROM traffic.receipts WHERE node_id=$1 AND report_id=$2", node, report.ID).Scan(&previous); err != nil {
				return err
			}
			if !bytes.Equal(previous, digest[:]) {
				return errConflict
			}
			duplicate = true
			return nil
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO traffic.node_hour AS h(node_id,bucket,uplink,downlink) VALUES($1,$2,$3,$4)
            ON CONFLICT (node_id,bucket) DO UPDATE SET uplink=h.uplink+excluded.uplink, downlink=h.downlink+excluded.downlink`,
			node, at.UTC().Truncate(time.Hour), report.Up, report.Down); err != nil {
			return err
		}
		// The console's verification heartbeat carries zero traffic and zero
		// connections because it cannot know the node state; it must prove
		// reachability without clobbering the live connection count.
		if report.Up == 0 && report.Down == 0 && report.Active == 0 {
			_, err = tx.Exec(ctx, "UPDATE control.nodes SET last_seen=$1 WHERE id=$2", at, node)
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE control.nodes SET last_seen=$1, connections=$2 WHERE id=$3", at, report.Active, node)
		return err
	})
	return duplicate, err
}

// snapshot keeps the historical UTC entry point so existing callers and
// tests stay untouched.
func (s *Server) snapshot(ctx context.Context, period string, filter *uuid.UUID) (Snapshot, error) {
	return s.snapshotIn(ctx, period, filter, time.UTC, "UTC")
}

// snapshotIn aligns 7d/30d day buckets to the requested IANA timezone
// (parseTimezone output); the hourly 24h window stays on the fixed UTC grid.
func (s *Server) snapshotIn(ctx context.Context, period string, filter *uuid.UUID, loc *time.Location, tzName string) (Snapshot, error) {
	if loc == nil || tzName == "" {
		loc, tzName = time.UTC, "UTC"
	}
	var result Snapshot
	result.Nodes = []Node{}
	result.Operations = []Operation{}
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT now()").Scan(&result.Now); err != nil {
			return err
		}
		result.Now = result.Now.UTC()
		width, count, unit := time.Hour, 24, "hour"
		switch period {
		case "7d":
			width, count, unit = 24*time.Hour, 7, "day"
		case "30d":
			width, count, unit = 24*time.Hour, 30, "day"
		}
		start := result.Now.Truncate(width).Add(-time.Duration(count-1) * width)
		var startLocal time.Time
		if unit == "day" {
			startLocal = localDayStart(result.Now, loc).AddDate(0, 0, -(count - 1))
			start = startLocal.UTC()
		}
		// A v2 node's connection count is only as fresh as its last batch.
		// Apply the same five-second window as the live view so a stale
		// snapshot never presents yesterday's snapshot as active.
		nodes, err := tx.Query(ctx, `SELECT n.id,n.name,n.created_at,n.last_seen,n.token_sha IS NULL,n.deleted_at IS NOT NULL,
            CASE WHEN c.node_id IS NOT NULL AND c.observed_at NOT BETWEEN now()-interval '5 seconds' AND now()+interval '2 seconds'
             THEN 0 ELSE n.connections END,
            coalesce(t.up,0)::bigint,coalesce(t.down,0)::bigint,coalesce(t.entry,0)::bigint,coalesce(t.relay,0)::bigint,
            coalesce(r.role,'unknown'),n.public_host FROM control.nodes n
            LEFT JOIN (SELECT node_id,sum(uplink) up,sum(downlink) down,sum(entry_bytes) entry,sum(relay_bytes) relay FROM traffic.node_hour WHERE bucket >= $1 GROUP BY node_id) t ON n.id=t.node_id
            LEFT JOIN LATERAL (SELECT role FROM control.roles WHERE node_id=n.id AND effective<=now() ORDER BY effective DESC LIMIT 1) r ON true
            LEFT JOIN traffic.cursors c ON c.node_id=n.id
            ORDER BY n.created_at DESC,n.id`, start)
		if err != nil {
			return err
		}
		for nodes.Next() {
			var n Node
			if err = nodes.Scan(&n.ID, &n.Name, &n.Created, &n.LastSeen, &n.Revoked, &n.Deleted, &n.Active, &n.Up, &n.Down, &n.Entry, &n.Relay, &n.Role, &n.PublicHost); err != nil {
				return err
			}
			n.Up = bidirectional(n.Up)
			n.Down = bidirectional(n.Down)
			n.Entry = bidirectional(n.Entry)
			n.Relay = bidirectional(n.Relay)
			n.Online = !n.Deleted && !n.Revoked && n.LastSeen != nil && result.Now.Sub(*n.LastSeen) < 90*time.Second
			if !n.Online {
				n.Active = 0
			}
			if n.Deleted {
				result.DeletedNodes = append(result.DeletedNodes, n)
			} else {
				result.Nodes = append(result.Nodes, n)
			}
		}
		if err = nodes.Err(); err != nil {
			return err
		}
		result.Series = make([]Bucket, count)
		// Day buckets follow the requester's calendar (DST included), so row
		// instants match by absolute midnight time instead of arithmetic slots.
		var indexByUnix map[int64]int
		if unit == "day" {
			indexByUnix = make(map[int64]int, count)
			for i := range result.Series {
				at := startLocal.AddDate(0, 0, i).UTC()
				result.Series[i].At = at
				indexByUnix[at.Unix()] = i
			}
		} else {
			for i := range result.Series {
				result.Series[i].At = start.Add(time.Duration(i) * width)
			}
		}
		var series pgx.Rows
		if unit == "day" {
			series, err = tx.Query(ctx, `SELECT date_trunc('day',bucket,$3::text),sum(uplink)::bigint,sum(downlink)::bigint
          FROM traffic.node_hour WHERE bucket >= $1 AND ($2::uuid IS NULL OR node_id=$2)
          GROUP BY 1 ORDER BY 1`, start, filter, tzName)
		} else {
			series, err = tx.Query(ctx, `SELECT date_trunc($1::text,bucket,'UTC'),sum(uplink)::bigint,sum(downlink)::bigint
          FROM traffic.node_hour WHERE bucket >= $2 AND ($3::uuid IS NULL OR node_id=$3)
          GROUP BY 1 ORDER BY 1`, unit, start, filter)
		}
		if err != nil {
			return err
		}
		for series.Next() {
			var b Bucket
			if err = series.Scan(&b.At, &b.Up, &b.Down); err != nil {
				return err
			}
			b.Up = bidirectional(b.Up)
			b.Down = bidirectional(b.Down)
			if indexByUnix == nil {
				i := int(b.At.Sub(start) / width)
				if i >= 0 && i < count {
					result.Series[i].Reported = true
					result.Series[i].Up = b.Up
					result.Series[i].Down = b.Down
				}
				continue
			}
			if i, ok := indexByUnix[b.At.UTC().Unix()]; ok {
				result.Series[i].Reported = true
				result.Series[i].Up = b.Up
				result.Series[i].Down = b.Down
			}
		}
		if err = series.Err(); err != nil {
			return err
		}
		ops, err := tx.Query(ctx, `SELECT op.at,n.name,op.action,op.flow_id,op.revision,
 CASE WHEN op.outcome IN ('pending','queued') AND op.expires_at<=now() THEN 'expired' ELSE op.outcome END FROM control.operations op JOIN control.nodes n ON n.id=op.node_id ORDER BY op.id DESC LIMIT 50`)
		if err != nil {
			return err
		}
		for ops.Next() {
			var op Operation
			if err = ops.Scan(&op.At, &op.Name, &op.Action, &op.FlowID, &op.Revision, &op.Outcome); err != nil {
				return err
			}
			result.Operations = append(result.Operations, op)
		}
		return ops.Err()
	})
	return result, err
}
