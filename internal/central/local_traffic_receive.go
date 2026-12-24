//go:build standalone

package central

// Local v2 batch receive path for standalone mode. Same wire protocol and
// semantics as the central receive endpoint: full batch validation, digest
// idempotency per (epoch,seq), epoch anti-backflow, strict cursor sequence,
// minute/hour accumulation and gap records. The panel routes authenticate
// the caller before this handler runs, so no token check lives here.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"xraynexus/internal/hoststats"
	"xraynexus/internal/meter"
)

func (s *localServer) localReceive(w http.ResponseWriter, r *http.Request) {
	batch, delta, ok := decodeFrame(w, r)
	if !ok {
		fail(w, 400, "批次格式无效")
		return
	}
	duplicate, err := s.storeLocalBatchFrame(r.Context(), batch, delta, hoststats.ParsePublicIP(r.Header.Get(hoststats.PublicIPHeader)))
	switch {
	case errors.Is(err, errConflict):
		fail(w, 409, "已接收同号不同内容的批次")
	case errors.Is(err, errSequence):
		fail(w, 409, "批次不连续或累计值异常，请核对待补报批次")
	case err != nil:
		fail(w, 503, "接收未确认，请保留原批次重试")
	default:
		// Standalone has no queued disconnect commands yet; the ACK shape
		// matches the central endpoint so the same agent client can talk to it.
		w.Header().Set(meter.DeltaHeader, meter.DeltaV1)
		reply(w, 200, map[string]any{"epoch": batch.Epoch, "seq": batch.Seq, "duplicate": duplicate, "disconnect": []meter.Disconnect{}})
	}
}

func (s *localServer) storeLocalBatch(ctx context.Context, b meter.Batch) (bool, error) {
	return s.storeLocalBatchFrame(ctx, b, nil, "")
}

func (s *localServer) storeLocalBatchFrame(ctx context.Context, b meter.Batch, delta *meter.Delta, detectedHost string) (bool, error) {
	var digest [32]byte
	if delta == nil {
		digest = b.Digest()
	}

	duplicate := false
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := fillLocalPublicHost(ctx, tx, detectedHost); err != nil {
		return false, err
	}
	node := s.node.String()
	var old []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM traffic_batch_receipts WHERE node_id=? AND epoch=? AND seq=?`, node, b.Epoch, b.Seq).Scan(&old)
	switch {
	case err == nil:
		if delta != nil || !bytes.Equal(digest[:], old) {
			return false, errConflict
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	var prev cursor
	var seenMs int64
	var live string
	err = tx.QueryRowContext(ctx, `SELECT epoch,seq,last_id,observed_ms,skipped,live FROM traffic_cursors WHERE node_id=?`, node).
		Scan(&prev.Epoch, &prev.Seq, &prev.LastID, &seenMs, &prev.Skipped, &live)
	if err == nil {
		prev.Seen = time.UnixMilli(seenMs).UTC()
		if json.Unmarshal([]byte(live), &prev.Live) != nil {
			return false, errors.New("cursor live snapshot is corrupt")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// A node can never return to an epoch it has left. The epochs table is the
	// append-only record; a replayed old epoch collides here and is rejected.
	if delta != nil {
		b, digest, err = expandFrame(prev, delta)
		if err != nil {
			return false, err
		}
	}
	if prev.Epoch != b.Epoch {
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO traffic_epochs(node_id,epoch) VALUES(?,?)`, node, b.Epoch)
		if err != nil {
			return false, err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return false, errSequence
		}
	}
	next, err := advance(prev, b, s.rules.current.Load())
	if err != nil {
		return false, err
	}
	if err := writeLocalFacts(ctx, tx, node, next); err != nil {
		return false, err
	}
	for reason, n := range next.Gaps {
		if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_gaps(node_id,observed_ms,reason,affected) VALUES(?,?,?,?)`,
			node, next.Seen.UnixMilli(), reason, n); err != nil {
			return false, err
		}
	}
	liveJSON, err := json.Marshal(next.Live)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_cursors(node_id,epoch,seq,last_id,observed_ms,skipped,live,policy)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET
		epoch=excluded.epoch,seq=excluded.seq,last_id=excluded.last_id,observed_ms=excluded.observed_ms,
		skipped=excluded.skipped,live=excluded.live,policy=excluded.policy`,
		node, next.Epoch, next.Seq, next.LastID, next.Seen.UnixMilli(), next.Skipped, string(liveJSON), b.Policy); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_batch_receipts(node_id,epoch,seq,digest,received_ms) VALUES(?,?,?,?,?)`,
		node, b.Epoch, b.Seq, digest[:], time.Now().UTC().UnixMilli()); err != nil {
		return false, err
	}
	// Clamp to wall clock so a future-dated batch cannot fake freshness.
	if _, err := tx.ExecContext(ctx, `UPDATE traffic_meta SET last_seen_ms=min(?,?), connections=? WHERE singleton=1`,
		time.Now().UTC().UnixMilli(), next.Seen.UnixMilli(), len(next.Live)); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return duplicate, nil
}

// One UPSERT per dimension combination, accumulated from the batch in Go —
// SQLite has no server-side recordset expansion. Hour totals are grouped in
// Go so each hour row is touched once per batch.
func writeLocalFacts(ctx context.Context, tx *sql.Tx, node string, c changes) error {
	seenHour := c.Seen.Truncate(time.Hour).UnixMilli()
	hours := map[int64][2]int64{}
	if len(c.Facts) == 0 {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO traffic_node_hour(node_id,bucket_ms,uplink,downlink) VALUES(?,?,0,0)`, node, seenHour)
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_minute(node_id,bucket_ms,source_ip,user_id,domain,target_ip,inbound,outbound,
		network,category,service,rule_version,partial,grain,uplink,downlink,starts,first_ms,last_ms,rule_id,source_geo,target_geo)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?) ON CONFLICT(node_id,bucket_ms,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain)
		DO UPDATE SET uplink=uplink+excluded.uplink,downlink=downlink+excluded.downlink,starts=starts+excluded.starts,
		first_ms=min(first_ms,excluded.first_ms),last_ms=max(last_ms,excluded.last_ms)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	type subjectKey struct{ kind, subject string }
	type totals struct{ up, down, first, last int64 }
	subjects := make(map[subjectKey]totals)
	for _, f := range c.Facts {
		for _, key := range [...]subjectKey{{"ip", f.Source}, {"user", f.User}} {
			if key.subject == "" {
				continue
			}
			v, ok := subjects[key]
			if !ok || f.First.UnixMilli() < v.first {
				v.first = f.First.UnixMilli()
			}
			v.last = max(v.last, f.Last.UnixMilli())
			v.up += f.Up
			v.down += f.Down
			subjects[key] = v
		}
		bucket := f.Bucket.UnixMilli()
		sourceGeo, err := json.Marshal(f.SourceGeo)
		if err != nil {
			return err
		}
		targetGeo, err := json.Marshal(f.TargetGeo)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, node, bucket, f.Source, f.User, f.Domain, f.Target, f.Inbound, f.Outbound,
			f.Network, f.Category, f.Service, f.Version, localBool(f.Partial), f.Up, f.Down, f.Starts,
			f.First.UnixMilli(), f.Last.UnixMilli(), f.Rule, string(sourceGeo), string(targetGeo)); err != nil {
			return err
		}
		hour := bucket - bucket%3600000
		agg := hours[hour]
		agg[0] += f.Up
		agg[1] += f.Down
		hours[hour] = agg
	}
	subjectStmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_subjects(node_id,kind,subject,usage,uplink,downlink,first_ms,last_ms)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node_id,kind,subject) DO UPDATE SET
		usage=usage+excluded.usage,uplink=uplink+excluded.uplink,downlink=downlink+excluded.downlink,
		first_ms=min(first_ms,excluded.first_ms),last_ms=max(last_ms,excluded.last_ms)`)
	if err != nil {
		return err
	}
	defer subjectStmt.Close()
	for key, v := range subjects {
		if _, err := subjectStmt.ExecContext(ctx, node, key.kind, key.subject, v.up+v.down, v.up, v.down, v.first, v.last); err != nil {
			return err
		}
	}
	hourStmt, err := tx.PrepareContext(ctx, `INSERT INTO traffic_node_hour(node_id,bucket_ms,uplink,downlink) VALUES(?,?,?,?)
		ON CONFLICT(node_id,bucket_ms) DO UPDATE SET uplink=uplink+excluded.uplink,downlink=downlink+excluded.downlink`)
	if err != nil {
		return err
	}
	defer hourStmt.Close()
	for hour, agg := range hours {
		if _, err := hourStmt.ExecContext(ctx, node, hour, agg[0], agg[1]); err != nil {
			return err
		}
	}
	return nil
}
