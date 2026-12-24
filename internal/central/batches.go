package central

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/meter"
)

func (s *Server) receive(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 46 || !strings.HasPrefix(token, "nx_") {
		fail(w, 401, "节点令牌无效")
		return
	}
	// Authenticate before accepting a multi-megabyte request. Recheck inside
	// the write transaction so rotation cannot race the commit.
	key := sha256.Sum256([]byte(token))
	var exists bool
	if err := s.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM control.nodes WHERE token_sha=$1)", key[:]).Scan(&exists); err != nil {
		fail(w, 503, "数据库暂不可用")
		return
	}
	if !exists {
		fail(w, 401, "节点令牌无效")
		return
	}
	batch, delta, ok := decodeFrame(w, r)
	if !ok {
		fail(w, 400, "批次格式无效")
		return
	}
	duplicate, err := s.storeBatchFrame(r.Context(), key, batch, delta, requestPublicIP(r))
	switch {
	case errors.Is(err, errToken):
		fail(w, 401, "节点令牌无效")
	case errors.Is(err, errConflict):
		fail(w, 409, "已接收同号不同内容的批次")
	case errors.Is(err, errSequence):
		fail(w, 409, "批次不连续或累计值异常，请核对待补报批次")
	case err != nil:
		fail(w, 503, "接收未确认，请保留原批次重试")
	default:
		w.Header().Set(meter.DeltaHeader, meter.DeltaV1)
		reply(w, 200, map[string]any{"epoch": batch.Epoch, "seq": batch.Seq, "duplicate": duplicate, "disconnect": s.commands(r.Context(), key, batch.Epoch)})
	}
}

func (s *Server) storeBatch(ctx context.Context, key [32]byte, b meter.Batch) (bool, error) {
	return s.storeBatchFrame(ctx, key, b, nil, "")
}

func (s *Server) storeBatchFrame(ctx context.Context, key [32]byte, b meter.Batch, delta *meter.Delta, detectedHost string) (bool, error) {
	var digest [32]byte
	if delta == nil {
		digest = b.Digest()
	}

	duplicate := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var node uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM control.nodes WHERE token_sha=$1 FOR UPDATE", key[:]).Scan(&node); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errToken
			}
			return err
		}
		if err := fillPublicHost(ctx, tx, node, detectedHost); err != nil {
			return err
		}
		var old []byte
		err := tx.QueryRow(ctx, "SELECT digest FROM traffic.batch_receipts WHERE node_id=$1 AND epoch=$2 AND seq=$3", node, b.Epoch, b.Seq).Scan(&old)
		if err == nil {
			if delta != nil || !bytes.Equal(digest[:], old) {
				return errConflict
			}
			duplicate = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var prev cursor
		err = tx.QueryRow(ctx, `SELECT epoch,seq,last_id,observed_at,skipped,live FROM traffic.cursors WHERE node_id=$1`, node).Scan(&prev.Epoch, &prev.Seq, &prev.LastID, &prev.Seen, &prev.Skipped, &prev.Live)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if delta != nil {
			b, digest, err = expandFrame(prev, delta)
			if err != nil {
				return err
			}
		}
		if prev.Epoch != b.Epoch {
			result, err := tx.Exec(ctx, "INSERT INTO traffic.epochs VALUES ($1,$2) ON CONFLICT DO NOTHING", node, b.Epoch)
			if err != nil {
				return err
			}
			if result.RowsAffected() != 1 {
				return errSequence
			}
		}
		next, err := advance(prev, b, s.rules.current.Load())
		if err != nil {
			return err
		}
		if err = resolveRequests(ctx, tx, node, b); err != nil {
			return err
		}
		if err = writeFacts(ctx, tx, node, next); err != nil {
			return err
		}
		for reason, n := range next.Gaps {
			if _, err = tx.Exec(ctx, "INSERT INTO traffic.gaps VALUES ($1,$2,$3,$4)", node, next.Seen, reason, n); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO traffic.cursors(node_id,epoch,seq,last_id,observed_at,skipped,live,policy)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(node_id) DO UPDATE SET
 epoch=EXCLUDED.epoch,seq=EXCLUDED.seq,last_id=EXCLUDED.last_id,observed_at=EXCLUDED.observed_at,skipped=EXCLUDED.skipped,live=EXCLUDED.live,policy=EXCLUDED.policy`,
			node, next.Epoch, next.Seq, next.LastID, next.Seen, next.Skipped, next.Live, b.Policy)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO traffic.batch_receipts(node_id,epoch,seq,digest) VALUES ($1,$2,$3,$4)", node, b.Epoch, b.Seq, digest[:])
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE control.nodes SET connections=$2,last_seen=least(clock_timestamp(),$3) WHERE id=$1", node, len(next.Live), next.Seen)
		return err
	})
	return duplicate, err
}

// One statement per aggregate table, independent of active connection count.
func writeFacts(ctx context.Context, tx pgx.Tx, node uuid.UUID, c changes) error {
	facts := make([]*increment, 0, len(c.Facts))
	for _, f := range c.Facts {
		facts = append(facts, f)
	}
	if len(facts) == 0 {
		_, err := tx.Exec(ctx, "INSERT INTO traffic.node_hour(node_id,bucket,uplink,downlink,entry_bytes,relay_bytes) VALUES ($1,$2,0,0,0,0) ON CONFLICT DO NOTHING", node, c.Seen.Truncate(time.Hour))
		return err
	}
	// v2 bytes carry the node role in force over each interval: the newest
	// control.roles row as of the fact's own last_at. When that role only
	// took effect after the interval began, or the sample is partial, the
	// bytes stay unassigned rather than being re-attributed after the fact.
	// The recordset field names mirror the Go json tags and the minute
	// INSERT lists columns explicitly in table order (grain keeps its
	// default 0, the raw tier).
	_, err := tx.Exec(ctx, `WITH changes AS (
 SELECT * FROM jsonb_to_recordset($2::jsonb) AS x(
 bucket timestamptz, source_ip text,user_id text,domain text,target_ip text,inbound text,outbound text,
 network text,category text,service text,rule_version text,partial boolean,
 uplink bigint,downlink bigint,starts bigint,first_at timestamptz,last_at timestamptz,rule_id text,source_geo jsonb,target_geo jsonb,since timestamptz)
 ), attributed AS (
 SELECT x.*,
 CASE WHEN x.partial OR r.role IS NULL OR r.effective>x.since THEN 0::bigint
  WHEN r.role='entry' THEN x.uplink+x.downlink ELSE 0::bigint END AS entry_bytes,
 CASE WHEN r.role='relay' AND NOT x.partial AND r.effective<=x.since THEN x.uplink+x.downlink ELSE 0::bigint END AS relay_bytes
 FROM changes x LEFT JOIN LATERAL (
  SELECT role,effective FROM control.roles WHERE node_id=$1 AND effective<=x.last_at ORDER BY effective DESC LIMIT 1
 ) r ON true
 ), updated_subjects AS (
 INSERT INTO traffic.subjects AS t(node_id,kind,subject,usage,first_at,last_at,uplink,downlink)
 SELECT $1,k,s,sum(uplink+downlink)::bigint,min(first_at),max(last_at),sum(uplink)::bigint,sum(downlink)::bigint
 FROM changes CROSS JOIN LATERAL (VALUES ('ip',source_ip),('user',user_id)) AS names(k,s)
 WHERE s<>'' GROUP BY k,s
 ON CONFLICT(node_id,kind,subject) DO UPDATE SET usage=t.usage+EXCLUDED.usage,
 uplink=t.uplink+EXCLUDED.uplink,downlink=t.downlink+EXCLUDED.downlink,
 first_at=least(t.first_at,EXCLUDED.first_at),last_at=greatest(t.last_at,EXCLUDED.last_at)
 ), minutes AS (
 INSERT INTO traffic.minute AS m(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,
 uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo)
 SELECT $1,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,
 uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo FROM attributed
 ON CONFLICT (node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain)
 DO UPDATE SET uplink=m.uplink+EXCLUDED.uplink, downlink=m.downlink+EXCLUDED.downlink,starts=m.starts+EXCLUDED.starts,
 first_at=least(m.first_at,EXCLUDED.first_at),last_at=greatest(m.last_at,EXCLUDED.last_at)
 )
 INSERT INTO traffic.node_hour AS h
 SELECT $1,date_trunc('hour',bucket,'UTC'),sum(uplink)::bigint,sum(downlink)::bigint,
 sum(entry_bytes)::bigint,sum(relay_bytes)::bigint FROM attributed GROUP BY 2
 ON CONFLICT (node_id,bucket) DO UPDATE SET uplink=h.uplink+EXCLUDED.uplink,downlink=h.downlink+EXCLUDED.downlink,
 entry_bytes=h.entry_bytes+EXCLUDED.entry_bytes,relay_bytes=h.relay_bytes+EXCLUDED.relay_bytes`, node, facts)
	return err
}
