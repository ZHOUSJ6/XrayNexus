package central

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type retention struct {
	Minutes  int        `json:"minute_days"`
	Hours    int        `json:"hour_days"`
	Receipts int        `json:"receipt_days"`
	Last     *time.Time `json:"last_run"`
}

// Move a bounded set of rows in a single statement. Deletion, aggregation
// and upsert share a transaction. A retry can never add the same minute twice.
// Late data arrives as new minute rows and only adds the newly observed delta.
const compactSQL = `WITH chunk AS (
 SELECT ctid FROM traffic.minute WHERE grain=$1 AND bucket<$2 ORDER BY bucket LIMIT 10000 FOR UPDATE
), moved AS (
 DELETE FROM traffic.minute m USING chunk c WHERE m.ctid=c.ctid RETURNING m.*
), upserted AS (
 INSERT INTO traffic.minute AS m(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,
 network,category,service,rule_version,partial,uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo,grain)
 SELECT node_id,date_trunc($3::text,bucket,'UTC'),source_ip,user_id,domain,target_ip,inbound,outbound,
 network,category,service,rule_version,partial,sum(uplink)::bigint,sum(downlink)::bigint,sum(starts)::bigint,
 min(first_at),max(last_at),rule_id,source_geo,target_geo,$4
 FROM moved GROUP BY 1,2,3,4,5,6,7,8,9,10,11,12,13,19,20,21
 ON CONFLICT(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain)
 DO UPDATE SET uplink=m.uplink+EXCLUDED.uplink,downlink=m.downlink+EXCLUDED.downlink,
 starts=m.starts+EXCLUDED.starts,first_at=least(m.first_at,EXCLUDED.first_at),last_at=greatest(m.last_at,EXCLUDED.last_at)
) SELECT count(*) FROM moved`

func readRetention(ctx context.Context, db *pgxpool.Pool) (retention, error) {
	var cfg retention
	err := db.QueryRow(ctx, "SELECT minute_days,hour_days,receipt_days,last_run FROM control.retention WHERE singleton").Scan(&cfg.Minutes, &cfg.Hours, &cfg.Receipts, &cfg.Last)
	return cfg, err
}
func maintain(ctx context.Context, db *pgxpool.Pool) (int64, error) {
	cfg, err := readRetention(ctx, db)
	if err != nil {
		return 0, err
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	var count int64
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(791834112)").Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return nil
		}
		for i, days := range []int{cfg.Minutes, cfg.Hours} {
			var moved int64
			if err := tx.QueryRow(ctx, compactSQL, i, day.AddDate(0, 0, -days), []string{"hour", "day"}[i], i+1).Scan(&moved); err != nil {
				return err
			}
			count += moved
		}
		// Retain the high-water receipt for every active node. Older IDs are
		// rejected by the cursor, even after the detailed digest is pruned.
		res, err := tx.Exec(ctx, `DELETE FROM traffic.batch_receipts WHERE ctid IN
 (SELECT b.ctid FROM traffic.batch_receipts b JOIN traffic.cursors c USING(node_id)
 WHERE b.received_at<$1 AND (b.epoch<>c.epoch OR b.seq<c.seq) LIMIT 10000)`, day.AddDate(0, 0, -cfg.Receipts))
		if err != nil {
			return err
		}
		count += res.RowsAffected()
		_, err = tx.Exec(ctx, "UPDATE control.retention SET last_run=now() WHERE singleton")
		return err
	})
	return count, err
}

func RunMaintenance(ctx context.Context, db *pgxpool.Pool) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		work, cancel := context.WithTimeout(ctx, 45*time.Second)
		resetErr := advancePeriodicResets(work, db)
		n, err := maintain(work, db)
		err = errors.Join(err, resetErr)
		cancel()
		delay := time.Hour
		if err != nil {
			log.Print("traffic retention pass failed, will retry")
			delay = time.Minute
		} else if n >= 10000 {
			delay = 5 * time.Second
		}
		timer.Reset(delay)
	}
}

func (s *Server) retention(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == "POST" {
		var input struct {
			retention
			Confirm bool `json:"confirm"`
		}
		if !decode(w, r, &input) {
			return
		}
		if !input.Confirm || input.Minutes < 1 || input.Minutes > 365 || input.Hours < input.Minutes || input.Hours > 3650 || input.Receipts < 1 || input.Receipts > 365 {
			fail(w, 400, "请确认保留范围。分钟 1–365 天，小时不少于分钟且不超过 3650 天，回执 1–365 天")
			return
		}
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "UPDATE control.retention SET minute_days=$1,hour_days=$2,receipt_days=$3 WHERE singleton", input.Minutes, input.Hours, input.Receipts); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO control.security_events(action) VALUES('retention')")
			return err
		})
		if err != nil {
			fail(w, 503, "保存保留策略失败")
			return
		}
		if _, err := maintain(ctx, s.db); err != nil {
			fail(w, 503, "策略已保存，首轮汇总未完成，将自动重试")
			return
		}
	}
	cfg, err := readRetention(ctx, s.db)
	if err != nil {
		fail(w, 503, "保留策略不可用")
		return
	}
	reply(w, 200, cfg)
}

var errPrecision = errors.New("query finer than stored precision")

func storedPrecision(ctx context.Context, tx pgx.Tx, f filter) (string, error) {
	var tier int
	var boundary bool
	err := tx.QueryRow(ctx, `SELECT coalesce(max(grain),0),coalesce(bool_or(bucket<$1 OR
 bucket+CASE grain WHEN 2 THEN interval '24 hours' ELSE interval '1 hour' END>$2),false)
 FROM traffic.minute WHERE grain>0 AND bucket>=$1::timestamptz-interval '24 hours'
 AND bucket<$2 AND bucket+CASE grain WHEN 2 THEN interval '24 hours' ELSE interval '1 hour' END>$1
 AND ($3='' OR node_id::text=$3)`, f.Start, f.End, f.Values["node"]).Scan(&tier, &boundary)
	if err != nil {
		return "", err
	}
	if boundary {
		return "", errPrecision
	}
	for _, key := range f.Group {
		if tier >= 1 && key == "minute" || tier >= 2 && key == "hour" {
			return "", errPrecision
		}
	}
	for key := range f.Values {
		if tier >= 1 && key == "minute" || tier >= 2 && key == "hour" {
			return "", errPrecision
		}
	}
	return []string{"minute", "hour", "day"}[tier], nil
}
