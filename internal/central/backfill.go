package central

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/classify"
)

// geoIPBackfillLock is the transaction-scoped advisory lock that serializes
// historical backfills between central replicas, next to the GeoIP (…115)
// publication lock; migrations (…111), retention (…112) and alerts (…113)
// own the lower numbers.
const geoIPBackfillLock int64 = 791834116

// backfillBatchBuckets bounds one backfill transaction to 120 distinct
// traffic.minute buckets so no single transaction locks a large share of the
// table, and the monotonic bucket cursor guarantees termination.
const backfillBatchBuckets = 120

// backfillMissingCond matches every traffic.minute row that may still be
// missing historical attribution. A jsonb geolocation counts as missing both
// when the column stores the bare empty object {} and when it stores all
// empty fields; a country-only row from the pre-ip2region era (any non-empty
// country other than the synthetic PRIVATE code, but no region or ISP)
// counts too so loading the region database upgrades it in place. category
// is missing only when empty and some key exists to classify against.
const backfillMissingCond = `((category = '' AND (domain <> '' OR target_ip <> ''))
 OR (source_ip <> '' AND (coalesce(source_geo->>'country','') = '' OR (coalesce(source_geo->>'country','') <> 'PRIVATE' AND (coalesce(source_geo->>'region','') = '' OR coalesce(source_geo->>'isp','') = ''))))
 OR (target_ip <> '' AND (coalesce(target_geo->>'country','') = '' OR (coalesce(target_geo->>'country','') <> 'PRIVATE' AND (coalesce(target_geo->>'region','') = '' OR coalesce(target_geo->>'isp','') = '')))))`

// backfillInsertSQL re-inserts the rewritten rows. The grouped CTE folds rows
// whose new primary keys collide into one source row — a plain multi-row
// ON CONFLICT would fail with 21000 "cannot affect row a second time" —
// summing the counters, keeping min/max timestamps, the strongest rule id and
// the richest geolocation per side (the row with the most non-empty fields
// wins, so a fully annotated row never loses to a country-only one). A
// conflict with a surviving row (one the backfill skipped because it was
// already complete) merges the rewritten bytes into it and never overwrites
// its existing rule id or geolocation: the geolocation only changes when the
// incoming one carries strictly more non-empty fields, so a complete row
// stays byte-identical. traffic.node_hour is deliberately untouched: the
// rewrite only moves rows inside traffic.minute, so every byte total stays
// exactly conserved.
const backfillInsertSQL = `WITH grouped AS (
 SELECT node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,
  sum(uplink)::bigint AS uplink,sum(downlink)::bigint AS downlink,sum(starts)::bigint AS starts,
  min(first_at) AS first_at,max(last_at) AS last_at,max(rule_id) AS rule_id,
  (array_agg(source_geo ORDER BY ((coalesce(source_geo->>'country','') <> '')::int + (coalesce(source_geo->>'region','') <> '')::int + (coalesce(source_geo->>'isp','') <> '')::int) DESC))[1] AS source_geo,
  (array_agg(target_geo ORDER BY ((coalesce(target_geo->>'country','') <> '')::int + (coalesce(target_geo->>'region','') <> '')::int + (coalesce(target_geo->>'isp','') <> '')::int) DESC))[1] AS target_geo
 FROM jsonb_to_recordset($1::jsonb) AS x(
  node_id uuid,bucket timestamptz,source_ip text,user_id text,domain text,target_ip text,inbound text,outbound text,
  network text,category text,service text,rule_version text,partial boolean,grain smallint,
  uplink bigint,downlink bigint,starts bigint,first_at timestamptz,last_at timestamptz,rule_id text,source_geo jsonb,target_geo jsonb)
 GROUP BY node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain
)
INSERT INTO traffic.minute AS m(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,
 uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo)
SELECT node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,
 uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo FROM grouped
ON CONFLICT (node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain)
DO UPDATE SET uplink=m.uplink+EXCLUDED.uplink, downlink=m.downlink+EXCLUDED.downlink, starts=m.starts+EXCLUDED.starts,
 first_at=least(m.first_at,EXCLUDED.first_at), last_at=greatest(m.last_at,EXCLUDED.last_at),
 rule_id=CASE WHEN m.rule_id='' THEN EXCLUDED.rule_id ELSE m.rule_id END,
 source_geo=CASE WHEN ((coalesce(EXCLUDED.source_geo->>'country','') <> '')::int + (coalesce(EXCLUDED.source_geo->>'region','') <> '')::int + (coalesce(EXCLUDED.source_geo->>'isp','') <> '')::int)
  > ((coalesce(m.source_geo->>'country','') <> '')::int + (coalesce(m.source_geo->>'region','') <> '')::int + (coalesce(m.source_geo->>'isp','') <> '')::int)
  THEN EXCLUDED.source_geo ELSE m.source_geo END,
 target_geo=CASE WHEN ((coalesce(EXCLUDED.target_geo->>'country','') <> '')::int + (coalesce(EXCLUDED.target_geo->>'region','') <> '')::int + (coalesce(EXCLUDED.target_geo->>'isp','') <> '')::int)
  > ((coalesce(m.target_geo->>'country','') <> '')::int + (coalesce(m.target_geo->>'region','') <> '')::int + (coalesce(m.target_geo->>'isp','') <> '')::int)
  THEN EXCLUDED.target_geo ELSE m.target_geo END`

// BackfillResult reports one historical backfill run for the GeoIP status
// endpoint: how many rows were examined, how many were rewritten, and what
// the rewrite filled in.
type BackfillResult struct {
	Scanned        int64      `json:"scanned"`
	Updated        int64      `json:"updated"`
	GeoFilled      int64      `json:"geo_filled"`
	CategoryFilled int64      `json:"category_filled"`
	Error          string     `json:"error,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// backfillRow is one rewritten traffic.minute row serialized into the
// jsonb_to_recordset payload; the JSON tags mirror the recordset column list
// exactly, and the counters/timestamps carry the original row's values
// unchanged so no byte can drift.
type backfillRow struct {
	NodeID      uuid.UUID         `json:"node_id"`
	Bucket      time.Time         `json:"bucket"`
	SourceIP    string            `json:"source_ip"`
	UserID      string            `json:"user_id"`
	Domain      string            `json:"domain"`
	TargetIP    string            `json:"target_ip"`
	Inbound     string            `json:"inbound"`
	Outbound    string            `json:"outbound"`
	Network     string            `json:"network"`
	Category    string            `json:"category"`
	Service     string            `json:"service"`
	RuleVersion string            `json:"rule_version"`
	Partial     bool              `json:"partial"`
	Grain       int16             `json:"grain"`
	Uplink      int64             `json:"uplink"`
	Downlink    int64             `json:"downlink"`
	Starts      int64             `json:"starts"`
	FirstAt     time.Time         `json:"first_at"`
	LastAt      time.Time         `json:"last_at"`
	RuleID      string            `json:"rule_id"`
	SourceGeo   classify.Location `json:"source_geo"`
	TargetGeo   classify.Location `json:"target_geo"`
}

// mergeLocation grafts a freshly looked-up location onto the one a
// historical row already stores, without ever clobbering existing values or
// mixing countries: only empty fields are filled from the lookup, and a
// lookup from a different, non-empty country is refused outright so a stale
// or shifted region database can never graft a foreign region or ISP onto a
// stored row. The bool reports whether anything changed, which keeps
// repeated runs idempotent.
func mergeLocation(existing, looked classify.Location) (classify.Location, bool) {
	if looked == (classify.Location{}) {
		return existing, false
	}
	if existing == (classify.Location{}) {
		return looked, true
	}
	if existing.Country != "" && looked.Country != "" && existing.Country != looked.Country {
		return existing, false
	}
	merged := existing
	if merged.Country == "" {
		merged.Country = looked.Country
	}
	if merged.Region == "" {
		merged.Region = looked.Region
	}
	if merged.ISP == "" {
		merged.ISP = looked.ISP
	}
	if merged.ASN == "" {
		merged.ASN = looked.ASN
	}
	return merged, merged != existing
}

// applyBackfill computes the backfilled classification for one historical
// traffic.minute row from the currently compiled set. It is pure so the
// fill-or-keep semantics stay unit-testable without a database: an existing
// category, service, rule id or version is never touched, an existing
// geolocation only gains the fields the current lookup adds to it (see
// mergeLocation — a country-only row from the pre-ip2region era gains region
// and ISP without losing its country), and a non-normalized historical
// domain is normalized through classify.Domain before matching. geoHit and
// catHit report whether anything new was learned; a row with neither hit
// carries no new information and the caller must skip it, which keeps
// repeated runs idempotent instead of rewriting the same dead rows forever.
func applyBackfill(cur *classify.Set, srcIP, domain, targetIP, category, service, ruleID, ruleVersion string, srcGeo, dstGeo classify.Location) (newCat, newSvc, newRuleID, newRuleVer string, newSrcGeo, newDstGeo classify.Location, geoHit, catHit bool) {
	newCat, newSvc, newRuleID, newRuleVer = category, service, ruleID, ruleVersion
	newSrcGeo, newDstGeo = srcGeo, dstGeo
	if srcIP != "" {
		if merged, changed := mergeLocation(srcGeo, cur.Locate(srcIP)); changed {
			newSrcGeo = merged
			geoHit = true
		}
	}
	if targetIP != "" {
		if merged, changed := mergeLocation(dstGeo, cur.Locate(targetIP)); changed {
			newDstGeo = merged
			geoHit = true
		}
	}
	if category == "" && (domain != "" || targetIP != "") {
		if m := cur.Match(classify.Domain(domain), targetIP); m.Category != "" {
			newCat = m.Category
			newSvc = m.Service
			newRuleID = m.ID
			newRuleVer = cur.Version
			catHit = true
		}
	}
	return newCat, newSvc, newRuleID, newRuleVer, newSrcGeo, newDstGeo, geoHit, catHit
}

// runBackfill rewrites historical traffic.minute rows against the currently
// compiled rules: missing geolocations are looked up offline and empty
// categories re-classified, while every existing value is kept. Work runs in
// strictly bucket-ordered batches of at most 120 distinct buckets, each in
// its own transaction guarded by the backfill advisory lock, so concurrent
// replicas never race on the same rows and no transaction grows large. Only
// rows with a genuine hit are deleted and re-inserted; the rewrite never
// touches traffic.node_hour, keeping every byte total conserved.
func (r *Rules) runBackfill(ctx context.Context) BackfillResult {
	var res BackfillResult
	cur := r.current.Load()
	if r.db == nil || cur == nil {
		res.Error = "数据库或规则库不可用"
		return r.recordBackfill(res)
	}
	var after *time.Time
	for {
		buckets, err := r.nextBackfillBuckets(ctx, after)
		if err != nil {
			res.Error = shortBackfillError(err)
			return r.recordBackfill(res)
		}
		if len(buckets) == 0 {
			break
		}
		if err := r.backfillBatch(ctx, cur, buckets, &res); err != nil {
			res.Error = shortBackfillError(err)
			return r.recordBackfill(res)
		}
		last := buckets[len(buckets)-1]
		after = &last
	}
	now := time.Now().UTC()
	res.FinishedAt = &now
	return r.recordBackfill(res)
}

// nextBackfillBuckets reads the next batch of buckets that still contain
// missing-attribution rows: all of them for the first call, only buckets
// after the cursor afterwards. The monotonic cursor means an earlier batch
// can never be revisited even when its rewrite leaves rows unmatched —
// that is what makes the loop terminate.
func (r *Rules) nextBackfillBuckets(ctx context.Context, after *time.Time) ([]time.Time, error) {
	limit := strconv.Itoa(backfillBatchBuckets)
	var rows pgx.Rows
	var err error
	if after == nil {
		rows, err = r.db.Query(ctx, "SELECT DISTINCT bucket FROM traffic.minute WHERE "+backfillMissingCond+" ORDER BY bucket LIMIT "+limit)
	} else {
		rows, err = r.db.Query(ctx, "SELECT DISTINCT bucket FROM traffic.minute WHERE bucket > $1 AND "+backfillMissingCond+" ORDER BY bucket LIMIT "+limit, *after)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var buckets []time.Time
	for rows.Next() {
		var b time.Time
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		buckets = append(buckets, b)
	}
	return buckets, rows.Err()
}

// backfillBatch rewrites one bucket batch in a single transaction: lock the
// batch, re-evaluate every candidate row against the compiled set, delete
// exactly the rewritten rows by ctid and re-insert them merged. Rows without
// a hit stay untouched.
func (r *Rules) backfillBatch(ctx context.Context, cur *classify.Set, buckets []time.Time, res *BackfillResult) error {
	return pgx.BeginFunc(ctx, r.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", geoIPBackfillLock); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT ctid::text,node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,uplink,downlink,starts,first_at,last_at,rule_id,source_geo,target_geo FROM traffic.minute WHERE bucket = ANY($1) AND "+backfillMissingCond+" FOR UPDATE", buckets)
		if err != nil {
			return err
		}
		defer rows.Close()
		var deleteCTIDs []string
		var upserts []backfillRow
		for rows.Next() {
			var ctid string
			var node uuid.UUID
			var bucket, firstAt, lastAt time.Time
			var sourceIP, userID, domain, targetIP string
			var inbound, outbound, network string
			var category, service, ruleVersion, ruleID string
			var partial bool
			var grain int16
			var uplink, downlink, starts int64
			var srcRaw, dstRaw []byte
			if err := rows.Scan(&ctid, &node, &bucket, &sourceIP, &userID, &domain, &targetIP, &inbound, &outbound, &network, &category, &service, &ruleVersion, &partial, &grain, &uplink, &downlink, &starts, &firstAt, &lastAt, &ruleID, &srcRaw, &dstRaw); err != nil {
				return err
			}
			// The column is NOT NULL jsonb, so nil only leaves the zero
			// Location behind; both missing forms ({}, all-empty fields)
			// scan to the same zero value the pure function checks for.
			var srcGeo, dstGeo classify.Location
			_ = json.Unmarshal(srcRaw, &srcGeo)
			_ = json.Unmarshal(dstRaw, &dstGeo)
			res.Scanned++
			newCat, newSvc, newRuleID, newRuleVer, newSrcGeo, newDstGeo, geoHit, catHit := applyBackfill(cur, sourceIP, domain, targetIP, category, service, ruleID, ruleVersion, srcGeo, dstGeo)
			if !geoHit && !catHit {
				continue
			}
			deleteCTIDs = append(deleteCTIDs, ctid)
			upserts = append(upserts, backfillRow{
				NodeID: node, Bucket: bucket, SourceIP: sourceIP, UserID: userID, Domain: domain,
				TargetIP: targetIP, Inbound: inbound, Outbound: outbound, Network: network,
				Category: newCat, Service: newSvc, RuleVersion: newRuleVer, Partial: partial, Grain: grain,
				Uplink: uplink, Downlink: downlink, Starts: starts, FirstAt: firstAt, LastAt: lastAt,
				RuleID: newRuleID, SourceGeo: newSrcGeo, TargetGeo: newDstGeo,
			})
			res.Updated++
			if geoHit {
				res.GeoFilled++
			}
			if catHit {
				res.CategoryFilled++
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(deleteCTIDs) == 0 {
			return nil
		}
		// Delete by ctid so only the exact rows locked above are removed;
		// the unnest keeps it a direct TID scan (pgx sends text[] and
		// PostgreSQL has no text[]→tid[] cast for a whole-array ANY()).
		if _, err := tx.Exec(ctx, "DELETE FROM traffic.minute WHERE ctid IN (SELECT b::tid FROM unnest($1::text[]) AS b)", deleteCTIDs); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, backfillInsertSQL, upserts)
		return err
	})
}

// recordBackfill stores a copy of the run's outcome under mu so the status
// endpoint can report the last backfill without racing the next one.
func (r *Rules) recordBackfill(res BackfillResult) BackfillResult {
	r.mu.Lock()
	cp := res
	r.lastBackfill = &cp
	r.mu.Unlock()
	return res
}

// shortBackfillError trims a failure to the same 200-byte budget the GeoIP
// status uses, dropping the invalid UTF-8 a mid-rune cut leaves behind.
func shortBackfillError(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = strings.ToValidUTF8(msg[:200], "")
	}
	return msg
}
