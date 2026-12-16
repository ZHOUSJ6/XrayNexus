//go:build standalone

package central

// Query side of the standalone store: overview snapshot, live connections
// and cross-dimension analysis, mirroring the central endpoints. All values
// are bound parameters; every identifier or expression comes from a fixed
// allowlist. Aggregation happens inside SQL over time-bounded ranges — no
// full-history scan is ever pulled into memory.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *localServer) localOverview(w http.ResponseWriter, r *http.Request) {
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "24h"
	}
	if period != "24h" && period != "7d" && period != "30d" {
		fail(w, 400, "统计周期无效")
		return
	}
	var filter *uuid.UUID
	if raw := r.URL.Query().Get("node"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(w, 400, "节点 ID 无效")
			return
		}
		filter = &id
	}
	loc, _, err := parseTimezone(r.URL.Query().Get("tz"))
	if err != nil {
		fail(w, 400, "时区无效")
		return
	}
	snapshot, err := s.localSnapshot(r.Context(), period, filter, loc)
	if err != nil {
		fail(w, 503, "暂时无法读取数据，请稍后重试")
		return
	}
	reply(w, 200, struct {
		Snapshot
		Mode    string `json:"mode"`
		Version string `json:"version"`
	}{snapshot, "standalone", s.version})
}

// One known entry node, hour series for 24h and day series for 7d/30d —
// the same window and bucket rules as the central snapshot. Day buckets
// follow the requester's IANA calendar (parseTimezone output); hourly
// buckets stay on the fixed UTC grid.
func (s *localServer) localSnapshot(ctx context.Context, period string, filter *uuid.UUID, loc *time.Location) (Snapshot, error) {
	if loc == nil {
		loc = time.UTC
	}
	var result Snapshot
	result.Nodes = []Node{}
	result.Operations = []Operation{}
	now := time.Now().UTC()
	result.Now = now
	width, count := time.Hour, 24
	switch period {
	case "7d":
		width, count = 24*time.Hour, 7
	case "30d":
		width, count = 24*time.Hour, 30
	}
	start := now.Truncate(width).Add(-time.Duration(count-1) * width)
	var startLocal time.Time
	if count != 24 {
		startLocal = localDayStart(now, loc).AddDate(0, 0, -(count - 1))
		start = startLocal.UTC()
	}
	startMs := start.UnixMilli()
	node := s.node.String()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var name, role string
	var createdMs int64
	var lastSeenMs sql.NullInt64
	var connections int
	if err := tx.QueryRowContext(ctx, `SELECT name,role,created_ms,last_seen_ms,connections FROM traffic_meta WHERE singleton=1`).
		Scan(&name, &role, &createdMs, &lastSeenMs, &connections); err != nil {
		return result, err
	}
	var observedMs int64
	hasCursor := true
	switch err := tx.QueryRowContext(ctx, `SELECT observed_ms FROM traffic_cursors WHERE node_id=?`, node).Scan(&observedMs); {
	case errors.Is(err, sql.ErrNoRows):
		hasCursor = false
	case err != nil:
		return result, err
	}
	var up, down int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(sum(uplink),0),coalesce(sum(downlink),0) FROM traffic_node_hour WHERE node_id=? AND bucket_ms>=?`, node, startMs).Scan(&up, &down); err != nil {
		return result, err
	}
	n := Node{ID: s.node, Name: name, Created: time.UnixMilli(createdMs).UTC(), Role: role, Up: up, Down: down, Entry: up + down, Active: connections}
	if lastSeenMs.Valid {
		seen := time.UnixMilli(lastSeenMs.Int64).UTC()
		n.LastSeen = &seen
		n.Online = now.Sub(seen) < 90*time.Second
	}
	// A stale batch snapshot must never present yesterday's connections or
	// counters as current; the same five-second window guards the live view.
	fresh := hasCursor && observedMs >= now.Add(-5*time.Second).UnixMilli() && observedMs <= now.Add(2*time.Second).UnixMilli()
	if !fresh || !n.Online {
		n.Active = 0
	}
	result.Nodes = append(result.Nodes, n)
	if filter != nil && *filter != s.node {
		return result, nil
	}
	result.Series = make([]Bucket, count)
	// Day buckets follow the requester's calendar (DST included), so hourly
	// rows fold into days by absolute midnight instants.
	var indexByUnix map[int64]int
	if count == 24 {
		for i := range result.Series {
			result.Series[i].At = start.Add(time.Duration(i) * width)
		}
	} else {
		indexByUnix = make(map[int64]int, count)
		for i := range result.Series {
			at := startLocal.AddDate(0, 0, i).UTC()
			result.Series[i].At = at
			indexByUnix[at.Unix()] = i
		}
	}
	var rows *sql.Rows
	if indexByUnix == nil {
		widthMs := width.Milliseconds()
		rows, err = tx.QueryContext(ctx, `SELECT (bucket_ms/?)*? AS aligned,sum(uplink),sum(downlink) FROM traffic_node_hour
			WHERE bucket_ms>=? GROUP BY aligned ORDER BY aligned`, widthMs, widthMs, startMs)
	} else {
		rows, err = tx.QueryContext(ctx, `SELECT bucket_ms,uplink,downlink FROM traffic_node_hour WHERE bucket_ms>=? ORDER BY bucket_ms`, startMs)
	}
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var atMs int64
		var b Bucket
		if err := rows.Scan(&atMs, &b.Up, &b.Down); err != nil {
			return result, err
		}
		if indexByUnix == nil {
			b.At = time.UnixMilli(atMs).UTC()
			if i := int(b.At.Sub(start) / width); i >= 0 && i < count {
				result.Series[i].Reported = true
				result.Series[i].Up = b.Up
				result.Series[i].Down = b.Down
			}
			continue
		}
		dayAt := localDayStart(time.UnixMilli(atMs), loc).UTC()
		if i, ok := indexByUnix[dayAt.Unix()]; ok {
			result.Series[i].Reported = true
			result.Series[i].Up += b.Up
			result.Series[i].Down += b.Down
		}
	}
	return result, rows.Err()
}

func (s *localServer) localLive(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("node")
	if id != "" && uuid.Validate(id) != nil {
		fail(w, 400, "节点 ID 无效")
		return
	}
	if id != "" && id != s.node.String() {
		reply(w, 200, map[string]any{"nodes": []liveNode{}, "now": time.Now().UTC()})
		return
	}
	var n liveNode
	found := false
	err := s.queryLocalLive(r.Context(), &n, &found)
	if err != nil {
		fail(w, 503, "暂时无法获取连接")
		return
	}
	list := []liveNode{}
	if found {
		list = append(list, n)
	}
	reply(w, 200, map[string]any{"nodes": list, "now": time.Now().UTC()})
}

func (s *localServer) queryLocalLive(ctx context.Context, n *liveNode, found *bool) error {
	node := s.node.String()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var lastSeenMs sql.NullInt64
	var observedMs int64
	var live string
	err = tx.QueryRowContext(ctx, `SELECT m.name,m.last_seen_ms,c.observed_ms,c.epoch,c.live FROM traffic_cursors c
		JOIN traffic_meta m ON m.singleton=1 WHERE c.node_id=?`, node).
		Scan(&n.Name, &lastSeenMs, &observedMs, &n.Epoch, &live)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	n.ID = s.node
	n.Observed = time.UnixMilli(observedMs).UTC()
	n.Fresh = lastSeenMs.Valid && observedMs >= now.Add(-5*time.Second).UnixMilli() && observedMs <= now.Add(2*time.Second).UnixMilli()
	if json.Unmarshal([]byte(live), &n.Flows) != nil {
		return errors.New("cursor live snapshot is corrupt")
	}
	// Expired snapshots still help diagnose an offline source, but their
	// connection counts, rates and IPs must never be presented as live.
	if !n.Fresh {
		n.Flows = []liveFlow{}
	}
	*found = true
	return nil
}

var localFields = map[string]string{
	"country": "coalesce(json_extract(source_geo,'$.country'),'')", "region": "coalesce(json_extract(source_geo,'$.region'),'')",
	"isp": "coalesce(json_extract(source_geo,'$.isp'),'')", "asn": "coalesce(json_extract(source_geo,'$.asn'),'')",
	"target_country": "coalesce(json_extract(target_geo,'$.country'),'')", "target_region": "coalesce(json_extract(target_geo,'$.region'),'')",
	"target_isp": "coalesce(json_extract(target_geo,'$.isp'),'')", "target_asn": "coalesce(json_extract(target_geo,'$.asn'),'')",
	"rule_id": "rule_id", "rule_version": "rule_version",
	"source_ip": "source_ip", "user_id": "user_id", "domain": "domain", "target_ip": "target_ip",
	// Standalone has no cross-node alias mapping, so identity folds to the
	// unknown placeholder instead of failing the analysis query.
	"identity": "''",
	"category": "category", "service": "service", "network": "network", "inbound": "inbound", "outbound": "outbound",
	"node": "node_id",
	// 'unixepoch' is always UTC, so labels stay comparable with stored buckets.
	"minute": "strftime('%Y-%m-%d %H:%M',bucket_ms/1000,'unixepoch')",
	"hour":   "strftime('%Y-%m-%d %H:00',bucket_ms/1000,'unixepoch')",
	"day":    "strftime('%Y-%m-%d',bucket_ms/1000,'unixepoch')",
	"month":  "strftime('%Y-%m',bucket_ms/1000,'unixepoch')",
}

const localGrainSpan = `CASE grain WHEN 2 THEN 86400000 ELSE 3600000 END`

// Refuse queries finer than the surviving grain or cutting through a coarse
// row, exactly like the central precision gate.
func localPrecision(ctx context.Context, tx *sql.Tx, f filter) (string, error) {
	query := `SELECT coalesce(max(grain),0),coalesce(max(CASE WHEN bucket_ms<? OR bucket_ms+` + localGrainSpan + `>? THEN 1 ELSE 0 END),0)
		FROM traffic_minute WHERE grain>0 AND bucket_ms>=?-86400000 AND bucket_ms<? AND bucket_ms+` + localGrainSpan + `>?`
	args := []any{f.Start.UnixMilli(), f.End.UnixMilli(), f.Start.UnixMilli(), f.End.UnixMilli(), f.Start.UnixMilli()}
	if nodeFilter := f.Values["node"]; nodeFilter != "" {
		query += ` AND node_id=?`
		args = append(args, nodeFilter)
	}
	var tier, boundary int
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&tier, &boundary); err != nil {
		return "", err
	}
	if boundary != 0 {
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

// TopN with unknown folding, translated from the central query to SQLite:
// group keys travel as a JSON array, the fold placeholder is the empty
// string, and kind keeps folded known rows apart from folded unknown rows.
// A non-UTC timezone shifts time-key labels by the fixed offset at the
// window end (a window crossing a DST switch folds to one offset); the
// offset travels as a bound modifier argument in exact placeholder order —
// SELECT group expressions first, then the WHERE range, each filtered value,
// then search and the fold limits.
func localAnalysisQuery(f filter) (string, []any) {
	offset := 0
	if f.loc != nil && f.loc != time.UTC {
		_, offset = f.End.In(f.loc).Zone()
	}
	localExpr := func(key string, args *[]any) string {
		if offset == 0 {
			return localFields[key]
		}
		switch key {
		case "minute", "hour", "day", "month":
			*args = append(*args, fmt.Sprintf("%+d seconds", offset))
			return strings.Replace(localFields[key], "'unixepoch'", "'unixepoch',?", 1)
		}
		return localFields[key]
	}
	var groupCols, foldCols, emptyTests, groupRefs, jsonKeys []string
	var selectArgs []any
	for i, key := range f.Group {
		expr := localExpr(key, &selectArgs)
		name := "g" + strconv.Itoa(i)
		groupRefs = append(groupRefs, name)
		groupCols = append(groupCols, expr+" "+name)
		emptyTests = append(emptyTests, name+"=''")
		foldCols = append(foldCols, "CASE WHEN rn<=? THEN "+name+" ELSE '' END f"+strconv.Itoa(i))
		jsonKeys = append(jsonKeys, "f"+strconv.Itoa(i))
	}
	whereArgs := append(selectArgs, f.Start.UnixMilli(), f.End.UnixMilli())
	where := "bucket_ms>=? AND bucket_ms<?"
	for k, v := range f.Values {
		where += " AND " + localExpr(k, &whereArgs) + "=?"
		whereArgs = append(whereArgs, v)
	}
	if f.Search != "" {
		whereArgs = append(whereArgs, f.Search)
		where += " AND instr(lower(source_ip||' '||user_id||' '||domain||' '||target_ip||' '||inbound||' '||outbound||' '||category||' '||service||' '||network),lower(?))>0"
	}
	// Placeholders follow SQL text order: limit once per folded key column,
	// then twice inside the kind CASE.
	args := whereArgs
	for i := 0; i < len(f.Group)+2; i++ {
		args = append(args, f.Limit)
	}
	metric := metricSQL[f.Metric]
	order := "kind," + metric + " DESC,labels"
	if len(f.Group) == 1 {
		switch f.Group[0] {
		case "minute", "hour", "day", "month":
			order = "kind,labels"
		}
	}
	query := `WITH groups AS (
	 SELECT ` + strings.Join(groupCols, ",") + `,sum(uplink) up,sum(downlink) down,sum(starts) starts,
	 max(partial) partial,min(first_ms) first_ms,max(last_ms) last_ms
	 FROM traffic_minute WHERE ` + where + ` GROUP BY ` + strings.Join(groupRefs, ",") + `
	 ), ranked AS (
	 SELECT *,row_number() OVER(PARTITION BY ` + strings.Join(emptyTests, " OR ") + ` ORDER BY ` + metric + ` DESC,` + strings.Join(groupRefs, ",") + `) rn FROM groups
	 ), folded AS (
	 SELECT ` + strings.Join(foldCols, ",") + `,
	 CASE WHEN ` + strings.Join(emptyTests, " OR ") + ` THEN CASE WHEN rn<=? THEN 'unknown' ELSE 'unknown_remainder' END
	 WHEN rn>? THEN 'other' ELSE 'known' END kind,
	 sum(up) up,sum(down) down,sum(starts) starts,max(partial) partial,min(first_ms) first_ms,max(last_ms) last_ms
	 FROM ranked GROUP BY ` + strings.Join(jsonKeys, ",") + `,kind
	 )
	 SELECT json_array(` + strings.Join(jsonKeys, ",") + `) labels,kind,up,down,starts,partial,first_ms,last_ms
	 FROM folded ORDER BY ` + order
	return query, args
}

func (s *localServer) analyzeLocal(ctx context.Context, f filter) (analysisResult, error) {
	result := analysisResult{filter: f, Rows: []resultRow{}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	precision, err := localPrecision(ctx, tx, f)
	if err != nil {
		return result, err
	}
	result.Precision = precision
	query, args := localAnalysisQuery(f)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	var denominator int64
	for rows.Next() {
		var r resultRow
		var labels string
		var partial int
		var firstMs, lastMs int64
		if err := rows.Scan(&labels, &r.Kind, &r.Up, &r.Down, &r.Starts, &partial, &firstMs, &lastMs); err != nil {
			return result, err
		}
		if json.Unmarshal([]byte(labels), &r.Keys) != nil {
			return result, errors.New("analysis labels are corrupt")
		}
		// Folded rows carry placeholder keys; the central fold stores an empty
		// array there instead.
		if r.Kind == "other" || r.Kind == "unknown_remainder" {
			r.Keys = []string{}
		}
		r.Partial = partial != 0
		r.First = time.UnixMilli(firstMs).UTC()
		r.Last = time.UnixMilli(lastMs).UTC()
		result.Rows = append(result.Rows, r)
		denominator += r.value(f.Metric)
		result.Up += r.Up
		result.Down += r.Down
		result.Starts += r.Starts
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if denominator > 0 {
		for i, r := range result.Rows {
			result.Rows[i].Share = float64(r.value(f.Metric)) / float64(denominator)
		}
	}
	gapsQuery := `SELECT count(*) FROM traffic_gaps WHERE reason<>'write_error' AND observed_ms>=? AND observed_ms<?`
	gapsArgs := []any{f.Start.UnixMilli(), f.End.UnixMilli()}
	if nodeFilter := f.Values["node"]; nodeFilter != "" {
		gapsQuery += ` AND node_id=?`
		gapsArgs = append(gapsArgs, nodeFilter)
	}
	return result, tx.QueryRowContext(ctx, gapsQuery, gapsArgs...).Scan(&result.Gaps)
}

func (s *localServer) localAnalysis(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	f, err := parseFilter(v, time.Now())
	if err != nil || v.Get("format") != "" && v.Get("format") != "csv" && v.Get("format") != "masked" {
		fail(w, 400, "请检查筛选、分组、排序和时间范围")
		return
	}
	result, err := s.analyzeLocal(r.Context(), f)
	if errors.Is(err, errPrecision) {
		fail(w, 422, "所选历史仅保留更粗粒度，请使用整日范围和日或月分组")
		return
	}
	if err != nil {
		fail(w, 503, "暂时无法完成分析")
		return
	}
	enrichAnalysisGeo(&result, s.rules)
	if v.Get("format") == "masked" {
		maskAnalysis(&result)
		exportAnalysis(w, result, "redacted")
		return
	}
	if v.Get("format") == "csv" {
		exportAnalysis(w, result, v.Encode())
		return
	}
	reply(w, 200, result)
}
