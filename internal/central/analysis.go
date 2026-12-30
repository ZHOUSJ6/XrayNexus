package central

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/classify"
)

var fields = map[string]string{
	"country": "coalesce(m.source_geo->>'country','')", "region": "coalesce(m.source_geo->>'region','')", "isp": "coalesce(m.source_geo->>'isp','')", "asn": "coalesce(m.source_geo->>'asn','')", "target_country": "coalesce(m.target_geo->>'country','')", "target_region": "coalesce(m.target_geo->>'region','')", "target_isp": "coalesce(m.target_geo->>'isp','')", "target_asn": "coalesce(m.target_geo->>'asn','')", "rule_id": "m.rule_id", "rule_version": "m.rule_version",
	"source_ip": "m.source_ip", "user_id": "m.user_id", "domain": "m.domain", "target_ip": "m.target_ip",
	// identity is the administrator-linked alias of a node-local user
	// pseudonym; unlinked users yield an empty label and fold into unknown.
	"identity": "coalesce(i.alias,'')",
	"category": "m.category", "service": "m.service", "network": "m.network", "inbound": "m.inbound", "outbound": "m.outbound",
	"node": "m.node_id::text", "minute": "to_char(m.bucket AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI')",
	"hour": "to_char(m.bucket AT TIME ZONE 'UTC','YYYY-MM-DD HH24:00')", "day": "to_char(m.bucket AT TIME ZONE 'UTC','YYYY-MM-DD')",
	"month": "to_char(m.bucket AT TIME ZONE 'UTC','YYYY-MM')",
}
var metricSQL = map[string]string{"total": "(up+down)", "up": "up", "down": "down", "starts": "starts"}

type filter struct {
	Group  []string          `json:"group"`
	Start  time.Time         `json:"start"`
	End    time.Time         `json:"end"`
	Metric string            `json:"metric"`
	Limit  int               `json:"limit"`
	Offset int               `json:"offset,omitempty"`
	Values map[string]string `json:"filters"`
	Search string            `json:"search"`
	// TZ echoes the requested IANA timezone ("UTC" when absent); loc keeps
	// the resolved location for label shifting and display formatting.
	TZ  string `json:"timezone,omitempty"`
	loc *time.Location
}

var errQuery = errors.New("invalid query")

// parseTimezone resolves an optional IANA timezone name for display/bucketing
// queries. Empty or "UTC" resolves to time.UTC. "Local" is rejected so server
// host configuration never leaks into API semantics.
func parseTimezone(raw string) (*time.Location, string, error) {
	if raw == "" || raw == "UTC" {
		return time.UTC, "UTC", nil
	}
	if raw == "Local" || len(raw) > 64 {
		return nil, "", errQuery
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '+' || c == '-'
		if !ok {
			return nil, "", errQuery
		}
	}
	loc, err := time.LoadLocation(raw)
	if err != nil {
		return nil, "", errQuery
	}
	return loc, raw, nil
}

// localDayStart returns the calendar-day start of now in loc. The result is
// tagged with loc; call .UTC() before handing the instant to SQL comparisons.
func localDayStart(now time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	t := now.In(loc)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
}

func parseFilter(v url.Values, now time.Time) (filter, error) {
	now = now.UTC()
	f := filter{Group: strings.Split(v.Get("group"), ","), End: now.Truncate(time.Minute).Add(time.Minute), Metric: v.Get("sort"), Limit: 20, Values: map[string]string{}, Search: strings.TrimSpace(v.Get("q"))}
	loc, tzName, err := parseTimezone(v.Get("tz"))
	if err != nil {
		return f, err
	}
	f.TZ = tzName
	f.loc = loc
	dayLocal := localDayStart(now, loc)
	if v.Get("group") == "" {
		f.Group = []string{"source_ip"}
	}
	if f.Metric == "" {
		f.Metric = "total"
	}
	if metricSQL[f.Metric] == "" || len(f.Search) > 253 || len(f.Group) > 4 {
		return f, errQuery
	}
	used := map[string]bool{}
	for _, column := range f.Group {
		if fields[column] == "" || used[column] {
			return f, errQuery
		}
		used[column] = true
	}
	if n := v.Get("limit"); n != "" {
		limit, err := strconv.Atoi(n)
		if err != nil || limit < 1 || limit > 1440 {
			return f, errQuery
		}
		f.Limit = limit
	}
	if v.Has("offset") {
		offset, err := strconv.ParseUint(v.Get("offset"), 10, 31)
		if err != nil {
			return f, errQuery
		}
		f.Offset = int(offset)
	}
	switch v.Get("period") {
	case "", "24h":
		f.Start = f.End.Add(-24 * time.Hour)
	case "today":
		f.Start = dayLocal.UTC()
	case "7d":
		f.Start = dayLocal.AddDate(0, 0, -6).UTC()
	case "30d":
		f.Start = dayLocal.AddDate(0, 0, -29).UTC()
	case "month":
		f.Start = time.Date(dayLocal.Year(), dayLocal.Month(), 1, 0, 0, 0, 0, loc).UTC()
	case "custom":
		var err error
		f.Start, err = time.Parse(time.RFC3339, v.Get("start"))
		if err != nil {
			return f, errQuery
		}
		f.End, err = time.Parse(time.RFC3339, v.Get("end"))
		if err != nil {
			return f, errQuery
		}
		f.Start = f.Start.UTC()
		f.End = f.End.UTC()
		if !f.Start.Before(f.End) || f.End.Sub(f.Start) > 366*24*time.Hour || f.Start != f.Start.Truncate(time.Minute) || f.End != f.End.Truncate(time.Minute) {
			return f, errQuery
		}
	default:
		return f, errQuery
	}
	for key, values := range v {
		if len(values) != 1 || len(values[0]) > 512 || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return f, errQuery
		}
		switch key {
		case "group", "sort", "limit", "offset", "period", "q", "format", "start", "end", "tz":
			continue
		}
		name, ok := strings.CutPrefix(key, "f.")
		if !ok || fields[name] == "" {
			return f, errQuery
		}
		if name == "node" && uuid.Validate(values[0]) != nil {
			return f, errQuery
		}
		f.Values[name] = values[0]
	}
	return f, nil
}

type resultRow struct {
	Keys      []string  `json:"keys"`
	Kind      string    `json:"kind"`
	Remaining int64     `json:"remaining,omitempty"`
	Up        int64     `json:"uplink_bytes"`
	Down      int64     `json:"downlink_bytes"`
	Starts    int64     `json:"starts"`
	Partial   bool      `json:"partial"`
	First     time.Time `json:"first_at"`
	Last      time.Time `json:"last_at"`
	Share     float64   `json:"share"`
}

func (row resultRow) value(metric string) int64 {
	switch metric {
	case "up":
		return row.Up
	case "down":
		return row.Down
	case "starts":
		return row.Starts
	}
	return row.Up + row.Down
}

type analysisResult struct {
	UserLabels map[string]string `json:"user_labels,omitempty"`
	Precision  string            `json:"precision"`
	filter
	Rows   []resultRow `json:"rows"`
	Up     int64       `json:"uplink_bytes"`
	Down   int64       `json:"downlink_bytes"`
	Starts int64       `json:"starts"`
	Gaps   int         `json:"gaps"`
	// Geo maps every IP the response carries to its current offline location,
	// so historical rows light up without rewriting stored aggregates.
	Geo map[string]classify.Location `json:"geo,omitempty"`
	// IPNotes maps the response's source IPs to the administrator note
	// control.access holds for them, so the ranking card can show the
	// label beside the location; only source-IP responses carry it.
	IPNotes map[string]string `json:"ip_notes,omitempty"`
}

// Known and unknown groups are ranked independently. Earlier pages still
// contribute to the totals and shares, but are never sent as result rows.
func (result *analysisResult) addRow(row resultRow, count int64) {
	result.Up += row.Up
	result.Down += row.Down
	result.Starts += row.Starts
	switch row.Kind {
	case "skipped":
		return
	case "other", "unknown_remainder":
		row.Keys = []string{}
		row.Remaining = count
	}
	result.Rows = append(result.Rows, row)
}

func (result *analysisResult) setShares() {
	totals := resultRow{Up: result.Up, Down: result.Down, Starts: result.Starts}
	if denominator := totals.value(result.Metric); denominator > 0 {
		for i, row := range result.Rows {
			result.Rows[i].Share = float64(row.value(result.Metric)) / float64(denominator)
		}
	}
}

// enrichAnalysisGeo annotates the response's grouped IP keys and IP filter
// values with the live location lookup; it never rewrites history and stays
// silent when no location index is loaded or nothing resolves.
func enrichAnalysisGeo(result *analysisResult, rules *Rules) {
	if rules == nil {
		return
	}
	cur := rules.current.Load()
	if cur == nil || !cur.HasLocations() {
		return
	}
	geo := map[string]classify.Location{}
	for i, column := range result.Group {
		if column != "source_ip" && column != "target_ip" {
			continue
		}
		for _, row := range result.Rows {
			if i >= len(row.Keys) {
				continue
			}
			if ip := row.Keys[i]; ip != "" {
				if loc := cur.Locate(ip); loc != (classify.Location{}) {
					geo[ip] = loc
				}
			}
		}
	}
	for _, key := range []string{"source_ip", "target_ip"} {
		if ip := result.Values[key]; ip != "" {
			if loc := cur.Locate(ip); loc != (classify.Location{}) {
				geo[ip] = loc
			}
		}
	}
	if len(geo) > 0 {
		result.Geo = geo
	}
}

// analysisSourceIPs lists the distinct non-empty source IPs the response
// carries, from grouped keys and the source_ip filter value.
func analysisSourceIPs(result *analysisResult) []string {
	return analysisKeys(result, "source_ip")
}

func analysisKeys(result *analysisResult, key string) []string {
	var values []string
	seen := map[string]bool{}
	add := func(value string) {
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		values = append(values, value)
	}
	for i, column := range result.Group {
		if column != key {
			continue
		}
		for _, row := range result.Rows {
			if i < len(row.Keys) {
				add(row.Keys[i])
			}
		}
	}
	add(result.Values[key])
	return values
}

// ipNotes returns the administrator note control.access holds for each listed
// source IP; IPs without a non-empty note stay absent from the map. A node
// filter narrows notes to that node's own access rows, otherwise the latest
// row per subject wins — control.access has no updated_at column, so the
// fallback orders by note itself.
func ipNotes(ctx context.Context, tx pgx.Tx, node string, ips []string) (map[string]string, error) {
	query, args := `SELECT DISTINCT ON (subject) subject,note FROM control.access WHERE kind='ip' AND note<>'' AND subject=ANY($1) ORDER BY subject,note`, []any{ips}
	if node != "" {
		query, args = `SELECT subject,note FROM control.access WHERE kind='ip' AND note<>'' AND node_id=$1::uuid AND subject=ANY($2)`, []any{node, ips}
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	notes := map[string]string{}
	for rows.Next() {
		var subject, note string
		if err := rows.Scan(&subject, &note); err != nil {
			return nil, err
		}
		notes[subject] = note
	}
	return notes, rows.Err()
}

var timeKeys = map[string]bool{"minute": true, "hour": true, "day": true, "month": true}

func hasTimeKey(keys []string) bool {
	for _, key := range keys {
		if timeKeys[key] {
			return true
		}
	}
	return false
}

// pgFieldExpr resolves a group/filter expression against the fixed allowlist.
// When the request names a non-UTC timezone and a time key is in play, the
// label shifts into it through a bound parameter (tzArg = the $N holding the
// timezone name); otherwise the stored UTC expression returns untouched.
func pgFieldExpr(key string, tzArg int) string {
	if tzArg > 0 {
		switch key {
		case "minute":
			return fmt.Sprintf("to_char(m.bucket AT TIME ZONE $%d,'YYYY-MM-DD HH24:MI')", tzArg)
		case "hour":
			return fmt.Sprintf("to_char(m.bucket AT TIME ZONE $%d,'YYYY-MM-DD HH24:00')", tzArg)
		case "day":
			return fmt.Sprintf("to_char(m.bucket AT TIME ZONE $%d,'YYYY-MM-DD')", tzArg)
		case "month":
			return fmt.Sprintf("to_char(m.bucket AT TIME ZONE $%d,'YYYY-MM')", tzArg)
		}
	}
	return fields[key]
}

// Every identifier/expression comes from a fixed allowlist. Values are bind
// parameters. Fold overflow in SQL so totals include the entire population.
func (f filter) query() (string, []any) {
	args := []any{f.Start, f.End, f.Limit}
	// Only a time key actually shifts with the timezone, so the tz parameter
	// is appended only then — UTC requests keep the historical SQL verbatim.
	timeShift := false
	if f.TZ != "" && f.TZ != "UTC" {
		timeShift = hasTimeKey(f.Group)
		if !timeShift {
			for key := range f.Values {
				if timeKeys[key] {
					timeShift = true
					break
				}
			}
		}
	}
	tzArg := 0
	if timeShift {
		tzArg = len(args) + 1
		args = append(args, f.TZ)
	}
	var columns []string
	for _, key := range f.Group {
		columns = append(columns, pgFieldExpr(key, tzArg))
	}
	where := "m.bucket >= $1 AND m.bucket < $2"
	for k, v := range f.Values {
		args = append(args, v)
		where += fmt.Sprintf(" AND %s=$%d", pgFieldExpr(k, tzArg), len(args))
	}
	if f.Search != "" {
		args = append(args, f.Search)
		where += fmt.Sprintf(" AND strpos(lower(concat_ws(' ',m.source_ip,m.user_id,m.domain,m.target_ip,m.inbound,m.outbound,m.category,m.service,m.network)),lower($%d))>0", len(args))
	}
	metric := metricSQL[f.Metric]
	// Only carry the identity join when a group or filter actually uses it,
	// so the common path keeps scanning traffic.minute alone.
	identity := false
	for _, key := range f.Group {
		if key == "identity" {
			identity = true
			break
		}
	}
	if _, ok := f.Values["identity"]; ok {
		identity = true
	}
	source := " FROM traffic.minute m"
	if identity {
		source = " FROM traffic.minute m LEFT JOIN control.identities i ON i.node_id=m.node_id AND i.user_id=m.user_id"
	}
	order := "kind," + metric + " DESC,labels"
	if len(f.Group) == 1 {
		switch f.Group[0] {
		case "minute", "hour", "day", "month":
			order = "kind,labels"
		}
	}
	shift := ""
	if f.Offset > 0 {
		args = append(args, f.Offset)
		shift = fmt.Sprintf(" - $%d::bigint", len(args))
	}
	return `WITH groups AS (
 SELECT ARRAY[` + strings.Join(columns, ",") + `]::text[] labels,sum(m.uplink) up,sum(m.downlink) down,
 sum(m.starts) starts,bool_or(m.partial) partial,min(m.first_at) first_at,max(m.last_at) last_at` + source + ` WHERE ` + where + ` GROUP BY 1
 ), ranked AS (
 SELECT *, row_number() OVER(PARTITION BY ''=ANY(labels) ORDER BY ` + metric + ` DESC,labels)` + shift + ` rn FROM groups
 ), folded AS (
 SELECT CASE WHEN rn BETWEEN 1 AND $3 THEN labels ELSE ARRAY[]::text[] END labels,
 CASE WHEN rn<=0 THEN 'skipped'
 WHEN ''=ANY(labels) THEN CASE WHEN rn<=$3 THEN 'unknown' ELSE 'unknown_remainder' END
 WHEN rn>$3 THEN 'other' ELSE 'known' END kind,
 count(*) group_count,sum(up) up,sum(down) down,sum(starts) starts,bool_or(partial) partial,min(first_at) first_at,max(last_at) last_at
 FROM ranked GROUP BY 1,2
 )
 SELECT labels,kind,group_count,up::bigint,down::bigint,starts::bigint,partial,first_at,last_at
 FROM folded ORDER BY ` + order, args
}

func (s *Server) analyze(ctx context.Context, f filter) (analysisResult, error) {
	result := analysisResult{filter: f, Rows: []resultRow{}}
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		precision, err := storedPrecision(ctx, tx, f)
		if err != nil {
			return err
		}
		result.Precision = precision
		sql, args := f.query()
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r resultRow
			var count int64
			if err := rows.Scan(&r.Keys, &r.Kind, &count, &r.Up, &r.Down, &r.Starts, &r.Partial, &r.First, &r.Last); err != nil {
				return err
			}
			r.Up = bidirectional(r.Up)
			r.Down = bidirectional(r.Down)
			result.addRow(r, count)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		result.setShares()
		// Source-IP responses also carry each IP's administrator note, so the
		// ranking card can show the label beside the GeoIP location.
		if slices.Contains(f.Group, "source_ip") || f.Values["source_ip"] != "" {
			if ips := analysisSourceIPs(&result); len(ips) > 0 && s.db != nil {
				notes, err := ipNotes(ctx, tx, f.Values["node"], ips)
				if err != nil {
					return err
				}
				if len(notes) > 0 {
					result.IPNotes = notes
				}
			}
		}
		if ids := analysisKeys(&result, "user_id"); len(ids) > 0 {
			rows, err := tx.Query(ctx, `SELECT DISTINCT ON (user_id) user_id,label FROM (`+labelSourcesSQL+`) l
    WHERE ($2='' OR node_id::text=$2) ORDER BY user_id,priority,label`, ids, f.Values["node"])
			if err != nil {
				return err
			}
			defer rows.Close()
			result.UserLabels = map[string]string{}
			for rows.Next() {
				var id, label string
				if err := rows.Scan(&id, &label); err != nil {
					return err
				}
				result.UserLabels[id] = label
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM traffic.gaps WHERE reason<>'write_error' AND observed_at>=$1 AND observed_at<$2 AND ($3='' OR node_id::text=$3)`, f.Start, f.End, f.Values["node"]).Scan(&result.Gaps)
	})
	enrichAnalysisGeo(&result, s.rules)
	return result, err
}

func (s *Server) analysis(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	f, err := parseFilter(v, time.Now())
	if err != nil || v.Get("format") != "" && v.Get("format") != "csv" && v.Get("format") != "masked" {
		fail(w, 400, "请检查筛选、分组、排序和时间范围")
		return
	}
	result, err := s.analyze(r.Context(), f)
	if errors.Is(err, errPrecision) {
		fail(w, 422, "所选历史仅保留更粗粒度，请使用整日范围和日或月分组")
		return
	}
	if err != nil {
		fail(w, 503, "暂时无法完成分析")
		return
	}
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
func safeCell(s string) string {
	if strings.HasPrefix(s, "\t") || strings.HasPrefix(s, "\r") || strings.HasPrefix(s, "\n") {
		return "'" + s
	}
	for _, r := range strings.TrimSpace(s) {
		if strings.ContainsRune("=+-@＝＋－＠", r) {
			return "'" + s
		}
		break
	}
	return s
}
func exportAnalysis(w http.ResponseWriter, result analysisResult, filters string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nexus-traffic.csv"`)
	w.Write([]byte("\xef\xbb\xbf"))
	writer := csv.NewWriter(w)
	defer writer.Flush()
	writer.Write(append(append([]string{}, result.Group...), "kind", "uplink_B", "downlink_B", "total_B", "starts", "share", "partial", "first_utc", "last_utc", "start_utc", "end_utc", "node_gaps", "precision", "filters"))
	// First/Last render in the requested timezone; a UTC request formats
	// exactly as before. Masked exports keep truncating to UTC days.
	loc := result.loc
	if loc == nil {
		loc = time.UTC
	}
	for _, r := range result.Rows {
		fields := make([]string, len(result.Group))
		for i, k := range r.Keys {
			fields[i] = safeCell(k)
		}
		writer.Write(append(fields, r.Kind, fmt.Sprint(r.Up), fmt.Sprint(r.Down), fmt.Sprint(r.Up+r.Down), fmt.Sprint(r.Starts),
			strconv.FormatFloat(r.Share, 'g', -1, 64), fmt.Sprint(r.Partial), r.First.In(loc).Format(time.RFC3339Nano), r.Last.In(loc).Format(time.RFC3339Nano),
			result.Start.Format(time.RFC3339), result.End.Format(time.RFC3339), fmt.Sprint(result.Gaps), result.Precision, safeCell(filters)))
	}
}

// Use a new key per file so deterministic labels cannot be joined across exports.
func maskAnalysis(result *analysisResult) {
	// Redacted exports must not carry the raw-IP location map either.
	result.Geo = nil
	// Notes name raw IPs, so redacted exports must not carry them either.
	result.IPNotes = nil
	result.UserLabels = nil
	var key [32]byte
	rand.Read(key[:])
	for i, r := range result.Rows {
		for j, value := range r.Keys {
			if value == "" {
				continue
			}
			switch result.Group[j] {
			case "month", "day", "hour", "minute", "network":
				continue
			}
			mac := hmac.New(sha256.New, key[:])
			mac.Write([]byte(result.Group[j] + "\x00" + value))
			r.Keys[j] = "hidden-" + hex.EncodeToString(mac.Sum(nil)[:8])
		}
		result.Rows[i].First = r.First.UTC().Truncate(24 * time.Hour)
		result.Rows[i].Last = r.Last.UTC().Truncate(24 * time.Hour)
	}
}
