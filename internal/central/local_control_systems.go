//go:build standalone

package central

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"time"

	"xraynexus/internal/billing"
	"xraynexus/internal/hoststats"
)

// localControlRow lets helpers run on either the pool or an open transaction. The
// SQLite pool has MaxOpenConns(1), so a helper that reaches back to s.db
// while a transaction pins the only connection would deadlock.
type localControlRow interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Consumes one host sample exactly like the central endpoint: dedup identical
// reports, refuse out-of-order timestamps, store sample and counter delta,
// and accumulate interface minutes for the billing window.
func (s *localServer) localRecordSystem(w http.ResponseWriter, r *http.Request) {
	var sample hoststats.Sample
	if !decodeLimit(w, r, &sample, 16384) {
		return
	}
	if sample.Validate(time.Now()) != nil {
		fail(w, 400, "系统指标无效")
		return
	}
	ip := hoststats.ParsePublicIP(r.Header.Get(hoststats.PublicIPHeader))
	if ip == "" {
		ip = detectLocalPublicIP(sample.Device)
	}
	node := s.node.String()
	ctx := r.Context()
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := fillLocalPublicHost(ctx, tx, ip); err != nil {
			return err
		}
		var raw sql.NullString
		var old hoststats.Sample
		err = tx.QueryRowContext(ctx, `SELECT sample FROM systems WHERE node_id=?`, node).Scan(&raw)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			if json.Unmarshal([]byte(raw.String), &old) != nil {
				return errors.New("系统采样数据损坏")
			}
			if old == sample {
				return tx.Commit()
			}
			if old.At >= sample.At {
				return errSequence
			}
		}
		change := hoststats.Diff(old, sample)
		at := time.UnixMilli(sample.At).UTC()
		sampleJSON, err := json.Marshal(sample)
		if err != nil {
			return err
		}
		changeJSON, err := json.Marshal(change)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO systems(node_id,sample,diff,first_at) VALUES(?,?,?,?)
		 ON CONFLICT(node_id) DO UPDATE SET sample=excluded.sample,diff=excluded.diff`,
			node, string(sampleJSON), string(changeJSON), at.Unix()); err != nil {
			return err
		}
		partial := 0
		if change.Gap != "" && change.Gap != "baseline" {
			partial = 1
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO interface_minute(node_id,bucket,device,rx,tx,partial) VALUES(?,?,?,?,?,?)
		 ON CONFLICT(node_id,bucket,device) DO UPDATE SET rx=interface_minute.rx+excluded.rx,
		 tx=interface_minute.tx+excluded.tx,partial=interface_minute.partial|excluded.partial`,
			node, at.Truncate(time.Minute).Unix(), sample.Device, change.RX, change.TX, partial); err != nil {
			return err
		}
		return tx.Commit()
	}()
	switch {
	case errors.Is(err, errSequence):
		fail(w, 409, "采样时间异常")
	case err != nil:
		fail(w, 503, "系统指标暂不可用")
	default:
		w.WriteHeader(204)
	}
}

func (s *localServer) localPlan(w http.ResponseWriter, r *http.Request) {
	var plan *billing.Plan
	if !decode(w, r, &plan) {
		return
	}
	raw := ""
	if plan != nil {
		normalized, err := plan.Normalize(time.Now().UTC())
		if err != nil {
			fail(w, 400, "套餐参数、基线时间或时区无效（统一按双向计费）")
			return
		}
		data, err := json.Marshal(normalized)
		if err != nil {
			fail(w, 503, "套餐保存失败")
			return
		}
		raw = string(data)
	}
	err := s.localTx(r.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(), `UPDATE traffic_meta SET plan=? WHERE singleton=1`, raw); err != nil {
			return err
		}
		return s.localAudit(r.Context(), tx, "plan")
	})
	if err != nil {
		fail(w, 503, "套餐保存失败")
		return
	}
	w.WriteHeader(204)
}

func (s *localServer) localSystems(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	loc, _, err := parseTimezone(r.URL.Query().Get("tz"))
	if err != nil {
		fail(w, 400, "时区无效")
		return
	}
	result, err := s.readLocalSystems(r.Context(), now, loc)
	if err != nil {
		fail(w, 503, "暂时无法读取资源与套餐")
		return
	}
	reply(w, 200, map[string]any{"nodes": result, "now": now})
}

// Same resources payload as the central snapshot, for the single local node.
// Today/month windows follow the requester's IANA calendar (parseTimezone
// output). Business traffic is reported at 2x bidirectional relay volume;
// interface billing sums RX + TX with optional baseline offsets.
func (s *localServer) readLocalSystems(ctx context.Context, now time.Time, loc *time.Location) ([]resources, error) {
	dayLocal := localDayStart(now, loc)
	day := dayLocal.UTC()
	month := time.Date(dayLocal.Year(), dayLocal.Month(), 1, 0, 0, 0, 0, loc).UTC()
	monthEnd := time.Date(dayLocal.Year(), dayLocal.Month()+1, 1, 0, 0, 0, 0, loc).UTC()
	node := s.node.String()
	res := resources{ID: s.node, Name: localSystemsName(ctx, s.db)}
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var sampleRaw, diffRaw sql.NullString
		var first sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT sample,diff,first_at FROM systems WHERE node_id=?`, node).Scan(&sampleRaw, &diffRaw, &first)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			var sample hoststats.Sample
			if json.Unmarshal([]byte(sampleRaw.String), &sample) != nil {
				return errors.New("系统采样数据损坏")
			}
			var change hoststats.Change
			if json.Unmarshal([]byte(diffRaw.String), &change) != nil {
				return errors.New("系统差异数据损坏")
			}
			res.Sample = &sample
			res.Diff = &change
			if first.Valid {
				at := time.Unix(first.Int64, 0).UTC()
				res.First = &at
			}
		}
		res.Stale = res.Sample == nil || now.Sub(time.UnixMilli(res.Sample.At)) > 15*time.Second
		if res.Plan, err = localSystemsPlan(ctx, tx); err != nil {
			return err
		}
		if res.Plan != nil {
			res.Plan.Direction = "both"
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(uplink+downlink),0) FROM traffic_node_hour
		 WHERE node_id=? AND bucket_ms>=? AND bucket_ms<=?`, node, day.UnixMilli(), now.UnixMilli()).Scan(&res.Today); err != nil && !errors.Is(err, sql.ErrNoRows) {
			res.Today = 0
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(uplink+downlink),0) FROM traffic_node_hour
		 WHERE node_id=? AND bucket_ms>=? AND bucket_ms<=?`, node, month.UnixMilli(), now.UnixMilli()).Scan(&res.Month); err != nil && !errors.Is(err, sql.ErrNoRows) {
			res.Month = 0
		}
		res.Today = bidirectional(res.Today)
		res.Month = bidirectional(res.Month)

		window := billing.Window{Start: month, End: monthEnd}
		since := month
		var base int64
		hasBase := false
		hintLoc := loc
		if res.Plan != nil {
			if window, err = res.Plan.Period(now); err != nil {
				return err
			}
			base, since, hasBase = res.Plan.BaselineWindow(window)
			if planLoc, lErr := time.LoadLocation(res.Plan.Timezone); lErr == nil {
				hintLoc = planLoc
			}
		}
		var gap int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(rx),0),COALESCE(SUM(tx),0),COALESCE(MAX(partial),0)
		 FROM interface_minute WHERE node_id=? AND bucket>=? AND bucket<?`,
			node, since.Unix(), window.End.Unix()).Scan(&res.RX, &res.TX, &gap); err != nil {
			return err
		}
		res.HistoryHints = buildHistoryHints(res.Sample, window, now, hintLoc)
		if res.Plan != nil && (res.First != nil || hasBase) {
			incomplete := res.Stale || gap != 0 || res.First == nil
			if !incomplete {
				if hasBase {
					incomplete = res.First.Truncate(time.Minute).After(since)
				} else {
					incomplete = res.First.After(window.Start)
				}
			}
			baseAt := ""
			if hasBase {
				baseAt = res.Plan.BaselineAt
			}
			forecast, err := res.Plan.CalculateWithBaseline(now, window, base, baseAt, res.RX, res.TX, incomplete)
			if err != nil {
				return err
			}
			if !hasBase || !since.After(window.Start) {
				daily := map[string]int64{}
				rows, err := tx.QueryContext(ctx, `SELECT bucket,rx,tx FROM interface_minute WHERE node_id=? AND bucket>=? AND bucket<?`,
					node, window.Start.Unix(), window.End.Unix())
				if err != nil {
					return err
				}
				for rows.Next() {
					var b, rx, txBytes int64
					if err = rows.Scan(&b, &rx, &txBytes); err != nil {
						break
					}
					dayKey := time.Unix(b, 0).In(hintLoc).Format(time.DateOnly)
					daily[dayKey] += safeSumBytes(rx, txBytes)
				}
				if err == nil {
					err = rows.Err()
				}
				rows.Close()
				if err != nil {
					return err
				}
				forecast.Seasonal = res.Plan.Seasonal(now, window, daily, incomplete)
			}
			if prev, pErr := res.Plan.Previous(window); pErr == nil {
				pbase, psince, phasBase := res.Plan.BaselineWindow(prev)
				var prx, ptx, pgap int64
				var low, high sql.NullInt64
				if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(rx),0),COALESCE(SUM(tx),0),COALESCE(MAX(partial),0),MIN(bucket),MAX(bucket)
				 FROM interface_minute WHERE node_id=? AND bucket>=? AND bucket<?`,
					node, psince.Unix(), prev.End.Unix()).Scan(&prx, &ptx, &pgap, &low, &high); err != nil {
					return err
				}
				prevUsed := safeSumBytes(pbase, safeSumBytes(prx, ptx))
				covered := pgap == 0 && res.First != nil &&
					!res.First.Truncate(time.Minute).After(psince) &&
					(phasBase || (low.Valid && low.Int64 <= prev.Start.Unix())) &&
					((phasBase && !psince.Before(prev.End.Add(-2*time.Minute))) || (high.Valid && high.Int64 >= prev.End.Add(-2*time.Minute).Unix()))
				forecast.Previous = &billing.Previous{Window: prev, Used: max(prevUsed, 0), Coverage: covered}
			}
			res.Forecast = &forecast
		}
		return tx.Commit()
	}()
	if err != nil {
		return nil, err
	}
	return []resources{res}, nil
}

func localSystemsName(ctx context.Context, q localControlRow) string {
	var name string
	if err := q.QueryRowContext(ctx, `SELECT name FROM traffic_meta WHERE singleton=1`).Scan(&name); err == nil && name != "" {
		return name
	}
	if host, err := os.Hostname(); err == nil {
		return host
	}
	return ""
}

func localSystemsPlan(ctx context.Context, q localControlRow) (*billing.Plan, error) {
	var raw sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT plan FROM traffic_meta WHERE singleton=1`).Scan(&raw); err != nil {
		return nil, nil
	}
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	var plan billing.Plan
	if err := json.Unmarshal([]byte(raw.String), &plan); err != nil {
		return nil, err
	}
	return &plan, nil
}
