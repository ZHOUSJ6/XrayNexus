package central

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/billing"
	"xraynexus/internal/hoststats"
)

func (s *Server) recordSystem(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 46 || !strings.HasPrefix(token, "nx_") {
		fail(w, 401, "节点令牌无效")
		return
	}
	var sample hoststats.Sample
	if !decodeLimit(w, r, &sample, 16384) {
		return
	}
	if sample.Validate(time.Now()) != nil {
		fail(w, 400, "系统指标无效")
		return
	}
	key := sha256.Sum256([]byte(token))
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var id uuid.UUID
		var prior *hoststats.Sample
		err := tx.QueryRow(ctx, `SELECT n.id,s.sample FROM control.nodes n LEFT JOIN control.systems s ON s.node_id=n.id WHERE token_sha=$1 FOR UPDATE OF n`, key[:]).Scan(&id, &prior)
		if err != nil {
			return err
		}
		if err := fillPublicHost(ctx, tx, id, requestPublicIP(r)); err != nil {
			return err
		}
		var old hoststats.Sample
		if prior != nil {
			old = *prior
			if old == sample {
				return nil
			}
			if old.At >= sample.At {
				return errSequence
			}
		}
		d := hoststats.Diff(old, sample)
		at := time.UnixMilli(sample.At).UTC()
		_, err = tx.Exec(ctx, `INSERT INTO control.systems(node_id,sample,diff,first_at) VALUES($1,$2,$3,$4)
 ON CONFLICT(node_id) DO UPDATE SET sample=EXCLUDED.sample,diff=EXCLUDED.diff`, id, sample, d, at)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO traffic.interface_minute AS m(node_id,bucket,device,rx,tx,partial)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(node_id,bucket,device) DO UPDATE SET
 rx=m.rx+EXCLUDED.rx,tx=m.tx+EXCLUDED.tx,partial=m.partial OR EXCLUDED.partial`, id, at.Truncate(time.Minute), sample.Device, d.RX, d.TX, d.Gap != "" && d.Gap != "baseline")
		if err != nil {
			return err
		}
		// A freshly enrolled node has no traffic to report yet; the first host
		// sample is what marks it online in the console. Never move last_seen
		// backwards past an existing, more recent value.
		_, err = tx.Exec(ctx, `UPDATE control.nodes SET last_seen=GREATEST(coalesce(last_seen, least(clock_timestamp(), $2)), least(clock_timestamp(), $2)) WHERE id=$1`, id, at)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, 401, "节点令牌无效")
	case errors.Is(err, errSequence):
		fail(w, 409, "采样时间异常")
	case err != nil:
		fail(w, 503, "系统指标暂不可用")
	default:
		w.WriteHeader(204)
	}
}
func (s *Server) plan(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, 400, "节点 ID 无效")
		return
	}
	var plan *billing.Plan
	if !decode(w, r, &plan) {
		return
	}
	if plan != nil {
		normalized, err := plan.Normalize(time.Now().UTC())
		if err != nil {
			fail(w, 400, "套餐参数、基线时间或时区无效（统一按双向计费）")
			return
		}
		plan = &normalized
	}
	ctx := r.Context()
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		res, err := tx.Exec(ctx, "UPDATE control.nodes SET plan=$2 WHERE id=$1 AND deleted_at IS NULL", id, plan)
		if err != nil {
			return err
		}
		if res.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES($1,'plan')", id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 404, "节点不存在")
		return
	}
	if err != nil {
		fail(w, 503, "套餐保存失败")
		return
	}
	w.WriteHeader(204)
}

type resources struct {
	ID           uuid.UUID         `json:"id"`
	Name         string            `json:"name"`
	Sample       *hoststats.Sample `json:"sample"`
	Diff         *hoststats.Change `json:"diff"`
	Plan         *billing.Plan     `json:"plan"`
	Forecast     *billing.Forecast `json:"forecast"`
	First        *time.Time        `json:"first_at"`
	Stale        bool              `json:"stale"`
	Today        int64             `json:"today"`
	Month        int64             `json:"month"`
	RX           int64             `json:"rx"`
	TX           int64             `json:"tx"`
	HistoryHints []historyHint     `json:"history_hints,omitempty"`
}

func (s *Server) readSystems(ctx context.Context, now time.Time) ([]resources, error) {
	return s.readSystemsIn(ctx, now, time.UTC)
}

// readSystemsIn computes the today/month windows on the caller's IANA
// calendar (parseTimezone output); alerts keep the UTC entry point.
func (s *Server) readSystemsIn(ctx context.Context, now time.Time, loc *time.Location) ([]resources, error) {
	dayLocal := localDayStart(now, loc)
	day := dayLocal.UTC()
	month := time.Date(dayLocal.Year(), dayLocal.Month(), 1, 0, 0, 0, 0, loc).UTC()
	result := []resources{}
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT n.id,n.name,n.plan,s.sample,s.diff,s.first_at,n.token_sha IS NULL,
 COALESCE(t.today,0)::bigint,COALESCE(t.month,0)::bigint FROM control.nodes n
 LEFT JOIN control.systems s ON n.id=s.node_id
 LEFT JOIN (SELECT node_id,sum(uplink+downlink) FILTER(WHERE bucket >=$1) AS today,sum(uplink+downlink) AS month
 FROM traffic.node_hour WHERE bucket >=$2 AND bucket <= $3 GROUP BY node_id)t ON n.id=t.node_id WHERE n.deleted_at IS NULL ORDER BY n.name`, day, month, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var data resources
			if err = rows.Scan(&data.ID, &data.Name, &data.Plan, &data.Sample, &data.Diff, &data.First, &data.Stale, &data.Today, &data.Month); err != nil {
				return err
			}
			data.Today = bidirectional(data.Today)
			data.Month = bidirectional(data.Month)
			if data.Plan != nil {
				data.Plan.Direction = "both"
			}
			data.Stale = data.Stale || data.Sample == nil || now.Sub(time.UnixMilli(data.Sample.At)) > 15*time.Second
			result = append(result, data)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		// All windows may have different time zones and reset dates. Batch the reads.
		var work pgx.Batch
		type planWindowMeta struct {
			window    billing.Window
			since     time.Time
			base      int64
			hasBase   bool
			prev      billing.Window
			prevSince time.Time
			prevBase  int64
			prevHas   bool
			loc       *time.Location
		}
		monthEnd := time.Date(dayLocal.Year(), dayLocal.Month()+1, 1, 0, 0, 0, 0, loc).UTC()
		metas := make([]planWindowMeta, len(result))
		for i, d := range result {
			m := planWindowMeta{
				window: billing.Window{Start: month, End: monthEnd},
				since:  month,
				loc:    loc,
			}
			if d.Plan != nil {
				m.window, err = d.Plan.Period(now)
				if err != nil {
					return err
				}
				m.base, m.since, m.hasBase = d.Plan.BaselineWindow(m.window)
				if planLoc, lErr := time.LoadLocation(d.Plan.Timezone); lErr == nil {
					m.loc = planLoc
				}
			}
			work.Queue(`SELECT COALESCE(sum(rx),0)::bigint,COALESCE(sum(tx),0)::bigint,COALESCE(bool_or(partial),false)
 FROM traffic.interface_minute WHERE node_id=$1 AND bucket>=$2 AND bucket<$3`, d.ID, m.since, m.window.End)
			if d.Plan != nil {
				prev, err := d.Plan.Previous(m.window)
				if err != nil {
					return err
				}
				m.prev = prev
				m.prevBase, m.prevSince, m.prevHas = d.Plan.BaselineWindow(prev)
				// Daily totals grouped by local calendar date, DST included, so an
				// unfinished day can never masquerade as a completed zero day.
				work.Queue(`SELECT (bucket AT TIME ZONE $2)::date,COALESCE(sum(rx),0)::bigint,COALESCE(sum(tx),0)::bigint
 FROM traffic.interface_minute WHERE node_id=$1 AND bucket>=$3 AND bucket<$4 GROUP BY 1`, d.ID, d.Plan.Timezone, m.window.Start, m.window.End)
				work.Queue(`SELECT COALESCE(sum(rx),0)::bigint,COALESCE(sum(tx),0)::bigint,COALESCE(bool_or(partial),false),min(bucket),max(bucket)
 FROM traffic.interface_minute WHERE node_id=$1 AND bucket>=$2 AND bucket<$3`, d.ID, m.prevSince, prev.End)
			}
			metas[i] = m
		}
		if len(result) == 0 {
			return nil
		}
		results := tx.SendBatch(ctx, &work)
		defer results.Close()
		for i := range result {
			d := &result[i]
			m := metas[i]
			var gap bool
			if err := results.QueryRow().Scan(&d.RX, &d.TX, &gap); err != nil {
				return err
			}
			d.HistoryHints = buildHistoryHints(d.Sample, m.window, now, m.loc)
			if d.Plan == nil {
				continue
			}
			daily := map[string]int64{}
			rows, err := results.Query()
			if err != nil {
				return err
			}
			for rows.Next() {
				var day time.Time
				var rx, tx int64
				if err = rows.Scan(&day, &rx, &tx); err != nil {
					break
				}
				daily[day.Format(time.DateOnly)] += safeSumBytes(rx, tx)
			}
			if err == nil {
				err = rows.Err()
			}
			rows.Close()
			if err != nil {
				return err
			}
			var prx, ptx int64
			var pgap bool
			var low, high *time.Time
			if err := results.QueryRow().Scan(&prx, &ptx, &pgap, &low, &high); err != nil {
				return err
			}
			prevUsed := safeSumBytes(m.prevBase, safeSumBytes(prx, ptx))
			prevCovered := !pgap && d.First != nil &&
				!d.First.Truncate(time.Minute).After(m.prevSince) &&
				(m.prevHas || (low != nil && !low.After(m.prev.Start))) &&
				((m.prevHas && !m.prevSince.Before(m.prev.End.Add(-2*time.Minute))) || (high != nil && !high.Before(m.prev.End.Add(-2*time.Minute))))
			if d.First == nil && !m.hasBase {
				continue
			}
			incomplete := d.Stale || gap || d.First == nil
			if !incomplete {
				if m.hasBase {
					incomplete = d.First.Truncate(time.Minute).After(m.since)
				} else {
					incomplete = d.First.After(m.window.Start)
				}
			}
			baseAt := ""
			if m.hasBase {
				baseAt = d.Plan.BaselineAt
			}
			forecast, err := d.Plan.CalculateWithBaseline(now, m.window, m.base, baseAt, d.RX, d.TX, incomplete)
			if err != nil {
				return err
			}
			if !m.hasBase || !m.since.After(m.window.Start) {
				forecast.Seasonal = d.Plan.Seasonal(now, m.window, daily, incomplete)
			}
			forecast.Previous = &billing.Previous{Window: m.prev, Used: max(prevUsed, 0), Coverage: prevCovered}
			d.Forecast = &forecast
		}
		return results.Close()
	})
	return result, err
}
func (s *Server) systems(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	loc, _, err := parseTimezone(r.URL.Query().Get("tz"))
	if err != nil {
		fail(w, 400, "时区无效")
		return
	}
	result, err := s.readSystemsIn(r.Context(), now, loc)
	if err != nil {
		fail(w, 503, "暂时无法读取资源与套餐")
		return
	}
	reply(w, 200, map[string]any{"nodes": result, "now": now})
}
