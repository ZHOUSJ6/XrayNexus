package central

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/hoststats"
)

type thresholds struct {
	CPU         int   `json:"cpu"`
	Memory      int   `json:"memory"`
	Disk        int   `json:"disk"`
	Connections int   `json:"connections"`
	IPs         int   `json:"ips"`
	IPBytes     int64 `json:"ip_bytes"`
	UserBytes   int64 `json:"user_bytes"`
	Offline     int   `json:"offline"`
}

func (t thresholds) valid() bool {
	return t.CPU >= 1 && t.CPU <= 100 && t.Memory >= 1 && t.Memory <= 100 && t.Disk >= 1 && t.Disk <= 100 &&
		t.Connections >= 0 && t.IPs >= 0 && t.Connections <= 10000000 && t.IPs <= 10000000 && t.IPBytes >= 0 && t.UserBytes >= 0 && t.Offline >= 15 && t.Offline <= 86400
}

type incident struct {
	Object    string     `json:"object"`
	Kind      string     `json:"kind"`
	Opened    time.Time  `json:"opened"`
	Closed    *time.Time `json:"closed"`
	Delivered int        `json:"delivered"`
	Failed    int        `json:"failed"`
	Pending   int        `json:"pending"`
}

// probeView exposes one node's voluntary outbound probe result for the
// console, keyed by node name: no URLs, credentials or bodies ever reach it.
type probeView struct {
	Node      string `json:"node"`
	Tag       string `json:"tag"`
	OK        bool   `json:"ok"`
	At        int64  `json:"at_ms"`
	LatencyMs int64  `json:"latency_ms"`
}
type condition struct{ node, kind string }

func (s *Server) conditions(ctx context.Context, t thresholds) (map[condition]bool, error) {
	resp := map[condition]bool{}
	data, err := s.readSystems(ctx, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	for _, d := range data {
		id := d.ID.String()
		if !d.Stale && d.Sample != nil {
			v := d.Sample
			if d.Diff != nil && d.Diff.CPU != nil {
				resp[condition{id, "cpu"}] = *d.Diff.CPU >= float64(t.CPU)
			}
			resp[condition{id, "memory"}] = 100*(1-float64(v.MemoryAvailable)/float64(v.MemoryTotal)) >= float64(t.Memory)
			resp[condition{id, "disk"}] = 100*(1-float64(v.DiskAvailable)/float64(v.DiskTotal)) >= float64(t.Disk)
			// Outbound probes only judge the latest configured round: if any
			// entry is stale the condition stays absent, so an open incident
			// is never resolved from unknown or offline data.
			outbound, total, fresh := false, 0, 0
			for _, p := range v.Probes {
				if p.Empty() {
					continue
				}
				total++
				if p.At >= v.At-2*time.Minute.Milliseconds() {
					fresh++
					if !p.OK {
						outbound = true
					}
				}
			}
			if total > 0 && fresh == total {
				resp[condition{id, "outbound"}] = outbound
			}
		}
		for _, level := range []int{70, 90, 100} {
			resp[condition{id, fmt.Sprintf("quota_%d", level)}] = d.Forecast != nil && d.Forecast.Threshold >= level
		}
	}
	if s.certificates != nil {
		if pair := s.certificates.loaded.Load(); pair != nil {
			resp[condition{"central", "certificate"}] = time.Until(pair.Leaf.NotAfter) < 14*24*time.Hour
		}
	}
	// The gap badge ignores client-side write_error disconnects: a client
	// closing its connection is not a collection gap.
	rows, err := s.db.Query(ctx, `SELECT n.id::text, n.last_seen IS NOT NULL AND n.last_seen < now()-$1*interval '1 second',
 coalesce(m.state='recovering' OR (m.token_sha IS NOT NULL AND m.last_seen<now()-$1*interval '1 second'),false),
 coalesce(c.observed_at>now()-interval '5 seconds',false),
 coalesce(c.live,'[]'::jsonb),
 EXISTS(SELECT 1 FROM traffic.gaps g WHERE g.node_id=n.id AND g.reason<>'write_error' AND g.observed_at>=now()-interval '5 minutes')
 FROM control.nodes n LEFT JOIN control.managed m ON m.node_id=n.id LEFT JOIN traffic.cursors c ON c.node_id=n.id
 WHERE n.token_sha IS NOT NULL AND n.deleted_at IS NULL`, float64(t.Offline))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var offline, core, fresh, gap bool
		var live []liveFlow
		if err := rows.Scan(&node, &offline, &core, &fresh, &live, &gap); err != nil {
			return nil, err
		}
		resp[condition{node, "offline"}] = offline
		resp[condition{node, "core"}] = core
		resp[condition{node, "gap"}] = gap
		if !fresh {
			continue
		}
		counts := map[string]int{}
		users := map[string]map[string]bool{}
		tooMany, shared := false, false
		for _, flow := range live {
			if flow.Source == "" {
				continue
			}
			counts[flow.Source]++
			if t.Connections > 0 && counts[flow.Source] > t.Connections {
				tooMany = true
			}
			if flow.User == "" {
				continue
			}
			if users[flow.User] == nil {
				users[flow.User] = map[string]bool{}
			}
			users[flow.User][flow.Source] = true
			if t.IPs > 0 && len(users[flow.User]) > t.IPs {
				shared = true
			}
		}
		resp[condition{node, "connections"}] = tooMany
		resp[condition{node, "ips"}] = shared
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, dimension := range []struct {
		field, kind string
		threshold   int64
	}{{"source_ip", "ip_bytes", t.IPBytes}, {"user_id", "user_bytes", t.UserBytes}} {
		for _, d := range data {
			resp[condition{d.ID.String(), dimension.kind}] = false
		}
		if dimension.threshold == 0 {
			continue
		}
		sql := `SELECT DISTINCT node_id::text FROM traffic.minute WHERE bucket>=date_trunc('minute',now())-interval '59 minutes' AND bucket<=now() AND ` + dimension.field + `<>'' GROUP BY node_id,` + dimension.field + ` HAVING sum(uplink+downlink)>$1/2`
		rows, err := s.db.Query(ctx, sql, dimension.threshold)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var node string
			if err := rows.Scan(&node); err != nil {
				rows.Close()
				return nil, err
			}
			resp[condition{node, dimension.kind}] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (s *Server) evaluate(ctx context.Context) error {
	var t thresholds
	if err := s.db.QueryRow(ctx, "SELECT settings FROM control.alert_settings").Scan(&t); err != nil {
		return err
	}
	current, err := s.conditions(ctx, t)
	if err != nil {
		return err
	}
	channels := envNotifications().channels()
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(791834113)"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT id::text FROM control.nodes WHERE deleted_at IS NULL")
		if err != nil {
			return err
		}
		knownNodes := map[string]bool{}
		for rows.Next() {
			var nodeID string
			if err = rows.Scan(&nodeID); err != nil {
				rows.Close()
				return err
			}
			knownNodes[nodeID] = true
		}
		if err = rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT id,object,kind FROM control.incidents WHERE closed IS NULL")
		if err != nil {
			return err
		}
		active := map[condition]int64{}
		for rows.Next() {
			var id int64
			var key condition
			if err = rows.Scan(&id, &key.node, &key.kind); err != nil {
				rows.Close()
				return err
			}
			active[key] = id
		}
		if err = rows.Err(); err != nil {
			return err
		}
		for key, id := range active {
			if key.node != "central" && !knownNodes[key.node] {
				if _, err = tx.Exec(ctx, "UPDATE control.incidents SET closed=now() WHERE id=$1 AND closed IS NULL", id); err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, "DELETE FROM control.deliveries WHERE incident=$1 AND sent_at IS NULL", id); err != nil {
					return err
				}
				delete(active, key)
			}
		}
		for key, on := range current {
			if key.node != "central" && !knownNodes[key.node] {
				continue
			}
			id, known := active[key]
			if on == known {
				continue
			}
			phase := "active"
			if on {
				err = tx.QueryRow(ctx, "INSERT INTO control.incidents(object,kind) VALUES($1,$2) RETURNING id", key.node, key.kind).Scan(&id)
			} else {
				phase = "resolved"
				_, err = tx.Exec(ctx, "UPDATE control.incidents SET closed=now() WHERE id=$1", id)
			}
			if err != nil {
				return err
			}
			for _, channel := range channels {
				if _, err = tx.Exec(ctx, "INSERT INTO control.deliveries(incident,phase,channel) VALUES($1,$2,$3)", id, phase, channel); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == "POST" {
		var t thresholds
		if !decode(w, r, &t) {
			return
		}
		if !t.valid() {
			fail(w, 400, "阈值或离线时间无效")
			return
		}
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "UPDATE control.alert_settings SET settings=$1 WHERE singleton", t); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO control.security_events(action) VALUES('alerts')")
			return err
		})
		if err != nil {
			fail(w, 503, "阈值保存失败")
			return
		}
		if err := s.evaluate(ctx); err != nil {
			fail(w, 503, "阈值已保存，暂时无法计算告警")
			return
		}
	}
	var t thresholds
	if err := s.db.QueryRow(ctx, "SELECT settings FROM control.alert_settings").Scan(&t); err != nil {
		fail(w, 503, "告警不可用")
		return
	}
	rows, err := s.db.Query(ctx, `SELECT i.object,i.kind,i.opened,i.closed,count(d.sent_at),
 count(d.id) FILTER(WHERE d.sent_at IS NULL AND d.attempts>=5),count(d.id) FILTER(WHERE d.sent_at IS NULL AND d.attempts<5)
 FROM control.incidents i LEFT JOIN control.deliveries d ON d.incident=i.id GROUP BY i.id ORDER BY (i.closed IS NULL) DESC,i.id DESC LIMIT 100`)
	if err != nil {
		fail(w, 503, "告警不可用")
		return
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[incident])
	if err != nil {
		fail(w, 503, "告警不可用")
		return
	}
	probes := []probeView{}
	rows, err = s.db.Query(ctx, `SELECT n.name,s.sample FROM control.nodes n JOIN control.systems s ON s.node_id=n.id WHERE n.deleted_at IS NULL ORDER BY n.name`)
	if err != nil {
		fail(w, 503, "告警不可用")
		return
	}
	for rows.Next() {
		var name string
		var sample hoststats.Sample
		if err := rows.Scan(&name, &sample); err != nil {
			rows.Close()
			fail(w, 503, "告警不可用")
			return
		}
		for _, p := range sample.Probes {
			if !p.Empty() {
				probes = append(probes, probeView{Node: name, Tag: p.Tag, OK: p.OK, At: p.At, LatencyMs: p.LatencyMs})
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		fail(w, 503, "告警不可用")
		return
	}
	reply(w, 200, map[string]any{"thresholds": t, "incidents": events, "channels": envNotifications().channels(), "probes": probes})
}

func deliverNext(ctx context.Context, db *pgxpool.Pool, n notifiers) error {
	var id int64
	var kind, object, channel, phase string
	err := db.QueryRow(ctx, `WITH candidate AS (
 SELECT d.id FROM control.deliveries d WHERE d.sent_at IS NULL AND d.attempts<5 AND d.next_attempt<=now()
 ORDER BY d.id LIMIT 1 FOR UPDATE SKIP LOCKED)
 UPDATE control.deliveries d SET attempts=d.attempts+1,next_attempt=now()+power(2,d.attempts)*interval '15 seconds'
 FROM candidate c,control.incidents i WHERE d.id=c.id AND d.incident=i.id
 RETURNING d.id,i.kind,i.object,d.channel,d.phase`).Scan(&id, &kind, &object, &channel, &phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	text := fmt.Sprintf("Xray Nexus · %s · %s · %s", object, kind, phase)
	if err := n.send(ctx, channel, text); err != nil {
		return err
	}
	_, err = db.Exec(ctx, "UPDATE control.deliveries SET sent_at=now() WHERE id=$1", id)
	return err
}

func RunAlerts(ctx context.Context, db *pgxpool.Pool, certificates *TLSManager) {
	s := &Server{db: db, certificates: certificates}
	channels := envNotifications()
	health := time.NewTicker(30 * time.Second)
	defer health.Stop()
	deliver := time.NewTicker(2 * time.Second)
	defer deliver.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-health.C:
			work, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.evaluate(work)
			cancel()
			if err != nil && !failed {
				log.Print("cannot evaluate alerts")
				if db.Ping(ctx) != nil {
					for _, channel := range channels.channels() {
						_ = channels.send(ctx, channel, "Xray Nexus · database unavailable")
					}
				}
			}
			failed = err != nil
		case <-deliver.C:
			if len(channels.channels()) > 0 {
				work, cancel := context.WithTimeout(ctx, 12*time.Second)
				if err := deliverNext(work, db, channels); err != nil {
					log.Print("alert delivery pending or failed")
				}
				cancel()
			}
		}
	}
}
