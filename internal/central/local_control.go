//go:build standalone

package central

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"xraynexus/internal/meter"
	"xraynexus/internal/supervisor"
)

// The standalone control plane keeps the central JSON contracts but runs
// against the embedded SQLite database. One supervisor.Manager lives in this
// process, so no managed token exists: /api/v2/control is only reachable
// through the routing layer's local-machine checks, and control_key is
// refused. initControl owns the schema for the tables these handlers touch;
// other local components must reuse them instead of redefining.

func (s *localServer) initControl() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS operations (
			id INTEGER PRIMARY KEY,
			node_id TEXT NOT NULL,
			action TEXT NOT NULL CHECK (action IN ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity')),
			at INTEGER NOT NULL,
			epoch TEXT,
			flow_id INTEGER,
			expires_at INTEGER,
			outcome TEXT,
			revision INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS operations_node ON operations(node_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS one_core_command ON operations(node_id)
		 WHERE outcome='queued' AND action IN ('apply','start','stop','restart')`,
		`CREATE TABLE IF NOT EXISTS configs (
			node_id TEXT NOT NULL,
			revision INTEGER NOT NULL CHECK (revision > 0),
			created_at INTEGER NOT NULL,
			ciphertext BLOB NOT NULL,
			PRIMARY KEY (node_id, revision)
		)`,
		`CREATE TABLE IF NOT EXISTS managed (
			node_id TEXT PRIMARY KEY,
			applied INTEGER,
			last_seen INTEGER,
			state TEXT NOT NULL DEFAULT 'unknown',
			version TEXT NOT NULL DEFAULT '',
			fingerprint TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS systems (
			node_id TEXT PRIMARY KEY,
			sample TEXT NOT NULL,
			diff TEXT NOT NULL,
			first_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS interface_minute (
			node_id TEXT NOT NULL,
			bucket INTEGER NOT NULL,
			device TEXT NOT NULL,
			rx INTEGER NOT NULL CHECK (rx >= 0),
			tx INTEGER NOT NULL CHECK (tx >= 0),
			partial INTEGER NOT NULL CHECK (partial IN (0,1)),
			PRIMARY KEY (node_id, bucket, device)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO managed(node_id,state,version,fingerprint) VALUES(?,'unknown','','')`,
		s.node.String()); err != nil {
		return err
	}
	return tx.Commit()
}

// Standalone has no per-node access policies yet, so the supervision loop
// always receives the empty policy. It keeps access.json in sync with the
// central behaviour of always carrying a policy object.
func localControlPolicy() meter.Policy {
	return meter.Policy{Users: map[string]meter.UserLimit{}, Allowed: map[string]bool{}, Blocked: map[string]bool{}}
}

// Same loop contract as the central endpoint: a supervisor report in, the
// next queued job out. Repeated confirmations are ignored, unconfirmed
// operations expire, and rollback outcomes are stored verbatim.
func (s *localServer) localControl(w http.ResponseWriter, r *http.Request) {
	var report supervisor.Report
	if !decode(w, r, &report) {
		return
	}
	if !report.Valid() {
		fail(w, 400, "状态报告无效")
		return
	}
	id := s.node
	node := id.String()
	ctx := r.Context()
	var job supervisor.Job
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		now := time.Now().Unix()
		res, err := tx.ExecContext(ctx, `UPDATE managed SET last_seen=?,state=?,version=?,
		 applied=CASE WHEN fingerprint<>? THEN NULL ELSE applied END,fingerprint=? WHERE node_id=?`,
			now, report.State, report.Version, report.Fingerprint, report.Fingerprint, node)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errToken
		}
		if report.ID != 0 {
			res, err := tx.ExecContext(ctx, `UPDATE operations SET outcome=? WHERE node_id=? AND id=? AND outcome='queued'`,
				report.Result, node, report.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 1 && report.Result == "confirmed" {
				var revision *int64
				if err := tx.QueryRowContext(ctx, `SELECT revision FROM operations WHERE node_id=? AND id=?`, node, report.ID).Scan(&revision); err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if revision != nil {
					if _, err := tx.ExecContext(ctx, `UPDATE managed SET applied=? WHERE node_id=?`, *revision, node); err != nil {
						return err
					}
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE operations SET outcome='expired' WHERE node_id=? AND outcome='queued' AND expires_at<=?`, node, now); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id,action,COALESCE(revision,0),COALESCE(expires_at,0) FROM operations
		 WHERE node_id=? AND outcome='queued' ORDER BY id LIMIT 1`, node).Scan(&job.ID, &job.Action, &job.Revision, &job.Deadline)
		if errors.Is(err, sql.ErrNoRows) {
			return tx.Commit()
		}
		if err != nil {
			return err
		}
		return tx.Commit()
	}()
	switch {
	case errors.Is(err, errToken):
		fail(w, 401, "托管令牌无效")
	case err != nil:
		fail(w, 503, "托管同步失败")
	default:
		policy := localControlPolicy()
		job.Policy = &policy
		if job.Action == "apply" {
			if s.vault == nil {
				fail(w, 503, "配置密钥未启用")
				return
			}
			doc, err := s.loadLocalConfig(ctx, id, job.Revision)
			if err != nil {
				fail(w, 503, "配置不可用")
				return
			}
			job.Text = doc.Text
		}
		reply(w, 200, job)
	}
}

func (s *localServer) localManager(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok || id != s.node {
		fail(w, 404, "找不到节点托管状态")
		return
	}
	node := id.String()
	ctx := r.Context()
	if r.Method == "GET" {
		var applied, lastSeen sql.NullInt64
		var state, version string
		var pending, result, action sql.NullString
		now := time.Now().Unix()
		err := s.db.QueryRowContext(ctx, `SELECT m.applied,m.last_seen,COALESCE(m.state,'unknown'),COALESCE(m.version,''),
	 CASE WHEN o.outcome='queued' AND o.expires_at>? THEN o.action END,
	 CASE WHEN o.outcome='queued' AND o.expires_at<=? THEN 'expired' ELSE o.outcome END,o.action FROM managed m
	 LEFT JOIN operations o ON o.id=(SELECT id FROM operations WHERE node_id=m.node_id
	 AND action IN ('apply','start','stop','restart') ORDER BY id DESC LIMIT 1) WHERE m.node_id=?`,
			now, now, node).Scan(&applied, &lastSeen, &state, &version, &pending, &result, &action)
		if err != nil {
			fail(w, 404, "找不到节点托管状态")
			return
		}
		m := managed{Enrolled: true, State: state, Version: version}
		if applied.Valid {
			v := applied.Int64
			m.Revision = &v
		}
		if lastSeen.Valid {
			t := time.Unix(lastSeen.Int64, 0).UTC()
			m.Seen = &t
		}
		if action.Valid {
			a := action.String
			m.Action = &a
		}
		if pending.Valid {
			p := pending.String
			m.Pending = &p
		}
		if result.Valid {
			q := result.String
			m.Result = &q
		}
		if m.Seen == nil || time.Since(*m.Seen) > 15*time.Second {
			m.State = "offline"
		}
		reply(w, 200, m)
		return
	}
	var req struct {
		Action   string `json:"action"`
		Revision *int64 `json:"revision"`
		Confirm  bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 400, "需确认操作影响")
		return
	}
	switch req.Action {
	case "apply":
		if req.Revision == nil || *req.Revision < 1 || s.vault == nil {
			fail(w, 400, "需要可解密的配置版本")
			return
		}
		if _, err := s.loadLocalConfig(ctx, id, *req.Revision); err != nil {
			fail(w, 400, "配置版本无效")
			return
		}
	case "control_key":
		// The supervisor runs in this process; there is nothing to enroll.
		fail(w, 400, "独立单机无需托管令牌，不支持该操作")
		return
	case "start", "stop", "restart":
		req.Revision = nil
	default:
		fail(w, 400, "未知操作")
		return
	}
	var op int64
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		now := time.Now().Unix()
		if _, err := tx.ExecContext(ctx, `UPDATE operations SET outcome='expired' WHERE node_id=? AND outcome='queued' AND expires_at<=?`, node, now); err != nil {
			return err
		}
		// one_core_command keeps a single queued core command per node, so an
		// existing unconfirmed operation surfaces as ErrNoRows here.
		if err := tx.QueryRowContext(ctx, `INSERT INTO operations(node_id,action,revision,outcome,at,expires_at)
		 SELECT ?,?,?, 'queued', ?, ? FROM managed WHERE node_id=? AND last_seen>?
		 ON CONFLICT DO NOTHING RETURNING id`, node, req.Action, req.Revision, now, now+60, node, now-15).Scan(&op); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 409, "节点不可用、托管未连接或已有操作正在执行")
		return
	}
	if err != nil {
		fail(w, 503, "无法提交托管操作")
		return
	}
	reply(w, 202, map[string]any{"operation_id": op, "outcome": "queued"})
}
