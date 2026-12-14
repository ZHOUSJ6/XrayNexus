package central

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"xraynexus/internal/supervisor"
)

type managed struct {
	Enrolled bool       `json:"enrolled"`
	State    string     `json:"state"`
	Version  string     `json:"version"`
	Revision *int64     `json:"applied"`
	Seen     *time.Time `json:"last_seen"`
	Pending  *string    `json:"pending"`
	Result   *string    `json:"result"`
	Action   *string    `json:"action"`
}

func (s *Server) manager(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if r.Method == "GET" {
		var m managed
		err := s.db.QueryRow(ctx, `SELECT m.token_sha IS NOT NULL,coalesce(m.state,'unknown'),coalesce(m.version,''),m.applied,m.last_seen,
 CASE WHEN o.outcome='queued' AND o.expires_at>now() THEN o.action END,
 CASE WHEN o.outcome='queued' AND o.expires_at<=now() THEN 'expired' ELSE o.outcome END,o.action FROM control.nodes n
 LEFT JOIN control.managed m ON n.id=m.node_id LEFT JOIN LATERAL (
 SELECT action,outcome,expires_at FROM control.operations WHERE node_id=n.id AND action IN ('apply','start','stop','restart')
 ORDER BY id DESC LIMIT 1) o ON true WHERE n.id=$1`, id).Scan(&m.Enrolled, &m.State, &m.Version, &m.Revision, &m.Seen, &m.Pending, &m.Result, &m.Action)
		if err != nil {
			fail(w, 404, "找不到节点托管状态")
			return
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
		if _, err := s.loadConfig(ctx, id, *req.Revision); err != nil {
			fail(w, 400, "配置版本无效")
			return
		}
	case "control_key", "start", "stop", "restart":
		req.Revision = nil
	default:
		fail(w, 400, "未知操作")
		return
	}
	token := ""
	var op int64
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var allowed bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL FROM control.nodes WHERE id=$1 FOR UPDATE", id).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return errToken
		}
		if req.Action == "control_key" {
			token = "nc_" + randomKey()
			key := sha256.Sum256([]byte(token))
			_, err := tx.Exec(ctx, `INSERT INTO control.managed(node_id,token_sha) VALUES ($1,$2)
 ON CONFLICT(node_id) DO UPDATE SET token_sha=EXCLUDED.token_sha,last_seen=NULL,state='unknown',applied=NULL,version='',fingerprint=''`, id, key[:])
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE control.operations SET outcome='interrupted' WHERE node_id=$1 AND outcome='queued'`, id); err != nil {
				return err
			}
			return tx.QueryRow(ctx, "INSERT INTO control.operations(node_id,action) VALUES ($1,'control_key') RETURNING id", id).Scan(&op)
		}
		if _, err := tx.Exec(ctx, `UPDATE control.operations SET outcome='expired' WHERE node_id=$1 AND outcome='queued' AND expires_at<=now()`, id); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO control.operations(node_id,action,revision,outcome,expires_at)
 SELECT node_id,$2,$3,'queued',clock_timestamp()+interval '60 seconds' FROM control.managed
 WHERE node_id=$1 AND token_sha IS NOT NULL AND last_seen>now()-interval '15 seconds'
 ON CONFLICT DO NOTHING RETURNING id`, id, req.Action, req.Revision).Scan(&op)
	})
	if errors.Is(err, errToken) || errors.Is(err, pgx.ErrNoRows) {
		fail(w, 409, "节点不可用、托管未连接或已有操作正在执行")
		return
	}
	if err != nil {
		fail(w, 503, "无法提交托管操作")
		return
	}
	if token != "" {
		reply(w, 200, map[string]any{"token": token})
		return
	}
	reply(w, 202, map[string]any{"operation_id": op, "outcome": "queued"})
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 46 || !strings.HasPrefix(token, "nc_") {
		fail(w, 401, "托管令牌无效")
		return
	}
	var report supervisor.Report
	if !decode(w, r, &report) {
		return
	}
	if !report.Valid() {
		fail(w, 400, "状态报告无效")
		return
	}
	key := sha256.Sum256([]byte(token))
	var id uuid.UUID
	var job supervisor.Job
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Use the same lock order as manager and node revocation.
		if err := tx.QueryRow(ctx, `SELECT n.id FROM control.nodes n JOIN control.managed m ON n.id=m.node_id
 WHERE n.token_sha IS NOT NULL AND m.token_sha=$1 FOR UPDATE OF n`, key[:]).Scan(&id); err != nil {
			return err
		}
		res, err := tx.Exec(ctx, `UPDATE control.managed SET last_seen=clock_timestamp(),state=$2,version=$3,
 applied=CASE WHEN fingerprint<>$4 THEN NULL ELSE applied END,fingerprint=$4 WHERE node_id=$1 AND token_sha=$5`, id, report.State, report.Version, report.Fingerprint, key[:])
		if err != nil {
			return err
		}
		if res.RowsAffected() != 1 {
			return errToken
		}
		if report.ID != 0 {
			var rev *int64
			err := tx.QueryRow(ctx, `UPDATE control.operations SET outcome=$3 WHERE node_id=$1 AND id=$2 AND outcome='queued'
 RETURNING revision`, id, report.ID, report.Result).Scan(&rev)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && rev != nil && report.Result == "confirmed" {
				if _, err = tx.Exec(ctx, "UPDATE control.subscriptions SET token_sha=NULL WHERE node_id=$1 AND revision<>$2", id, *rev); err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, `UPDATE control.managed SET applied=$2 WHERE node_id=$1`, id, *rev); err != nil {
					return err
				}
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE control.operations SET outcome='expired' WHERE node_id=$1 AND outcome='queued' AND expires_at<=now()`, id); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT id,action,coalesce(revision,0),floor(extract(epoch FROM expires_at))::bigint FROM control.operations
 WHERE node_id=$1 AND outcome='queued' LIMIT 1`, id).Scan(&job.ID, &job.Action, &job.Revision, &job.Deadline)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errToken) {
		fail(w, 401, "托管令牌无效")
		return
	}
	if err != nil {
		fail(w, 503, "托管同步失败")
		return
	}
	policy, err := s.compiled(ctx, id)
	if err != nil {
		fail(w, 503, "无法读取策略")
		return
	}
	job.Policy = &policy
	if job.Action == "apply" {
		if s.vault == nil {
			fail(w, 503, "配置密钥未启用")
			return
		}
		doc, err := s.loadConfig(ctx, id, job.Revision)
		if err != nil {
			fail(w, 503, "配置不可用")
			return
		}
		job.Text = doc.Text
	}
	reply(w, 200, job)
}
