//go:build standalone

package central

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"xraynexus/internal/hoststats"
	"xraynexus/internal/supervisor"
	"xraynexus/internal/xconfig"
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
	const operationsDDL = `CREATE TABLE IF NOT EXISTS operations (
			id INTEGER PRIMARY KEY,
			node_id TEXT NOT NULL,
			action TEXT NOT NULL CHECK (action IN ('create','rotate','revoke','plan','disconnect','config','apply','start','stop','restart','control_key','policy','reset_usage','subscribe','rotate_subscription','revoke_subscription','role','identity','host','user','user_sync','dynamic_subscribe','rotate_dynamic_subscription','revoke_dynamic_subscription','sub_template','inbound_meta')),
			at INTEGER NOT NULL,
			epoch TEXT,
			flow_id INTEGER,
			expires_at INTEGER,
			outcome TEXT,
			revision INTEGER
		)`
	var definition string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT sql FROM sqlite_master WHERE type='table' AND name='operations'),'')`).Scan(&definition); err != nil {
		return err
	}
	// SQLite cannot alter CHECK constraints in place. Drop the old indexes
	// with the renamed table before recreating them on the replacement.
	upgrade := definition != "" && !strings.Contains(definition, "'inbound_meta'")
	if upgrade {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE operations RENAME TO operations_old"); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, operationsDDL); err != nil {
		return err
	}
	if upgrade {
		if _, err := tx.ExecContext(ctx, `INSERT INTO operations(id,node_id,action,at,epoch,flow_id,expires_at,outcome,revision)
			SELECT id,node_id,action,at,epoch,flow_id,expires_at,outcome,revision FROM operations_old`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DROP TABLE operations_old"); err != nil {
			return err
		}
	}
	for _, ddl := range []string{
		`CREATE INDEX IF NOT EXISTS operations_node ON operations(node_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS one_core_command ON operations(node_id)
		 WHERE outcome='queued' AND action IN ('apply','start','stop','restart')`,
		`CREATE TABLE IF NOT EXISTS inbound_export_meta (
			node_id TEXT NOT NULL,
			inbound_tag TEXT NOT NULL,
			meta TEXT NOT NULL DEFAULT '{}',
			updated_at INTEGER NOT NULL,
			PRIMARY KEY (node_id, inbound_tag)
		)`,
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
		`CREATE TABLE IF NOT EXISTS node_clients (
			node_id TEXT NOT NULL,
			inbound_tag TEXT NOT NULL,
			client_index INTEGER NOT NULL CHECK(client_index>=0),
			protocol TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			user_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY(node_id,inbound_tag,client_index)
		)`,
		`CREATE INDEX IF NOT EXISTS node_client_user ON node_clients(node_id,user_id)`,
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			email TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
			quota INTEGER NOT NULL DEFAULT 0 CHECK(quota>=0),
			baseline INTEGER NOT NULL DEFAULT 0 CHECK(baseline>=0),
			baseline_up INTEGER NOT NULL DEFAULT 0 CHECK(baseline_up>=0),
			baseline_down INTEGER NOT NULL DEFAULT 0 CHECK(baseline_down>=0),
			expiry INTEGER NOT NULL DEFAULT 0 CHECK(expiry>=0),
			reset_days INTEGER NOT NULL DEFAULT 0 CHECK(reset_days BETWEEN 0 AND 365),
			last_reset_at INTEGER,
			max_ips INTEGER NOT NULL DEFAULT 0 CHECK(max_ips>=0),
			max_connections INTEGER NOT NULL DEFAULT 0 CHECK(max_connections>=0),
			secret_ciphertext BLOB NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_bindings (
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			node_id TEXT NOT NULL,
			inbound_tag TEXT NOT NULL,
			protocol TEXT NOT NULL DEFAULT '',
			pseudonym TEXT NOT NULL DEFAULT '',
			synced_revision INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(user_id,node_id,inbound_tag)
		)`,
		`CREATE INDEX IF NOT EXISTS user_binding_subject ON user_bindings(node_id,pseudonym)`,
		`CREATE TABLE IF NOT EXISTS sub_templates (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			target TEXT NOT NULL CHECK(target IN ('clash','singbox','xray')),
			content TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS dynamic_subscriptions (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
			targets TEXT NOT NULL DEFAULT '[]',
			options TEXT NOT NULL DEFAULT '{}',
			expires_at INTEGER,
			token_sha BLOB UNIQUE CHECK(length(token_sha)=32),
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS dynamic_subscription_user ON dynamic_subscriptions(user_id)`,
		`CREATE TABLE IF NOT EXISTS access (
			node_id TEXT NOT NULL,
			kind TEXT NOT NULL CHECK(kind IN ('ip','user')),
			subject TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			tags TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT 'normal' CHECK(mode IN ('normal','allow','block')),
			quota INTEGER NOT NULL DEFAULT 0 CHECK(quota>=0),
			baseline INTEGER NOT NULL DEFAULT 0 CHECK(baseline>=0),
			baseline_up INTEGER NOT NULL DEFAULT 0 CHECK(baseline_up>=0),
			baseline_down INTEGER NOT NULL DEFAULT 0 CHECK(baseline_down>=0),
			expiry INTEGER NOT NULL DEFAULT 0 CHECK(expiry>=0),
			max_ips INTEGER NOT NULL DEFAULT 0 CHECK(max_ips>=0),
			max_connections INTEGER NOT NULL DEFAULT 0 CHECK(max_connections>=0),
			reset_days INTEGER NOT NULL DEFAULT 0 CHECK(reset_days BETWEEN 0 AND 365),
			last_reset_at INTEGER,
			PRIMARY KEY(node_id,kind,subject)
		)`,
		`CREATE TABLE IF NOT EXISTS identities (
			node_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			alias TEXT NOT NULL,
			PRIMARY KEY(node_id,user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS subscriptions (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			revision INTEGER NOT NULL,
			name TEXT NOT NULL,
			selections TEXT NOT NULL,
			host TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			token_sha BLOB UNIQUE CHECK(length(token_sha)=32)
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

// Same loop contract as the central endpoint: a supervisor report in, the
// next queued job out. Repeated confirmations are ignored, unconfirmed
// operations expire, and rollback outcomes are stored verbatim.
func (s *localServer) localControl(w http.ResponseWriter, r *http.Request) {
	var report supervisor.Report
	if !decodeLimit(w, r, &report, 8<<20) {
		return
	}
	cached := r.Header.Get("X-Nexus-Directory") == "cached"
	if !report.Valid() || !validClientDirectory(report.Clients) {
		fail(w, 400, "状态报告无效")
		return
	}
	id := s.node
	node := id.String()
	ctx := r.Context()
	var job supervisor.Job
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().Unix()
		if err := fillLocalPublicHost(ctx, tx, hoststats.ParsePublicIP(r.Header.Get(hoststats.PublicIPHeader))); err != nil {
			return err
		}
		var prevFingerprint string
		if err := tx.QueryRowContext(ctx, "SELECT fingerprint FROM managed WHERE node_id=?", node).Scan(&prevFingerprint); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE managed SET last_seen=?,state=?,version=?,
		 applied=CASE WHEN fingerprint<>? THEN NULL ELSE applied END,fingerprint=? WHERE node_id=?`,
			now, report.State, report.Version, report.Fingerprint, report.Fingerprint, node)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errToken
		}
		if cached && (report.Fingerprint == "" || report.Fingerprint != prevFingerprint || len(report.Clients) != 0) {
			return errConflict
		}
		if len(report.Clients) > 0 || report.Fingerprint != "" && report.Fingerprint != prevFingerprint {
			if _, err := tx.ExecContext(ctx, "DELETE FROM node_clients WHERE node_id=?", node); err != nil {
				return err
			}
			if len(report.Clients) > 0 {
				stmt, err := tx.PrepareContext(ctx, `INSERT INTO node_clients(node_id,inbound_tag,client_index,protocol,label,user_id,updated_at) VALUES(?,?,?,?,?,?,?)`)
				if err != nil {
					return err
				}
				defer stmt.Close()
				for _, c := range report.Clients {
					if _, err = stmt.ExecContext(ctx, node, c.InboundTag, c.ClientIndex, c.Protocol, c.Label, c.UserID, now); err != nil {
						return err
					}
				}
			}
		}
		if report.ID != 0 {
			var rev *int64
			err := tx.QueryRowContext(ctx, `UPDATE operations SET outcome=? WHERE node_id=? AND id=? AND outcome='queued' RETURNING revision`, report.Result, node, report.ID).Scan(&rev)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if err == nil && rev != nil && report.Result == "confirmed" {
				if _, err = tx.ExecContext(ctx, `UPDATE subscriptions SET token_sha=NULL WHERE node_id=? AND revision<>?`, node, *rev); err != nil {
					return err
				}
				if _, err = tx.ExecContext(ctx, `UPDATE managed SET applied=? WHERE node_id=?`, *rev, node); err != nil {
					return err
				}
			}
		}
		if len(report.Clients) > 0 || cached {
			if err = s.reconcileLocalBindings(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE operations SET outcome='expired' WHERE node_id=? AND outcome='queued' AND expires_at<=?`, node, now); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id,action,COALESCE(revision,0),COALESCE(expires_at,0) FROM operations
		 WHERE node_id=? AND outcome='queued' ORDER BY id LIMIT 1`, node).Scan(&job.ID, &job.Action, &job.Revision, &job.Deadline)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if errors.Is(err, errConflict) {
		fail(w, 409, "请重新同步客户端目录")
		return
	}
	switch {
	case errors.Is(err, errToken):
		fail(w, 401, "托管令牌无效")
	case err != nil:
		fail(w, 503, "托管同步失败")
	default:
		policy, err := s.localCompiledPolicy(ctx)
		if err != nil {
			fail(w, 503, "无法读取策略")
			return
		}
		w.Header().Set("X-Nexus-Directory", "stored")
		if r.Header.Get("X-Nexus-Policy") != policy.Hash() {
			job.Policy = &policy
		} else if job.ID == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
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
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		var err error
		op, err = s.queueLocalCommand(ctx, tx, req.Action, req.Revision)
		return err
	})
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

func (s *localServer) localTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *localServer) localAudit(ctx context.Context, tx *sql.Tx, action string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO operations(node_id,action,at) VALUES(?,?,unixepoch())`, s.node, action)
	return err
}

func (s *localServer) queueLocalCommand(ctx context.Context, tx *sql.Tx, action string, rev *int64) (int64, error) {
	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `UPDATE operations SET outcome='expired' WHERE node_id=? AND outcome='queued' AND expires_at<=?`, s.node, now); err != nil {
		return 0, err
	}
	var op int64
	err := tx.QueryRowContext(ctx, `INSERT INTO operations(node_id,action,revision,outcome,at,expires_at)
	 SELECT node_id,?,?,'queued',?,? FROM managed WHERE node_id=? AND last_seen>?
	 ON CONFLICT DO NOTHING RETURNING id`, action, rev, now, now+60, s.node, now-15).Scan(&op)
	return op, err
}

// Match a label only when it denotes a single pseudonym on this inbound.
// Unlabelled matches are computed in memory against the fingerprinted config.
func (s *localServer) reconcileLocalBindings(ctx context.Context, tx *sql.Tx) error {
	exact, err := s.localUnlabelledMatches(ctx, tx)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(exact)
	if err != nil {
		return err
	}
	const matched = `WITH clients AS (
	 SELECT inbound_tag,label,min(user_id) subject,min(protocol) protocol FROM node_clients
	 WHERE node_id=?1 AND label<>'' GROUP BY inbound_tag,label HAVING min(user_id)=max(user_id)
	), matched AS (
	 SELECT b.user_id,b.inbound_tag,c.subject,c.protocol,u.name FROM user_bindings b
	 JOIN users u ON b.user_id=u.id JOIN clients c ON b.inbound_tag=c.inbound_tag
	 WHERE b.node_id=?1 AND c.label=coalesce(nullif(u.email,''),u.name)
	 UNION ALL
	 SELECT u.id,j.value->>'inbound_tag',j.value->>'subject',j.value->>'protocol',u.name
	 FROM json_each(?2) j JOIN users u ON u.id=(j.value->>'user_id')
	) `
	if _, err = tx.ExecContext(ctx, matched+`UPDATE user_bindings AS b SET pseudonym=m.subject,protocol=m.protocol FROM matched m
	 WHERE b.node_id=?1 AND b.user_id=m.user_id AND b.inbound_tag=m.inbound_tag
	 AND (b.pseudonym,b.protocol)<>(m.subject,m.protocol)`, s.node, string(raw)); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, matched+`INSERT INTO identities(node_id,user_id,alias)
	 SELECT ?1,subject,min(name) FROM matched GROUP BY subject
	 ON CONFLICT(node_id,user_id) DO UPDATE SET alias=excluded.alias WHERE identities.alias<>excluded.alias`, s.node, string(raw))
	return err
}

// A client index is meaningful only for the exact configuration reported
// by the supervisor. Resolve missing display labels locally so plaintext
// credentials never enter a database query or the client directory.
func (s *localServer) localUnlabelledMatches(ctx context.Context, tx *sql.Tx) ([]bindingMatch, error) {
	node := s.node
	matches := []bindingMatch{}
	if s.vault == nil {
		return matches, nil
	}
	type pending struct {
		UserID uuid.UUID
		Tag    string
		Sealed []byte
	}
	rows, err := tx.QueryContext(ctx, `SELECT b.user_id,b.inbound_tag,u.secret_ciphertext FROM user_bindings b
 JOIN users u ON u.id=b.user_id WHERE b.node_id=?1
 AND EXISTS(SELECT 1 FROM node_clients c WHERE c.node_id=?1 AND c.inbound_tag=b.inbound_tag AND c.label='')
 AND NOT EXISTS(SELECT 1 FROM node_clients c WHERE c.node_id=?1 AND c.inbound_tag=b.inbound_tag
  AND (c.label=coalesce(nullif(u.email,''),u.name) OR c.user_id=b.pseudonym))`, node)
	if err != nil {
		return nil, err
	}
	users, err := localCollect(rows, func(row *sql.Rows) (pending, error) {
		var p pending
		err := row.Scan(&p.UserID, &p.Tag, &p.Sealed)
		return p, err
	})
	if err != nil || len(users) == 0 {
		return matches, err
	}
	var revision int64
	var fingerprint string
	var sealed []byte
	var clients []supervisor.ClientBinding
	err = tx.QueryRowContext(ctx, `SELECT m.applied,m.fingerprint,c.ciphertext,
 (SELECT json_group_array(json_object('inbound_tag',inbound_tag,'client_index',client_index,'protocol',protocol,'user_id',user_id))
 FROM node_clients WHERE node_id=?1 AND label='')
 FROM managed m JOIN configs c ON c.node_id=m.node_id AND c.revision=m.applied
 WHERE m.node_id=?1`, node).Scan(&revision, &fingerprint, &sealed, localJSON(&clients))
	if errors.Is(err, sql.ErrNoRows) {
		return matches, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := s.vault.Open(nil, nil, sealed, associated(node, revision))
	if err != nil {
		return matches, nil
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != fingerprint {
		return matches, nil
	}
	doc, err := xconfig.Parse(string(raw))
	if err != nil {
		return matches, nil
	}
	inbounds := map[string]configInbound{}
	for _, in := range configInbounds(doc.JSON) {
		inbounds[in.Tag] = in
	}
	type key struct{ tag, credential string }
	byKey := map[key]supervisor.ClientBinding{}
	for _, client := range clients {
		in := inbounds[client.InboundTag]
		if in.Protocol != client.Protocol || in.Settings == nil || client.ClientIndex >= len(in.Settings.Clients) {
			continue
		}
		var c configClient
		if json.Unmarshal(in.Settings.Clients[client.ClientIndex], &c) != nil {
			continue
		}
		k := key{in.Tag, c.Password}
		if in.Protocol == "vmess" || in.Protocol == "vless" {
			k.credential = strings.ToLower(c.ID)
		}
		if k.credential == "" {
			continue
		}
		if _, exists := byKey[k]; exists {
			client.UserID = ""
		}
		byKey[k] = client
	}
	for _, u := range users {
		secret, err := s.openUser(u.UserID, u.Sealed)
		if err != nil {
			continue
		}
		credential := secret.Password
		if proto := inbounds[u.Tag].Protocol; proto == "vmess" || proto == "vless" {
			credential = strings.ToLower(secret.UUID)
		}
		if c := byKey[key{u.Tag, credential}]; c.UserID != "" {
			matches = append(matches, bindingMatch{u.UserID, u.Tag, c.UserID, c.Protocol})
		}
	}
	return matches, nil
}
