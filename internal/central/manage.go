package central

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"xraynexus/internal/supervisor"
	"xraynexus/internal/xconfig"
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
 ORDER BY id DESC LIMIT 1) o ON true WHERE n.id=$1 AND n.deleted_at IS NULL`, id).Scan(&m.Enrolled, &m.State, &m.Version, &m.Revision, &m.Seen, &m.Pending, &m.Result, &m.Action)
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
		var err error
		op, err = queueCoreCommand(ctx, tx, id, req.Action, req.Revision)
		return err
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
	// A full directory can contain 4096 clients. Authenticate before
	// accepting a large body and recheck the token under the node lock.
	key := sha256.Sum256([]byte(token))
	if r.ContentLength > 8192 || r.ContentLength < 0 {
		var known bool
		if err := s.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM control.managed WHERE token_sha=$1)", key[:]).Scan(&known); err != nil {
			fail(w, 503, "托管同步失败")
			return
		}
		if !known {
			fail(w, 401, "托管令牌无效")
			return
		}
	}
	if !decodeLimit(w, r, &report, 8<<20) {
		return
	}
	cached := r.Header.Get("X-Nexus-Directory") == "cached"
	if !report.Valid() || !validClientDirectory(report.Clients) {
		fail(w, 400, "状态报告无效")
		return
	}
	var id uuid.UUID
	var job supervisor.Job
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Use the same lock order as manager and node revocation.
		if err := tx.QueryRow(ctx, `SELECT n.id FROM control.nodes n JOIN control.managed m ON n.id=m.node_id
 WHERE n.token_sha IS NOT NULL AND m.token_sha=$1 FOR UPDATE OF n`, key[:]).Scan(&id); err != nil {
			return err
		}
		var fingerprint string
		if err := tx.QueryRow(ctx, "SELECT fingerprint FROM control.managed WHERE node_id=$1 AND token_sha=$2", id, key[:]).Scan(&fingerprint); err != nil {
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
		if err := fillPublicHost(ctx, tx, id, requestPublicIP(r)); err != nil {
			return err
		}
		if cached && (report.Fingerprint == "" || report.Fingerprint != fingerprint || len(report.Clients) != 0) {
			return errConflict
		}
		if len(report.Clients) > 0 || report.Fingerprint != "" && report.Fingerprint != fingerprint {
			if _, err = tx.Exec(ctx, "DELETE FROM control.node_clients WHERE node_id=$1", id); err != nil {
				return err
			}
			if len(report.Clients) > 0 {
				_, err = tx.Exec(ctx, `INSERT INTO control.node_clients(node_id,inbound_tag,client_index,protocol,label,user_id)
     SELECT $1,inbound_tag,client_index,protocol,coalesce(label,''),user_id FROM jsonb_to_recordset($2::jsonb)
     AS c(inbound_tag text,client_index integer,protocol text,label text,user_id text)`, id, report.Clients)
				if err != nil {
					return err
				}
			}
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
		if len(report.Clients) > 0 || cached {
			if err = s.reconcileBindings(ctx, tx, id); err != nil {
				return err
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
	if errors.Is(err, errConflict) {
		fail(w, 409, "请重新同步客户端目录")
		return
	}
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
		doc, err := s.loadConfig(ctx, id, job.Revision)
		if err != nil {
			fail(w, 503, "配置不可用")
			return
		}
		job.Text = doc.Text
	}
	reply(w, 200, job)
}

func validClientDirectory(clients []supervisor.ClientBinding) bool {
	type key struct {
		tag   string
		index int
	}
	seen := make(map[key]bool, len(clients))
	for _, c := range clients {
		k := key{c.InboundTag, c.ClientIndex}
		if seen[k] || c.ClientIndex > math.MaxInt32 {
			return false
		}
		seen[k] = true
	}
	return true
}

// Node lock held. Never guess between different pseudonyms for the same
// label. A user can have the same pseudonym on several inbounds.
func (s *Server) reconcileBindings(ctx context.Context, tx pgx.Tx, node uuid.UUID) error {
	exact, err := s.unlabelledMatches(ctx, tx, node)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH clients AS (
  SELECT inbound_tag,label,min(user_id) subject,min(protocol) protocol FROM control.node_clients
  WHERE node_id=$1 AND label<>'' GROUP BY inbound_tag,label HAVING min(user_id)=max(user_id)
 ),
 matched AS (
  SELECT b.user_id,b.inbound_tag,c.subject,c.protocol,u.name FROM control.user_bindings b
  JOIN control.users u ON b.user_id=u.id CROSS JOIN clients c WHERE b.node_id=$1
   AND b.inbound_tag=c.inbound_tag AND c.label=coalesce(nullif(u.email,''),u.name)
  UNION ALL
  SELECT m.user_id,m.inbound_tag,m.subject,m.protocol,u.name
  FROM jsonb_to_recordset($2::jsonb) m(user_id uuid,inbound_tag text,subject text,protocol text)
  JOIN control.users u ON m.user_id=u.id
 ), linked AS (
  UPDATE control.user_bindings b SET pseudonym=m.subject,protocol=m.protocol FROM matched m
  WHERE b.node_id=$1 AND b.user_id=m.user_id AND b.inbound_tag=m.inbound_tag
   AND (b.pseudonym,b.protocol) IS DISTINCT FROM (m.subject,m.protocol)
 )
 INSERT INTO control.identities(node_id,user_id,alias)
 SELECT $1,subject,min(name) FROM matched GROUP BY subject
 ON CONFLICT(node_id,user_id) DO UPDATE SET alias=excluded.alias WHERE control.identities.alias<>excluded.alias`, node, exact)
	return err
}

func queueCoreCommand(ctx context.Context, tx pgx.Tx, id uuid.UUID, action string, rev *int64) (int64, error) {
	var op int64
	if _, err := tx.Exec(ctx, `UPDATE control.operations SET outcome='expired' WHERE node_id=$1 AND outcome='queued' AND expires_at<=now()`, id); err != nil {
		return 0, err
	}
	err := tx.QueryRow(ctx, `INSERT INTO control.operations(node_id,action,revision,outcome,expires_at)
 SELECT node_id,$2,$3,'queued',clock_timestamp()+interval '60 seconds' FROM control.managed
 WHERE node_id=$1 AND token_sha IS NOT NULL AND last_seen>now()-interval '15 seconds'
 ON CONFLICT DO NOTHING RETURNING id`, id, action, rev).Scan(&op)
	return op, err
}

type bindingMatch struct {
	UserID     uuid.UUID `json:"user_id"`
	InboundTag string    `json:"inbound_tag"`
	Subject    string    `json:"subject"`
	Protocol   string    `json:"protocol"`
}

// A client index is meaningful only for the exact configuration reported
// by the supervisor. Resolve missing display labels locally so plaintext
// credentials never enter a database query or the client directory.
func (s *Server) unlabelledMatches(ctx context.Context, tx pgx.Tx, node uuid.UUID) ([]bindingMatch, error) {
	matches := []bindingMatch{}
	if s.vault == nil {
		return matches, nil
	}
	type pending struct {
		UserID uuid.UUID
		Tag    string
		Sealed []byte
	}
	rows, err := tx.Query(ctx, `SELECT b.user_id,b.inbound_tag,u.secret_ciphertext FROM control.user_bindings b
 JOIN control.users u ON u.id=b.user_id WHERE b.node_id=$1
 AND EXISTS(SELECT 1 FROM control.node_clients c WHERE c.node_id=$1 AND c.inbound_tag=b.inbound_tag AND c.label='')
 AND NOT EXISTS(SELECT 1 FROM control.node_clients c WHERE c.node_id=$1 AND c.inbound_tag=b.inbound_tag
  AND (c.label=coalesce(nullif(u.email,''),u.name) OR c.user_id=b.pseudonym))`, node)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pending])
	if err != nil || len(users) == 0 {
		return matches, err
	}
	var revision int64
	var fingerprint string
	var sealed []byte
	var clients []supervisor.ClientBinding
	err = tx.QueryRow(ctx, `SELECT m.applied,m.fingerprint,c.ciphertext,
 (SELECT jsonb_agg(jsonb_build_object('inbound_tag',inbound_tag,'client_index',client_index,'protocol',protocol,'user_id',user_id))
 FROM control.node_clients WHERE node_id=$1 AND label='')
 FROM control.managed m JOIN control.configs c ON c.node_id=m.node_id AND c.revision=m.applied
 WHERE m.node_id=$1`, node).Scan(&revision, &fingerprint, &sealed, &clients)
	if errors.Is(err, pgx.ErrNoRows) {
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
