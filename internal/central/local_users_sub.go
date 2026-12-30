//go:build standalone

package central

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
	"xraynexus/internal/share"
	"xraynexus/internal/xconfig"
)

// Always release the cursor before a subsequent query on the single connection.
func localCollect[T any](rows *sql.Rows, scan func(*sql.Rows) (T, error)) ([]T, error) {
	defer rows.Close()
	result := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}

type localJSONScanner struct{ dest any }

func localJSON(dest any) localJSONScanner { return localJSONScanner{dest} }
func (j localJSONScanner) Scan(src any) error {
	var data sql.NullString
	if err := data.Scan(src); err != nil {
		return err
	}
	return json.Unmarshal([]byte(data.String), j.dest)
}

func (s *localServer) localConfigNode(ctx context.Context) (configNode, error) {
	n := configNode{NodeID: s.node, Inbounds: []inboundOption{}}
	err := s.db.QueryRowContext(ctx, `SELECT t.name,t.public_host,m.applied,
 coalesce((SELECT max(revision) FROM configs WHERE node_id=m.node_id),0)
 FROM traffic_meta t JOIN managed m ON m.node_id=? WHERE t.singleton=1`, s.node).Scan(&n.NodeName, &n.PublicHost, &n.Applied, &n.Latest)
	return n, err
}

func (s *localServer) openUser(id uuid.UUID, sealed []byte) (userSecret, error) {
	var secret userSecret
	data, err := s.vault.Open(nil, nil, sealed, userAAD(id))
	if err == nil {
		err = json.Unmarshal(data, &secret)
	}
	return secret, err
}

func (s *localServer) listLocalUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.localTx(ctx, func(tx *sql.Tx) error { return advanceLocalPeriodicResets(ctx, tx) }); err != nil {
		fail(w, 503, "用户读取失败")
		return
	}
	rows, err := s.db.QueryContext(ctx, localUserTotals+`SELECT u.id,u.name,u.email,u.note,u.tags,u.enabled,u.quota,u.expiry,u.reset_days,u.last_reset_at,
 u.max_ips,u.max_connections,max(coalesce(t.used,0)-u.baseline,0),max(coalesce(t.up,0)-u.baseline_up,0),max(coalesce(t.down,0)-u.baseline_down,0),
 u.secret_ciphertext,u.created_at,
 coalesce((SELECT json_group_array(json_object('node_id',b.node_id,'node_name',n.name,'inbound_tag',b.inbound_tag,
 'protocol',b.protocol,'pseudonym',b.pseudonym,'synced_revision',b.synced_revision) ORDER BY n.name,b.inbound_tag)
 FROM user_bindings b JOIN traffic_meta n ON n.singleton=1 WHERE b.user_id=u.id),'[]'),
 (SELECT count(*) FROM dynamic_subscriptions WHERE user_id=u.id AND token_sha IS NOT NULL)
 FROM users u LEFT JOIN totals t ON t.user_id=u.id ORDER BY u.created_at DESC,u.id`)
	if err != nil {
		fail(w, 503, "用户读取失败")
		return
	}
	users, err := localCollect(rows, func(row *sql.Rows) (userView, error) {
		var u userView
		var created int64
		var reset *int64
		var sealed []byte
		err := row.Scan(&u.ID, &u.Name, &u.Email, &u.Note, &u.Tags, &u.Enabled, &u.Quota, &u.Expiry, &u.ResetDays, &reset, &u.MaxIPs, &u.MaxConnections, &u.Used, &u.Uplink, &u.Downlink, &sealed, &created, localJSON(&u.Bindings), &u.Subscriptions)
		u.Used = bidirectional(u.Used)
		u.Uplink = bidirectional(u.Uplink)
		u.Downlink = bidirectional(u.Downlink)
		u.Created = time.Unix(created, 0).UTC()
		u.LastReset = localSeconds(reset)
		if err != nil || s.vault == nil {
			return u, err
		}
		secret, err := s.openUser(u.ID, sealed)
		u.Flow, u.HasUUID, u.HasPassword = secret.Flow, secret.UUID != "", secret.Password != ""
		return u, err
	})
	if err != nil {
		fail(w, 503, "用户读取失败")
		return
	}
	n, err := s.localConfigNode(ctx)
	if err != nil {
		fail(w, 503, "节点读取失败")
		return
	}
	if s.vault != nil && n.Latest != 0 {
		doc, err := s.loadLocalConfig(ctx, n.NodeID, n.Latest)
		if err != nil {
			fail(w, 503, "节点配置读取失败")
			return
		}
		n.Inbounds = listInbounds(doc.JSON)
	}
	reply(w, 200, map[string]any{"users": users, "node_inbounds": []configNode{n}})
}

func (s *localServer) localUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.listLocalUsers(w, r)
		return
	}
	if s.vault == nil {
		fail(w, 503, "配置密钥未启用")
		return
	}
	req := userRequest{userFields: userFields{Enabled: true}}
	if !decodeLimit(w, r, &req, 256<<10) {
		return
	}
	if !req.valid() {
		fail(w, 400, "请检查用户信息、凭据、限制范围和绑定入站")
		return
	}
	ctx := r.Context()
	results := []syncResult{}
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		var err error
		results, err = s.changeUser(ctx, tx, &req)
		if err != nil {
			return err
		}
		return s.localAudit(ctx, tx, "user")
	})
	if localManagementError(w, err) {
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "sync_results": results})
}

func localManagementError(w http.ResponseWriter, err error) bool {
	var dbErr *sqlite.Error
	switch {
	case err == nil:
		return false
	case errors.Is(err, sql.ErrNoRows):
		fail(w, 404, "指定对象不存在或已撤销")
	case errors.Is(err, errConflict) || errors.As(err, &dbErr) && (dbErr.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || dbErr.Code() == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY || dbErr.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY):
		fail(w, 409, "名称重复或关联对象不可用")
	default:
		fail(w, 503, "操作失败，请检查数据库和配置密钥")
	}
	return true
}

func (s *localServer) changeUser(ctx context.Context, tx *sql.Tx, req *userRequest) ([]syncResult, error) {
	results := []syncResult{}
	var previous userSecret
	var oldLabel string
	var old []bindingTarget
	if req.Action == "create" {
		req.ID = uuid.New()
	} else {
		var sealed []byte
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(nullif(email,''),name),secret_ciphertext FROM users WHERE id=?1`, req.ID).Scan(&oldLabel, &sealed); err != nil {
			return nil, err
		}
		switch req.Action {
		case "toggle":
			_, err := tx.ExecContext(ctx, "UPDATE users SET enabled=?2,updated_at=unixepoch() WHERE id=?1", req.ID, req.Enabled)
			return results, err
		case "reset_usage":
			_, err := tx.ExecContext(ctx, localResetUser+"u.id=?1", req.ID)
			return results, err
		}
		var err error
		if previous, err = s.openUser(req.ID, sealed); err != nil {
			return nil, err
		}
		rows, err := tx.QueryContext(ctx, "SELECT node_id,inbound_tag FROM user_bindings WHERE user_id=?1 ORDER BY node_id,inbound_tag", req.ID)
		if err != nil {
			return nil, err
		}
		old, err = localCollect(rows, func(row *sql.Rows) (bindingTarget, error) {
			var t bindingTarget
			err := row.Scan(&t.NodeID, &t.InboundTag)
			return t, err
		})
		if err != nil {
			return nil, err
		}
	}
	switch req.Action {
	case "sync":
		req.SyncConfig = true
		req.Targets, req.userSecret, req.Email = old, previous, oldLabel
	case "delete":
		req.Targets, req.userSecret, req.Email = nil, previous, oldLabel
	case "create", "update":
		if req.Action == "update" && req.Targets == nil {
			req.Targets = old
		}
		if err := s.saveUser(ctx, tx, req, previous); err != nil {
			return nil, err
		}
	}
	changes := bindingChanges(old, req.Targets)
	var err error
	for id, edits := range changes {
		if id != s.node {
			return nil, errConflict
		}
		if req.Action == "create" || req.Action == "update" {
			for _, edit := range edits {
				if edit.remove {
					_, err = tx.ExecContext(ctx, "DELETE FROM user_bindings WHERE user_id=?1 AND node_id=?2 AND inbound_tag=?3", req.ID, id, edit.tag)
				} else {
					_, err = tx.ExecContext(ctx, `INSERT INTO user_bindings(user_id,node_id,inbound_tag) VALUES(?1,?2,?3)
      ON CONFLICT DO NOTHING`, req.ID, id, edit.tag)
				}
				if err != nil {
					return nil, err
				}
			}
			if err = s.reconcileLocalBindings(ctx, tx); err != nil {
				return nil, err
			}
		}
		if req.SyncConfig {
			res := syncResult{NodeID: id}
			if err = tx.QueryRowContext(ctx, "SELECT name FROM traffic_meta WHERE singleton=1").Scan(&res.NodeName); err != nil {
				return nil, err
			}
			if err = s.syncLocalUser(ctx, tx, req, oldLabel, previous, edits, &res); err != nil {
				return nil, err
			}
			results = append(results, res)
		}
	}
	if req.Action == "delete" {
		// ON DELETE SET NULL must not turn a restricted token into an unrestricted one.
		if _, err = tx.ExecContext(ctx, "UPDATE dynamic_subscriptions SET token_sha=NULL,updated_at=unixepoch() WHERE user_id=?1", req.ID); err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM users WHERE id=?1", req.ID)
	}
	return results, err
}

func (s *localServer) saveUser(ctx context.Context, tx *sql.Tx, req *userRequest, old userSecret) error {
	if req.UUID == "" {
		req.UUID = old.UUID
	}
	if req.Password == "" {
		req.Password = old.Password
	}
	for kind, field := range map[string]*string{"uuid": &req.UUID, "password": &req.Password} {
		if *field == "" {
			generated, err := share.Generate(kind)
			if err != nil {
				return err
			}
			*field = generated[kind]
		}
	}
	raw, err := json.Marshal(req.userSecret)
	if err != nil {
		return err
	}
	sealed := s.vault.Seal(nil, nil, raw, userAAD(req.ID))
	query := `INSERT INTO users(id,name,email,note,tags,enabled,quota,expiry,reset_days,max_ips,max_connections,secret_ciphertext,last_reset_at,created_at,updated_at)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,CASE WHEN ?9>0 THEN unixepoch() END,unixepoch(),unixepoch())`
	if req.Action == "update" {
		query = `UPDATE users SET name=?2,email=?3,note=?4,tags=?5,enabled=?6,quota=?7,expiry=?8,
   reset_days=?9,max_ips=?10,max_connections=?11,secret_ciphertext=?12,updated_at=unixepoch(),
   last_reset_at=CASE WHEN ?9>0 THEN coalesce(last_reset_at,unixepoch()) END WHERE id=?1`
	}
	_, err = tx.ExecContext(ctx, query, req.ID, req.Name, req.Email, req.Note, req.Tags, req.Enabled, req.Quota, req.Expiry, req.ResetDays, req.MaxIPs, req.MaxConnections, sealed)
	return err
}

// All edits share one atomic configuration revision even
// when the same request both removes and adds inbounds.
func (s *localServer) syncLocalUser(ctx context.Context, tx *sql.Tx, req *userRequest, oldLabel string, previous userSecret, edits []bindingEdit, res *syncResult) error {
	node := res.NodeID
	var rev int64
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT revision,ciphertext FROM configs WHERE node_id=?1 ORDER BY revision DESC LIMIT 1`, node).Scan(&rev, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		res.Error = "节点没有已保存的配置"
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := s.vault.Open(nil, nil, sealed, associated(node, rev))
	if err != nil {
		res.Error = "配置解密失败"
		return nil
	}
	doc, err := xconfig.Parse(string(raw))
	if err != nil {
		res.Error = "配置解析失败"
		return nil
	}
	protocols := map[string]string{}
	for _, edit := range edits {
		var protocol string
		change := clientChange{edit, req.label(), oldLabel, req.userSecret, previous}
		if edit.remove {
			// A newly assigned credential may already belong to a different
			// client on an inbound we are leaving. Only match the old identity.
			change.label, change.secret = oldLabel, previous
		}
		doc, protocol, err = editUserClient(doc, change)
		if err != nil {
			res.Error = edit.tag + " · " + err.Error()
			return nil
		}
		if !edit.remove {
			protocols[edit.tag] = protocol
		}
	}
	if _, err = doc.Check(); err != nil {
		res.Error = err.Error()
		return nil
	}
	rev++
	sealed = s.vault.Seal(nil, nil, []byte(doc.Text), associated(node, rev))
	if _, err = tx.ExecContext(ctx, "INSERT INTO configs(node_id,revision,ciphertext,created_at) VALUES(?1,?2,?3,unixepoch())", node, rev, sealed); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO operations(node_id,action,revision,at) VALUES(?1,'user_sync',?2,unixepoch())", node, rev); err != nil {
		return err
	}
	for tag, protocol := range protocols {
		if _, err = tx.ExecContext(ctx, `UPDATE user_bindings SET synced_revision=?4,protocol=?5 WHERE user_id=?1 AND node_id=?2 AND inbound_tag=?3`, req.ID, node, tag, rev, protocol); err != nil {
			return err
		}
	}
	res.Revision = rev
	if req.Apply {
		_, err = s.queueLocalCommand(ctx, tx, "apply", &rev)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		res.Applied = err == nil
	}
	return err
}

func (s *localServer) listLocalSubscriptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.db.QueryContext(ctx, `SELECT d.id,d.name,coalesce(d.user_id,''),d.targets,d.options,coalesce(u.name,''),d.expires_at,
 (d.expires_at IS NULL OR d.expires_at>unixepoch()) AND coalesce(u.enabled,true),
 CASE WHEN json_array_length(d.targets)>0 THEN (SELECT count(DISTINCT value->>'node_id') FROM json_each(d.targets))
 ELSE (SELECT count(DISTINCT node_id) FROM user_bindings WHERE user_id=d.user_id) END,d.created_at
 FROM dynamic_subscriptions d LEFT JOIN users u ON u.id=d.user_id
 WHERE d.token_sha IS NOT NULL ORDER BY d.created_at DESC,d.id`)
	if localManagementError(w, err) {
		return
	}
	subs, err := localCollect(rows, func(row *sql.Rows) (subView, error) {
		var v subView
		var expires *int64
		var created int64
		err := row.Scan(&v.ID, &v.Name, &v.UserID, localJSON(&v.Targets), localJSON(&v.Options), &v.UserName, &expires, &v.Active, &v.NodeCount, &created)
		v.Created = time.Unix(created, 0).UTC()
		v.Options.LegacyTemplate = ""
		v.Expires = localSeconds(expires)
		return v, err
	})
	if localManagementError(w, err) {
		return
	}
	clients := []availableClient{}
	if s.vault != nil {
		n, err := s.localConfigNode(ctx)
		if localManagementError(w, err) {
			return
		}

		rev := n.Latest
		if n.Applied != nil {
			rev = *n.Applied
		}
		if rev != 0 {
			doc, err := s.loadLocalConfig(ctx, n.NodeID, rev)
			if localManagementError(w, err) {
				return
			}
			clients = append(clients, subscriptionClients(s.vault, n, doc.JSON)...)
		}
	}
	reply(w, 200, map[string]any{"subscriptions": subs, "available_clients": clients, "geosite_ad_count": s.rules.subscriptionRoutes().Ads.Count()})
}

func (s *localServer) localDynamicSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.listLocalSubscriptions(w, r)
		return
	}
	var req struct {
		dynamicSub
		Action string `json:"action"`
		Days   int    `json:"days"`
		Target string `json:"target"`
	}
	req.Options = subOptions{DefaultTarget: "auto", UDP: true, UpdateInterval: 24}
	if !decodeLimit(w, r, &req, 512<<10) {
		return
	}
	if req.Action != "create" && req.Action != "preview" && req.ID == uuid.Nil {
		fail(w, 400, "缺少订阅 ID")
		return
	}
	switch req.Action {
	case "preview", "create", "update":
		if req.Action == "preview" && req.Name == "" {
			req.Name = "预览"
		}
		if !req.valid() || req.Days < 0 || req.Days > 3650 {
			fail(w, 400, "请检查订阅名称、目标、选项和有效天数")
			return
		}
		if req.UserID != "" {
			req.UserID = uuid.MustParse(req.UserID).String()
		}
		if req.Action == "preview" {
			if s.vault == nil {
				fail(w, 503, "配置密钥未启用")
				return
			}
			s.previewSub(w, r, req.dynamicSub, req.Target)
			return
		}
	case "rotate", "revoke":
	default:
		fail(w, 400, "未知订阅操作")
		return
	}
	ctx := r.Context()
	token := ""
	var hash []byte
	if req.Action == "create" || req.Action == "rotate" {
		token = "ns_" + randomKey()
		digest := sha256.Sum256([]byte(token))
		hash = digest[:]
	}
	targets, err := json.Marshal(req.Targets)
	if localManagementError(w, err) {
		return
	}
	options, err := json.Marshal(req.Options)
	if localManagementError(w, err) {
		return
	}
	err = s.localTx(ctx, func(tx *sql.Tx) error {
		var row *sql.Row
		switch req.Action {
		case "create":
			row = tx.QueryRowContext(ctx, `INSERT INTO dynamic_subscriptions(id,name,user_id,targets,options,expires_at,token_sha,created_at,updated_at)
    VALUES(?1,?2,nullif(?3,''),?4,?5,CASE WHEN ?6>0 THEN unixepoch()+?6*86400 END,?7,unixepoch(),unixepoch()) RETURNING id`,
				uuid.New(), req.Name, req.UserID, string(targets), string(options), req.Days, hash)
		case "update":
			row = tx.QueryRowContext(ctx, `UPDATE dynamic_subscriptions SET name=?2,user_id=nullif(?3,''),targets=?4,options=?5,
    expires_at=CASE WHEN ?6>0 THEN unixepoch()+?6*86400 ELSE expires_at END,updated_at=unixepoch()
    WHERE id=?1 AND token_sha IS NOT NULL RETURNING id`, req.ID, req.Name, req.UserID, string(targets), string(options), req.Days)
		case "rotate", "revoke":
			row = tx.QueryRowContext(ctx, `UPDATE dynamic_subscriptions SET token_sha=?2,updated_at=unixepoch()
    WHERE id=?1 AND token_sha IS NOT NULL RETURNING id`, req.ID, hash)
		}
		if err := row.Scan(&req.ID); err != nil {
			return err
		}
		action := "dynamic_subscribe"
		switch req.Action {
		case "rotate":
			action = "rotate_dynamic_subscription"
		case "revoke":
			action = "revoke_dynamic_subscription"
		}
		return s.localAudit(ctx, tx, action)
	})
	if localManagementError(w, err) {
		return
	}
	if token != "" {
		reply(w, 200, map[string]any{"id": req.ID, "token": token})
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "ok": true})
}

func (s *localServer) localNodeSubscriptions(w http.ResponseWriter, r *http.Request) {
	id := s.node
	ctx := r.Context()
	if r.Method == "GET" {
		rows, err := s.db.QueryContext(ctx, `SELECT s.id,s.name,s.revision,s.expires_at,coalesce(m.applied=s.revision AND s.expires_at>unixepoch(),false)
 FROM subscriptions s LEFT JOIN managed m ON s.node_id=m.node_id
 WHERE s.node_id=?1 AND s.token_sha IS NOT NULL ORDER BY s.expires_at DESC`, id)
		if err != nil {
			fail(w, 503, "订阅暂不可用")
			return
		}
		items, err := localCollect(rows, func(row *sql.Rows) (subscription, error) {
			var item subscription
			var expires int64
			err := row.Scan(&item.ID, &item.Name, &item.Revision, &expires, &item.Active)
			item.Expires = time.Unix(expires, 0).UTC()
			return item, err
		})
		if err != nil {
			fail(w, 503, "订阅读取失败")
			return
		}
		reply(w, 200, map[string]any{"subscriptions": items})
		return
	}
	var req struct {
		Action     string            `json:"action"`
		ID         uuid.UUID         `json:"id"`
		Name       string            `json:"name"`
		Host       string            `json:"host"`
		Days       int               `json:"days"`
		Revision   int64             `json:"revision"`
		Selections []share.Selection `json:"selections"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Action == "subscribe" || req.Action == "links" {
		if req.Revision < 1 || s.vault == nil {
			fail(w, 400, "需要指定已保存版本")
			return
		}
		doc, err := s.loadLocalConfig(ctx, id, req.Revision)
		if err != nil {
			fail(w, 404, "找不到指定的配置")
			return
		}
		meta, err := loadLocalInboundMeta(ctx, s.db, id)
		if err != nil {
			fail(w, 503, "无法读取入站导出设置")
			return
		}
		links, err := legacyLinks(doc.JSON, req.Host, req.Selections, meta)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if req.Action == "links" {
			reply(w, 200, map[string]any{"links": links})
			return
		}
		if req.Name == "" || len([]rune(req.Name)) > 64 || strings.IndexFunc(req.Name, unicode.IsControl) >= 0 || req.Days < 1 || req.Days > 365 {
			fail(w, 400, "请检查订阅名称和有效天数")
			return
		}
	}
	token := "ns_" + randomKey()
	digest := sha256.Sum256([]byte(token))
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		switch req.Action {
		case "subscribe":
			selections, err := json.Marshal(req.Selections)
			if err != nil {
				return err
			}
			req.ID = uuid.New()
			res, err := tx.ExecContext(ctx, `INSERT INTO subscriptions(id,node_id,revision,name,selections,host,expires_at,token_sha)
 SELECT ?1,?2,?3,?4,?5,?6,unixepoch()+?7*86400,?8 WHERE EXISTS(
 SELECT 1 FROM managed WHERE node_id=?2 AND applied=?3)`, req.ID, id, req.Revision, req.Name, string(selections), req.Host, req.Days, digest[:])
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errConflict
			}
		case "rotate_subscription", "revoke_subscription":
			var hash []byte
			if req.Action == "rotate_subscription" {
				hash = digest[:]
			} else {
				token = ""
			}
			res, err := tx.ExecContext(ctx, "UPDATE subscriptions SET token_sha=?3 WHERE id=?1 AND node_id=?2 AND token_sha IS NOT NULL", req.ID, id, hash)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errConflict
			}
		default:
			return errConflict
		}
		return s.localAudit(ctx, tx, req.Action)
	})
	if errors.Is(err, errConflict) {
		fail(w, 409, "订阅不可用，签发前请确认目标版本已应用")
		return
	}
	if err != nil {
		fail(w, 503, "无法变更订阅")
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "token": token})
}

func (s *localServer) localConsume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	token := r.PathValue("token")
	if s.vault == nil || len(token) != 46 || !strings.HasPrefix(token, "ns_") {
		http.NotFound(w, r)
		return
	}
	digest := sha256.Sum256([]byte(token))
	if s.consumeDynamic(w, r, digest[:]) {
		return
	}
	var id uuid.UUID
	var revision int64
	var picks []share.Selection
	var host string
	err := s.db.QueryRowContext(r.Context(), `SELECT s.node_id,s.revision,s.selections,s.host FROM subscriptions s
 JOIN managed m ON m.node_id=s.node_id AND m.applied=s.revision
 WHERE s.node_id=?2 AND s.token_sha=?1 AND s.expires_at>unixepoch()`, digest[:], s.node).Scan(&id, &revision, localJSON(&picks), &host)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	doc, err := s.loadLocalConfig(r.Context(), id, revision)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	meta, err := loadLocalInboundMeta(r.Context(), s.db, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.rules.serveLegacySub(w, r, doc.JSON, host, picks, meta)
}

func (s *localServer) subscriber(ctx context.Context, tx *sql.Tx, sub *dynamicSub) (subscriber, error) {
	var u subscriber
	if sub.UserID == "" {
		return u, nil
	}
	id, err := uuid.Parse(sub.UserID)
	if err != nil {
		return u, err
	}
	var sealed []byte
	err = tx.QueryRowContext(ctx, localUserTotals+`SELECT u.enabled,coalesce(nullif(u.email,''),u.name),u.secret_ciphertext,u.quota,u.expiry,
 max(coalesce(t.up,0)-u.baseline_up,0),max(coalesce(t.down,0)-u.baseline_down,0),max(coalesce(t.used,0)-u.baseline,0)
 FROM users u LEFT JOIN totals t ON t.user_id=u.id WHERE u.id=?1`, id).Scan(&u.enabled, &u.label, &sealed, &u.quota, &u.expiry, &u.up, &u.down, &u.used)
	if err != nil {
		return u, err
	}
	u.up = bidirectional(u.up)
	u.down = bidirectional(u.down)
	u.used = bidirectional(u.used)
	u.secret, err = s.openUser(id, sealed)
	if err != nil || len(sub.Targets) > 0 {
		return u, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT node_id,inbound_tag FROM user_bindings WHERE user_id=?1 ORDER BY node_id,inbound_tag`, id)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var t subTarget
		if err = rows.Scan(&t.NodeID, &t.InboundTag); err != nil {
			return u, err
		}
		sub.Targets = append(sub.Targets, t)
	}
	return u, rows.Err()
}

func (s *localServer) resolveEntries(ctx context.Context, tx *sql.Tx, sub dynamicSub, u subscriber, preview bool) ([]share.NodeEntry, []share.SkipWarning, error) {
	type group struct {
		node     uuid.UUID
		override string
	}
	groups := map[group][]subTarget{}
	var order []group
	for _, t := range sub.Targets {
		k := group{t.NodeID, t.HostOverride}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], t)
	}
	var entries []share.NodeEntry
	warnings := []share.SkipWarning{}
	for _, k := range order {
		var name, host string
		var applied *int64
		var rev int64
		var sealed []byte
		err := tx.QueryRowContext(ctx, `SELECT n.name,n.public_host,m.applied,coalesce(c.revision,0),c.ciphertext
 FROM traffic_meta n JOIN managed m ON m.node_id=?1
 LEFT JOIN configs c ON c.node_id=m.node_id AND c.revision=coalesce(m.applied,
 CASE WHEN ?2 THEN (SELECT max(revision) FROM configs WHERE node_id=m.node_id) END)
 WHERE n.singleton=1 AND m.node_id=?3`, k.node, preview, s.node).Scan(&name, &host, &applied, &rev, &sealed)
		warn := func(reason string) { warnings = append(warnings, share.SkipWarning{Node: name, Reason: reason}) }
		if errors.Is(err, sql.ErrNoRows) {
			warn("节点不存在或已撤销")
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if rev == 0 {
			warn("节点没有可用的已应用配置")
			continue
		}
		if applied == nil {
			warn("节点尚未应用配置，预览使用最新保存的版本")
		}
		if k.override != "" {
			host = k.override
		}
		if host == "" {
			warn("节点未设置公网地址")
			continue
		}
		data, err := s.vault.Open(nil, nil, sealed, associated(k.node, rev))
		if err != nil {
			warn("配置解密失败")
			continue
		}
		doc, err := xconfig.Parse(string(data))
		if err != nil {
			warn("配置解析失败")
			continue
		}
		picks := subscriptionPicks(s.vault, doc.JSON, groups[k], sub.UserID, u)
		if len(picks) != len(groups[k]) {
			warn("订阅身份已失效，请重新选择客户端")
		}
		if len(picks) == 0 {
			continue
		}
		meta, err := loadLocalInboundMeta(ctx, tx, k.node)
		if err != nil {
			return nil, nil, err
		}
		nodes, skips, err := share.ExtractNodes(doc.JSON, share.ExtractOptions{Host: host, NodeName: name, Fingerprint: sub.Options.Fingerprint, InboundMeta: meta}, picks)
		if err != nil {
			warn("节点配置无法导出")
			continue
		}
		warnings = append(warnings, skips...)
		entries = append(entries, nodes...)
	}
	return entries, warnings, nil
}

func (s *localServer) previewSub(w http.ResponseWriter, r *http.Request, sub dynamicSub, target string) {
	ctx := r.Context()
	if target == "" {
		target = sub.Options.DefaultTarget
	}
	if target == "auto" {
		target = "base64"
	}
	var entries []share.NodeEntry
	var warnings []share.SkipWarning
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		u, err := s.subscriber(ctx, tx, &sub)
		if err != nil {
			return err
		}
		entries, warnings, err = s.resolveEntries(ctx, tx, sub, u, true)
		return err
	})
	var res share.RenderResult
	if err == nil {
		res, err = s.rules.renderSub(ctx, sub, entries, share.RenderOptions{Target: target, MetadataOnly: true})
		warnings = append(warnings, res.Warnings...)
	}
	if err != nil {
		fail(w, 400, "无法预览，请检查订阅对象和格式")
		return
	}
	reply(w, 200, map[string]any{"target": res.Target, "count": res.Count, "names": res.Names, "warnings": warnings})
}

func (s *localServer) consumeDynamic(w http.ResponseWriter, r *http.Request, digest []byte) bool {
	ctx := r.Context()
	var sub dynamicSub
	var expires *time.Time
	var target string
	var found bool
	var u subscriber
	var entries []share.NodeEntry
	var warnings []share.SkipWarning
	var blocked bool
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		var expiry *int64
		err := tx.QueryRowContext(ctx, `SELECT id,name,coalesce(user_id,''),targets,options,expires_at FROM dynamic_subscriptions
 WHERE token_sha=? AND (expires_at IS NULL OR expires_at>unixepoch())`, digest).Scan(&sub.ID, &sub.Name, &sub.UserID, localJSON(&sub.Targets), localJSON(&sub.Options), &expiry)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		expires = localSeconds(expiry)
		target = subscriptionTarget(r, sub.Options)
		if target == "" {
			return errToken
		}
		if sub.UserID != "" {
			if err = advanceLocalPeriodicResets(ctx, tx); err != nil {
				return err
			}
		}
		u, err = s.subscriber(ctx, tx, &sub)
		if err != nil {
			return err
		}
		if sub.UserID != "" && !u.enabled {
			return errToken
		}
		blocked = u.blocked(time.Now().Unix())
		if !blocked {
			entries, warnings, err = s.resolveEntries(ctx, tx, sub, u, false)
		}
		return err
	})
	if err != nil {
		http.NotFound(w, r)
		return true
	}
	if !found {
		return false
	}
	// Large GeoSite-backed profiles must not hold the database transaction.
	res, err := s.rules.renderSub(ctx, sub, entries, s.rules.deliveryOptions(r, target))
	if err != nil {
		http.NotFound(w, r)
		return true
	}
	h := w.Header()
	interval := sub.Options.UpdateInterval
	if interval <= 0 {
		interval = 24
	}
	if sub.UserID != "" {
		h.Set("Subscription-Userinfo", share.FormatUserInfo(u.up, u.down, u.quota, u.expiry))
	}
	h.Set("Profile-Title", share.FormatProfileTitle(sub.Name))
	h.Set("Profile-Update-Interval", strconv.Itoa(interval))
	if target == "html" {
		scheme := "http"
		if r.TLS != nil || s.secure {
			scheme = "https"
		}
		origin := url.URL{Scheme: scheme, Host: r.Host, Path: "/sub/" + r.PathValue("token")}
		data := share.PortalData{Title: sub.Name, StatusKind: "ok", Upload: u.up, Download: u.down, Quota: u.quota, UpdateInterval: interval,
			SubURL: origin.String(), NodeNames: res.Names, Warnings: append(warnings, res.Warnings...), AllowClash: true, AllowSingbox: true, AllowXray: true}
		if expires != nil {
			data.Expiry = *expires
		}
		if u.expiry > 0 && (expires == nil || u.expiry < expires.Unix()) {
			data.Expiry = time.Unix(u.expiry, 0)
		}
		if blocked {
			data.StatusKind = "off"
			data.Status = "流量已用尽"
			if u.expiry > 0 && u.expiry <= time.Now().Unix() {
				data.Status = "已过期"
			}
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(share.RenderPortalHTML(data)))
	} else {
		h.Set("Content-Type", res.ContentType)
		if target == "clash" || target == "singbox" || target == "xray" {
			h.Set("Content-Disposition", attachment(res.Filename))
		}
		io.WriteString(w, res.Body)
	}
	return true
}
