package central

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"xraynexus/internal/share"
)

type userSecret struct {
	UUID     string `json:"uuid"`
	Password string `json:"password"`
	Flow     string `json:"flow"`
}

type userFields struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	Email          string    `json:"email"`
	Note           string    `json:"note"`
	Tags           string    `json:"tags"`
	Enabled        bool      `json:"enabled"`
	Quota          int64     `json:"quota"`
	Expiry         int64     `json:"expiry"`
	ResetDays      int       `json:"reset_days"`
	MaxIPs         int       `json:"max_ips"`
	MaxConnections int       `json:"max_connections"`
}

func (u userFields) label() string {
	if u.Email != "" {
		return u.Email
	}
	return u.Name
}

type bindingTarget struct {
	NodeID     uuid.UUID `json:"node_id"`
	InboundTag string    `json:"inbound_tag"`
}

type userBinding struct {
	bindingTarget
	NodeName       string `json:"node_name"`
	Protocol       string `json:"protocol"`
	Pseudonym      string `json:"pseudonym"`
	SyncedRevision int64  `json:"synced_revision"`
}

type userView struct {
	userFields
	LastReset     *time.Time    `json:"last_reset_at"`
	Used          int64         `json:"used"`
	Uplink        int64         `json:"uplink"`
	Downlink      int64         `json:"downlink"`
	Flow          string        `json:"flow"`
	HasUUID       bool          `json:"has_uuid"`
	HasPassword   bool          `json:"has_password"`
	Created       time.Time     `json:"created_at"`
	Bindings      []userBinding `json:"bindings"`
	Subscriptions int           `json:"subscription_count"`
}

type userRequest struct {
	userFields
	userSecret
	Action     string          `json:"action"`
	Targets    []bindingTarget `json:"targets"`
	SyncConfig bool            `json:"sync_config"`
	Apply      bool            `json:"apply"`
}

func printable(s string, n int) bool {
	return utf8.RuneCountInString(s) <= n && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func (req *userRequest) valid() bool {
	if req.Action != "create" && req.ID == uuid.Nil {
		return false
	}
	switch req.Action {
	case "sync", "toggle", "reset_usage", "delete":
		return true
	case "create", "update":
	default:
		return false
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	limits := rule{Quota: req.Quota, Expiry: req.Expiry, ResetDays: req.ResetDays, MaxIPs: req.MaxIPs, MaxConnections: req.MaxConnections}
	if req.Name == "" || !printable(req.Name, 64) || !printable(req.Email, 128) || !printable(req.Note, 120) || !printable(req.Tags, 96) || !limits.validLimits() || !printable(req.Flow, 64) || !printable(req.Password, 1024) || req.UUID != "" && uuid.Validate(req.UUID) != nil {
		return false
	}
	seen := map[bindingTarget]bool{}
	for _, t := range req.Targets {
		if t.NodeID == uuid.Nil || strings.TrimSpace(t.InboundTag) == "" || !printable(t.InboundTag, 128) || seen[t] {
			return false
		}
		seen[t] = true
	}
	return true
}

func userAAD(id uuid.UUID) []byte { return []byte("user/v1/" + id.String()) }

func (s *Server) openUser(id uuid.UUID, sealed []byte) (userSecret, error) {
	var secret userSecret
	data, err := s.vault.Open(nil, nil, sealed, userAAD(id))
	if err == nil {
		err = json.Unmarshal(data, &secret)
	}
	return secret, err
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_ = advancePeriodicResets(ctx, s.db)
	rows, err := s.db.Query(ctx, `SELECT u.id,u.name,u.email,u.note,u.tags,u.enabled,u.quota,u.expiry,u.reset_days,u.last_reset_at,
 u.max_ips,u.max_connections,greatest(t.used-u.baseline,0),greatest(t.up-u.baseline_up,0),greatest(t.down-u.baseline_down,0),
 u.secret_ciphertext,u.created_at,
 coalesce((SELECT jsonb_agg(jsonb_build_object('node_id',b.node_id,'node_name',n.name,'inbound_tag',b.inbound_tag,
 'protocol',b.protocol,'pseudonym',b.pseudonym,'synced_revision',b.synced_revision) ORDER BY n.name,b.inbound_tag)
 FROM control.user_bindings b JOIN control.nodes n ON n.id=b.node_id WHERE b.user_id=u.id),'[]'),
 (SELECT count(*) FROM control.dynamic_subscriptions WHERE user_id=u.id AND token_sha IS NOT NULL)
 FROM control.users u CROSS JOIN LATERAL (`+userTotalsSQL+`) t ORDER BY u.created_at DESC,u.id`)
	if err != nil {
		fail(w, 503, "用户读取失败")
		return
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (userView, error) {
		var u userView
		var sealed []byte
		err := row.Scan(&u.ID, &u.Name, &u.Email, &u.Note, &u.Tags, &u.Enabled, &u.Quota, &u.Expiry, &u.ResetDays, &u.LastReset, &u.MaxIPs, &u.MaxConnections, &u.Used, &u.Uplink, &u.Downlink, &sealed, &u.Created, &u.Bindings, &u.Subscriptions)
		u.Used = bidirectional(u.Used)
		u.Uplink = bidirectional(u.Uplink)
		u.Downlink = bidirectional(u.Downlink)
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
	nodes, err := s.configNodes(ctx)
	if err != nil {
		fail(w, 503, "节点读取失败")
		return
	}
	for i := range nodes {
		n := &nodes[i]
		n.Inbounds = []inboundOption{}
		if s.vault == nil || n.Latest == 0 {
			continue
		}
		doc, err := s.loadConfig(ctx, n.NodeID, n.Latest)
		if err != nil {
			fail(w, 503, "节点配置读取失败")
			return
		}
		n.Inbounds = listInbounds(doc.JSON)
	}
	reply(w, 200, map[string]any{"users": users, "node_inbounds": nodes})
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.listUsers(w, r)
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
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		results, err = s.changeUser(ctx, tx, &req)
		if err != nil {
			return err
		}
		event := "user_" + req.Action
		if req.Action == "reset_usage" {
			event = "user_reset"
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.security_events(action,subject) VALUES($1,$2)", event, req.ID)
		return err
	})
	if managementError(w, err) {
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "sync_results": results})
}

func managementError(w http.ResponseWriter, err error) bool {
	var pgErr *pgconn.PgError
	switch {
	case err == nil:
		return false
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, 404, "指定对象不存在或已撤销")
	case errors.Is(err, errConflict) || errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.Code == "23503"):
		fail(w, 409, "名称重复或关联对象不可用")
	default:
		fail(w, 503, "操作失败，请检查数据库和配置密钥")
	}
	return true
}

func (s *Server) changeUser(ctx context.Context, tx pgx.Tx, req *userRequest) ([]syncResult, error) {
	results := []syncResult{}
	var previous userSecret
	var oldLabel string
	var old []bindingTarget
	if req.Action == "create" {
		req.ID = uuid.New()
	} else {
		var sealed []byte
		if err := tx.QueryRow(ctx, `SELECT coalesce(nullif(email,''),name),secret_ciphertext FROM control.users WHERE id=$1 FOR UPDATE`, req.ID).Scan(&oldLabel, &sealed); err != nil {
			return nil, err
		}
		switch req.Action {
		case "toggle":
			_, err := tx.Exec(ctx, "UPDATE control.users SET enabled=$2,updated_at=now() WHERE id=$1", req.ID, req.Enabled)
			return results, err
		case "reset_usage":
			_, err := tx.Exec(ctx, resetUserSQL+"u.id=$1", req.ID)
			return results, err
		}
		var err error
		if previous, err = s.openUser(req.ID, sealed); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, "SELECT node_id,inbound_tag FROM control.user_bindings WHERE user_id=$1 ORDER BY node_id,inbound_tag", req.ID)
		if err != nil {
			return nil, err
		}
		old, err = pgx.CollectRows(rows, pgx.RowToStructByPos[bindingTarget])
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
	// Lock every affected node in UUID order before changing any binding.
	// Heartbeats and configuration saves also acquire the node lock first.
	ids := make([]uuid.UUID, 0, len(changes))
	for id := range changes {
		ids = append(ids, id)
	}
	rows, err := tx.Query(ctx, "SELECT id,name,token_sha IS NOT NULL FROM control.nodes WHERE id=ANY($1) ORDER BY id FOR UPDATE", ids)
	if err != nil {
		return nil, err
	}
	type lockedNode struct {
		ID     uuid.UUID
		Name   string
		Active bool
	}
	nodes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lockedNode])
	if err != nil {
		return nil, err
	}
	if len(nodes) != len(ids) {
		return nil, errConflict
	}
	for _, n := range nodes {
		edits := changes[n.ID]
		if req.Action == "create" || req.Action == "update" {
			for _, edit := range edits {
				if edit.remove {
					_, err = tx.Exec(ctx, "DELETE FROM control.user_bindings WHERE user_id=$1 AND node_id=$2 AND inbound_tag=$3", req.ID, n.ID, edit.tag)
				} else {
					if !n.Active {
						return nil, errConflict
					}
					_, err = tx.Exec(ctx, `INSERT INTO control.user_bindings(user_id,node_id,inbound_tag) VALUES($1,$2,$3)
      ON CONFLICT DO NOTHING`, req.ID, n.ID, edit.tag)
				}
				if err != nil {
					return nil, err
				}
			}
			if err = s.reconcileBindings(ctx, tx, n.ID); err != nil {
				return nil, err
			}
		}
		if req.SyncConfig {
			res := syncResult{NodeID: n.ID, NodeName: n.Name}
			if !n.Active {
				res.Error = "节点已撤销"
			} else if err = s.syncUserToNode(ctx, tx, req, oldLabel, previous, edits, &res); err != nil {
				return nil, err
			}
			results = append(results, res)
		}
	}
	if req.Action == "delete" {
		// ON DELETE SET NULL must not turn a restricted token into an unrestricted one.
		if _, err = tx.Exec(ctx, "UPDATE control.dynamic_subscriptions SET token_sha=NULL,updated_at=now() WHERE user_id=$1", req.ID); err != nil {
			return nil, err
		}
		_, err = tx.Exec(ctx, "DELETE FROM control.users WHERE id=$1", req.ID)
	}
	return results, err
}

func (s *Server) saveUser(ctx context.Context, tx pgx.Tx, req *userRequest, old userSecret) error {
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
	query := `INSERT INTO control.users(id,name,email,note,tags,enabled,quota,expiry,reset_days,max_ips,max_connections,secret_ciphertext,last_reset_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,CASE WHEN $9>0 THEN now() END)`
	if req.Action == "update" {
		query = `UPDATE control.users SET name=$2,email=$3,note=$4,tags=$5,enabled=$6,quota=$7,expiry=$8,
   reset_days=$9,max_ips=$10,max_connections=$11,secret_ciphertext=$12,updated_at=now(),
   last_reset_at=CASE WHEN $9>0 THEN coalesce(last_reset_at,now()) END WHERE id=$1`
	}
	_, err = tx.Exec(ctx, query, req.ID, req.Name, req.Email, req.Note, req.Tags, req.Enabled, req.Quota, req.Expiry, req.ResetDays, req.MaxIPs, req.MaxConnections, sealed)
	return err
}
