package central

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/share"
)

type subTarget struct {
	bindingTarget
	ClientRef    string `json:"client_ref,omitempty"`
	NodeName     string `json:"node_name,omitempty"`
	ClientEmail  string `json:"client_email,omitempty"`
	ClientIndex  *int   `json:"client_index,omitempty"`
	HostOverride string `json:"host_override,omitempty"`
}

type subOptions struct {
	DefaultTarget  string `json:"default_target"`
	LegacyTemplate string `json:"template,omitempty"` // Accept old consoles, discard before saving.
	Include        string `json:"include"`
	Exclude        string `json:"exclude"`
	Emoji          bool   `json:"emoji"`
	UDP            bool   `json:"udp"`
	Fingerprint    string `json:"fingerprint"`
	Sort           string `json:"sort"`
	UpdateInterval int    `json:"update_interval"`
	AllowPortal    bool   `json:"allow_portal"`
}

type dynamicSub struct {
	ID      uuid.UUID   `json:"id"`
	Name    string      `json:"name"`
	UserID  string      `json:"user_id"`
	Targets []subTarget `json:"targets"`
	Options subOptions  `json:"options"`
}

type subView struct {
	dynamicSub
	UserName  string     `json:"user_name"`
	Expires   *time.Time `json:"expires_at"`
	Active    bool       `json:"active"`
	NodeCount int        `json:"node_count"`
	Created   time.Time  `json:"created_at"`
}

type availableClient struct {
	NodeID     uuid.UUID `json:"node_id"`
	NodeName   string    `json:"node_name"`
	PublicHost string    `json:"public_host"`
	Applied    *int64    `json:"applied"`
	share.ExportableClient
	ClientRef string `json:"client_ref"`
}

func (s *Server) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.db.Query(ctx, `SELECT d.id,d.name,coalesce(d.user_id::text,''),d.targets,d.options,coalesce(u.name,''),d.expires_at,
 (d.expires_at IS NULL OR d.expires_at>now()) AND coalesce(u.enabled,true),
 CASE WHEN jsonb_array_length(d.targets)>0 THEN (SELECT count(DISTINCT t->>'node_id') FROM jsonb_array_elements(d.targets) t)
 ELSE (SELECT count(DISTINCT node_id) FROM control.user_bindings WHERE user_id=d.user_id) END,d.created_at
 FROM control.dynamic_subscriptions d LEFT JOIN control.users u ON u.id=d.user_id
 WHERE d.token_sha IS NOT NULL ORDER BY d.created_at DESC,d.id`)
	if managementError(w, err) {
		return
	}
	subs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (subView, error) {
		var v subView
		err := row.Scan(&v.ID, &v.Name, &v.UserID, &v.Targets, &v.Options, &v.UserName, &v.Expires, &v.Active, &v.NodeCount, &v.Created)
		v.Options.LegacyTemplate = ""
		return v, err
	})
	if managementError(w, err) {
		return
	}
	clients := []availableClient{}
	if s.vault != nil {
		nodes, err := s.configNodes(ctx)
		if managementError(w, err) {
			return
		}
		for _, n := range nodes {
			rev := n.Latest
			if n.Applied != nil {
				rev = *n.Applied
			}
			if rev == 0 {
				continue
			}
			doc, err := s.loadConfig(ctx, n.NodeID, rev)
			if managementError(w, err) {
				return
			}
			clients = append(clients, subscriptionClients(s.vault, n, doc.JSON)...)
		}
	}
	reply(w, 200, map[string]any{"subscriptions": subs, "available_clients": clients, "geosite_ad_count": s.rules.subscriptionRoutes().Ads.Count()})
}

func (sub *dynamicSub) valid() bool {
	sub.Name = strings.TrimSpace(sub.Name)
	if sub.Name == "" || !printable(sub.Name, 64) || sub.UserID != "" && uuid.Validate(sub.UserID) != nil || len(sub.Targets) > 200 || sub.UserID == "" && len(sub.Targets) == 0 {
		return false
	}
	if sub.Targets == nil {
		sub.Targets = []subTarget{}
	}
	for i := range sub.Targets {
		t := &sub.Targets[i]
		t.NodeName = ""
		if t.NodeID == uuid.Nil || t.InboundTag == "" || !printable(t.InboundTag, 128) || !printable(t.ClientEmail, 128) || sub.UserID == "" && (len(t.ClientRef) != 64 || strings.Trim(t.ClientRef, "0123456789abcdef") != "") || t.ClientIndex != nil && *t.ClientIndex < 0 {
			return false
		}
		t.HostOverride = strings.TrimSpace(t.HostOverride)
		if t.HostOverride != "" {
			host, err := share.ValidateHost(t.HostOverride)
			if err != nil {
				return false
			}
			t.HostOverride = host
		}
	}
	o := &sub.Options
	if o.UpdateInterval == 0 {
		o.UpdateInterval = 24
	}
	if o.UpdateInterval < 1 || o.UpdateInterval > 168 || !printable(o.Include, 256) || !printable(o.Exclude, 256) {
		return false
	}
	switch o.DefaultTarget {
	case "", "auto", "links", "base64", "clash", "singbox", "xray":
	default:
		return false
	}
	switch o.LegacyTemplate {
	case "", "nodes_only", "mini", "standard", "full":
	default:
		if uuid.Validate(o.LegacyTemplate) != nil {
			return false
		}
	}
	o.LegacyTemplate = ""
	switch o.Fingerprint {
	case "", "chrome", "safari", "firefox", "edge", "ios", "android", "random", "randomized", "qq", "360":
	default:
		return false
	}
	return o.Sort == "" || o.Sort == "default" || o.Sort == "name"
}

func (s *Server) dynamicSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.listSubscriptions(w, r)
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
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var row pgx.Row
		switch req.Action {
		case "create":
			row = tx.QueryRow(ctx, `INSERT INTO control.dynamic_subscriptions(id,name,user_id,targets,options,expires_at,token_sha)
    VALUES($1,$2,nullif($3,'')::uuid,$4,$5,CASE WHEN $6::integer>0 THEN now()+$6*interval '1 day' END,$7) RETURNING id`,
				uuid.New(), req.Name, req.UserID, req.Targets, req.Options, req.Days, hash)
		case "update":
			row = tx.QueryRow(ctx, `UPDATE control.dynamic_subscriptions SET name=$2,user_id=nullif($3,'')::uuid,targets=$4,options=$5,
    expires_at=CASE WHEN $6::integer>0 THEN now()+$6*interval '1 day' ELSE expires_at END,updated_at=now()
    WHERE id=$1 AND token_sha IS NOT NULL RETURNING id`, req.ID, req.Name, req.UserID, req.Targets, req.Options, req.Days)
		case "rotate", "revoke":
			row = tx.QueryRow(ctx, `UPDATE control.dynamic_subscriptions SET token_sha=$2,updated_at=now()
    WHERE id=$1 AND token_sha IS NOT NULL RETURNING id`, req.ID, hash)
		}
		if err := row.Scan(&req.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.security_events(action,subject) VALUES($1,$2)", "sub_"+req.Action, req.ID)
		return err
	})
	if managementError(w, err) {
		return
	}
	if token != "" {
		reply(w, 200, map[string]any{"id": req.ID, "token": token})
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "ok": true})
}
