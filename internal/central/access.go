package central

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/classify"
	"xraynexus/internal/meter"
)

type rule struct {
	Kind           string `json:"kind"`
	Subject        string `json:"subject"`
	Mode           string `json:"mode"`
	Note           string `json:"note"`
	Tags           string `json:"tags"`
	ResetDays      int    `json:"reset_days"`
	Quota          int64  `json:"quota"`
	Expiry         int64  `json:"expiry"`
	MaxIPs         int    `json:"max_ips"`
	MaxConnections int    `json:"max_connections"`
}
type principal struct {
	LastReset   *time.Time `json:"last_reset_at"`
	ClientLabel string     `json:"client_label"`
	InboundTag  string     `json:"inbound_tag"`
	Protocol    string     `json:"protocol"`
	Uplink      int64      `json:"uplink"`
	Downlink    int64      `json:"downlink"`
	rule
	Alias string             `json:"alias"`
	Geo   *classify.Location `json:"geo,omitempty"`
	Used  int64              `json:"used"`
	First *time.Time         `json:"first_at"`
	Last  *time.Time         `json:"last_at"`
}

func (x rule) valid() bool {
	if x.ResetDays < 0 || x.ResetDays > 365 || x.Kind != "user" && x.ResetDays != 0 || len([]rune(x.Note)) > 120 || len([]rune(x.Tags)) > 96 || strings.IndexFunc(x.Note+x.Tags, unicode.IsControl) >= 0 {
		return false
	}
	if x.Mode != "allow" && x.Mode != "block" && x.Mode != "normal" {
		return false
	}
	if x.Kind == "ip" {
		ip, err := netip.ParseAddr(x.Subject)
		return err == nil && ip.Zone() == "" && ip.Unmap().String() == x.Subject && x.Quota == 0 && x.Expiry == 0 && x.MaxIPs == 0 && x.MaxConnections == 0
	}
	if x.Kind != "user" || x.Mode == "allow" || len(x.Subject) != 32 || strings.ToLower(x.Subject) != x.Subject {
		return false
	}
	_, err := hex.DecodeString(x.Subject)
	return err == nil && x.validLimits()
}

func (x rule) validLimits() bool {
	return x.ResetDays >= 0 && x.ResetDays <= 365 && x.Quota >= 0 && x.Quota <= 9_000_000_000_000_000 && x.Expiry >= 0 && x.Expiry < 253402300800 && x.MaxIPs >= 0 && x.MaxIPs <= 100000 && x.MaxConnections >= 0 && x.MaxConnections <= 10000000
}

func (s *Server) compiled(ctx context.Context, id uuid.UUID) (meter.Policy, error) {
	_ = advancePeriodicResets(ctx, s.db)
	p := meter.Policy{Users: map[string]meter.UserLimit{}, Allowed: map[string]bool{}, Blocked: map[string]bool{}}
	rows, err := s.db.Query(ctx, `SELECT a.kind,a.subject,a.mode,a.expiry,a.max_ips,a.max_connections,
 a.quota>0 AND coalesce(t.usage,0)-a.baseline>=(a.quota+1)/2 FROM control.access a LEFT JOIN traffic.subjects t USING(node_id,kind,subject)
 WHERE a.node_id=$1 AND (a.mode<>'normal' OR a.quota>0 OR a.expiry>0 OR a.max_ips>0 OR a.max_connections>0)
 UNION ALL
 SELECT DISTINCT 'user',b.pseudonym,CASE WHEN u.enabled THEN 'normal' ELSE 'block' END,
 u.expiry,u.max_ips,u.max_connections,u.quota>0 AND totals.used-u.baseline>=(u.quota+1)/2
 FROM control.user_bindings b JOIN control.users u ON u.id=b.user_id
 CROSS JOIN LATERAL (`+userTotalsSQL+`) totals
 WHERE b.node_id=$1 AND b.pseudonym<>''`, id)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, key, mode string
		var u meter.UserLimit
		if err = rows.Scan(&kind, &key, &mode, &u.Expiry, &u.MaxIPs, &u.MaxConnections, &u.Exhausted); err != nil {
			return p, err
		}
		if kind == "ip" {
			if mode == "block" {
				p.Blocked[key] = true
			} else if mode == "allow" {
				p.Allowed[key] = true
			}
		} else {
			u.Disabled = mode == "block"
			p.Users[key] = mergeLimits(p.Users[key], u)
		}
	}
	return p, rows.Err()
}

func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	node, ok := nodeParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if r.Method == "GET" {
		s.listSubjects(w, r, node)
		return
	}
	var input struct {
		rule
		Reset        bool `json:"reset"`
		ConfirmAllow bool `json:"confirm_allow"`
	}
	if !decode(w, r, &input) {
		return
	}
	if !input.valid() || input.Reset && input.Kind != "user" || input.Mode == "allow" && !input.ConfirmAllow {
		fail(w, 400, "请检查对象、限制范围和白名单确认")
		return
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var enabled bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL FROM control.nodes WHERE id=$1 FOR UPDATE", node).Scan(&enabled); err != nil {
			return err
		}
		if !enabled {
			return errToken
		}
		var used, up, down, n int64
		err := tx.QueryRow(ctx, `SELECT coalesce(t.usage,0),coalesce(t.uplink,0),coalesce(t.downlink,0)
  FROM (SELECT 1) seed LEFT JOIN traffic.subjects t ON t.node_id=$1 AND t.kind=$2 AND t.subject=$3
  WHERE $2='ip' OR t.subject IS NOT NULL
   OR EXISTS(SELECT 1 FROM control.node_clients WHERE node_id=$1 AND user_id=$3)
   OR EXISTS(SELECT 1 FROM control.user_bindings WHERE node_id=$1 AND pseudonym=$3)`, node, input.Kind, input.Subject).Scan(&used, &up, &down)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM control.access WHERE node_id=$1 AND (kind,subject)<>($2,$3)`, node, input.Kind, input.Subject).Scan(&n); err != nil {
			return err
		}
		if n >= 8192 {
			return errConflict
		}
		action := "policy"
		if input.Reset {
			action = "reset_usage"
			result, err := tx.Exec(ctx, `UPDATE control.access SET baseline=$3,baseline_up=$4,baseline_down=$5,last_reset_at=now() WHERE node_id=$1 AND kind='user' AND subject=$2`, node, input.Subject, used, up, down)
			if err != nil {
				return err
			}
			if result.RowsAffected() == 0 {
				return pgx.ErrNoRows
			}
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO control.access(node_id,kind,subject,note,tags,mode,quota,expiry,max_ips,max_connections,reset_days,last_reset_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,CASE WHEN $11>0 THEN now() END) ON CONFLICT(node_id,kind,subject) DO UPDATE SET
 note=EXCLUDED.note,tags=EXCLUDED.tags,mode=EXCLUDED.mode,quota=EXCLUDED.quota,
 expiry=EXCLUDED.expiry,max_ips=EXCLUDED.max_ips,max_connections=EXCLUDED.max_connections,
 reset_days=EXCLUDED.reset_days,last_reset_at=CASE WHEN EXCLUDED.reset_days>0 THEN coalesce(control.access.last_reset_at,now()) END`,
				node, input.Kind, input.Subject, input.Note, input.Tags, input.Mode, input.Quota, input.Expiry, input.MaxIPs, input.MaxConnections, input.ResetDays)
			if err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES($1,$2)", node, action)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errToken) || errors.Is(err, errConflict) {
		fail(w, 409, "对象不可用或已达策略上限，重置前需先保存用户策略")
		return
	}
	if err != nil {
		fail(w, 503, "策略保存失败")
		return
	}
	reply(w, 202, map[string]any{"status": "saved"})
}

func (s *Server) listSubjects(w http.ResponseWriter, r *http.Request, node uuid.UUID) {
	ctx := r.Context()
	kind, q := r.URL.Query().Get("kind"), r.URL.Query().Get("q")
	if kind != "ip" && kind != "user" || len(q) > 512 {
		fail(w, 400, "筛选无效")
		return
	}
	_ = advancePeriodicResets(ctx, s.db)
	rows, err := s.db.Query(ctx, `WITH clients AS (
 SELECT node_id,'user'::text kind,user_id subject,min(label) label,min(inbound_tag) inbound_tag,min(protocol) protocol
 FROM control.node_clients WHERE node_id=$1 AND $2='user' GROUP BY node_id,user_id
 )
 SELECT s.subject,coalesce(s.mode,'normal'),coalesce(s.note,''),coalesce(s.tags,''),
 coalesce(s.quota,0),coalesce(s.expiry,0),coalesce(s.max_ips,0),coalesce(s.max_connections,0),
 greatest(coalesce(s.usage,0)-coalesce(s.baseline,0),0),s.first_at,s.last_at,coalesce(i.alias,''),
 coalesce(s.reset_days,0),s.last_reset_at,coalesce(s.label,''),coalesce(s.inbound_tag,''),coalesce(s.protocol,''),
 greatest(coalesce(s.uplink,0)-coalesce(s.baseline_up,0),0),greatest(coalesce(s.downlink,0)-coalesce(s.baseline_down,0),0)
 FROM (SELECT * FROM traffic.subjects t FULL JOIN control.access a USING(node_id,kind,subject)
 FULL JOIN clients USING(node_id,kind,subject) WHERE node_id=$1 AND kind=$2) s
 LEFT JOIN control.identities i ON i.node_id=s.node_id AND i.user_id=s.subject AND s.kind='user'
 WHERE strpos(lower(concat_ws(' ',s.subject,s.note,s.tags,i.alias,s.label,s.inbound_tag)),lower($3))>0
 ORDER BY (s.mode IS NOT NULL) DESC,s.last_at DESC NULLS LAST,s.subject LIMIT 501`, node, kind, q)
	if err != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	items := []principal{}
	for rows.Next() {
		v := principal{rule: rule{Kind: kind}}
		if err = rows.Scan(&v.Subject, &v.Mode, &v.Note, &v.Tags, &v.Quota, &v.Expiry, &v.MaxIPs, &v.MaxConnections, &v.Used, &v.First, &v.Last, &v.Alias, &v.ResetDays, &v.LastReset, &v.ClientLabel, &v.InboundTag, &v.Protocol, &v.Uplink, &v.Downlink); err != nil {
			rows.Close()
			fail(w, 503, "对象读取失败")
			return
		}
		v.Used = bidirectional(v.Used)
		v.Uplink = bidirectional(v.Uplink)
		v.Downlink = bidirectional(v.Downlink)
		items = append(items, v)
	}
	rows.Close()
	if rows.Err() != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	// IP subjects carry their current offline location so the panel can show
	// ownership even for entries stored before the database existed.
	if kind == "ip" && s.rules != nil {
		if cur := s.rules.current.Load(); cur != nil && cur.HasLocations() {
			for i := range items {
				if loc := cur.Locate(items[i].Subject); loc != (classify.Location{}) {
					l := loc
					items[i].Geo = &l
				}
			}
		}
	}
	p, err := s.compiled(ctx, node)
	if err != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	var applied bool
	err = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM traffic.cursors c JOIN control.nodes n ON c.node_id=n.id
 WHERE c.node_id=$1 AND n.token_sha IS NOT NULL AND c.policy=$2 AND c.observed_at>now()-interval '5 seconds')`, node, p.Hash()).Scan(&applied)
	if err != nil {
		fail(w, 503, "无法读取生效状态")
		return
	}
	reply(w, 200, map[string]any{"items": items[:min(500, len(items))], "more": len(items) > 500, "applied": applied, "allowlist": len(p.Allowed) > 0})
}

func positiveMin[T ~int | ~int64](a, b T) T {
	if a == 0 || b > 0 && b < a {
		return b
	}
	return a
}

func mergeLimits(a, b meter.UserLimit) meter.UserLimit {
	return meter.UserLimit{
		Disabled: a.Disabled || b.Disabled, Exhausted: a.Exhausted || b.Exhausted,
		Expiry: positiveMin(a.Expiry, b.Expiry), MaxIPs: positiveMin(a.MaxIPs, b.MaxIPs),
		MaxConnections: positiveMin(a.MaxConnections, b.MaxConnections),
	}
}

// One metered subject may appear on several inbounds. Deduplicate before
// summing, while keeping equal pseudonyms on different nodes separate.
const userTotalsSQL = `SELECT coalesce(sum(t.usage),0)::bigint used,
 coalesce(sum(t.uplink),0)::bigint up,coalesce(sum(t.downlink),0)::bigint down
 FROM (SELECT DISTINCT node_id,pseudonym FROM control.user_bindings
 WHERE user_id=u.id AND pseudonym<>'') subjects
 JOIN traffic.subjects t ON t.node_id=subjects.node_id AND t.kind='user' AND t.subject=subjects.pseudonym`

const resetUserSQL = `UPDATE control.users u SET (baseline,baseline_up,baseline_down)=(` + userTotalsSQL + `),
 last_reset_at=now(),updated_at=now() WHERE `

const resetDueSQL = `reset_days>0 AND last_reset_at IS NOT NULL AND last_reset_at+reset_days*interval '1 day'<=now()`

func advancePeriodicResets(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `WITH reset_access AS (
 UPDATE control.access a SET (baseline,baseline_up,baseline_down)=(
 SELECT coalesce(max(usage),0),coalesce(max(uplink),0),coalesce(max(downlink),0)
 FROM traffic.subjects WHERE node_id=a.node_id AND kind='user' AND subject=a.subject),
 last_reset_at=now() WHERE kind='user' AND `+resetDueSQL+`)
 `+resetUserSQL+resetDueSQL)
	return err
}
