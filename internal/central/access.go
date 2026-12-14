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
	"xraynexus/internal/classify"
	"xraynexus/internal/meter"
)

type rule struct {
	Kind           string `json:"kind"`
	Subject        string `json:"subject"`
	Mode           string `json:"mode"`
	Note           string `json:"note"`
	Tags           string `json:"tags"`
	Quota          int64  `json:"quota"`
	Expiry         int64  `json:"expiry"`
	MaxIPs         int    `json:"max_ips"`
	MaxConnections int    `json:"max_connections"`
}
type principal struct {
	rule
	Alias string             `json:"alias"`
	Geo   *classify.Location `json:"geo,omitempty"`
	Used  int64              `json:"used"`
	First *time.Time         `json:"first_at"`
	Last  *time.Time         `json:"last_at"`
}

func (x rule) valid() bool {
	if len([]rune(x.Note)) > 120 || len([]rune(x.Tags)) > 96 || strings.IndexFunc(x.Note+x.Tags, unicode.IsControl) >= 0 {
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
	return err == nil && x.Quota >= 0 && x.Quota <= 9_000_000_000_000_000 && x.Expiry >= 0 && x.Expiry < 253402300800 && x.MaxIPs >= 0 && x.MaxIPs <= 100000 && x.MaxConnections >= 0 && x.MaxConnections <= 10000000
}

func (s *Server) compiled(ctx context.Context, id uuid.UUID) (meter.Policy, error) {
	p := meter.Policy{Users: map[string]meter.UserLimit{}, Allowed: map[string]bool{}, Blocked: map[string]bool{}}
	rows, err := s.db.Query(ctx, `SELECT a.kind,a.subject,a.mode,a.expiry,a.max_ips,a.max_connections,
 a.quota>0 AND coalesce(t.usage,0)-a.baseline>=a.quota FROM control.access a LEFT JOIN traffic.subjects t USING(node_id,kind,subject)
 WHERE a.node_id=$1 AND (a.mode<>'normal' OR a.quota>0 OR a.expiry>0 OR a.max_ips>0 OR a.max_connections>0)`, id)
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
			p.Users[key] = u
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
		var used, n int64
		err := tx.QueryRow(ctx, "SELECT usage FROM traffic.subjects WHERE node_id=$1 AND kind=$2 AND subject=$3", node, input.Kind, input.Subject).Scan(&used)
		if err != nil && !(errors.Is(err, pgx.ErrNoRows) && input.Kind == "ip") {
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
			result, err := tx.Exec(ctx, `UPDATE control.access SET baseline=$3 WHERE node_id=$1 AND kind='user' AND subject=$2`, node, input.Subject, used)
			if err != nil {
				return err
			}
			if result.RowsAffected() == 0 {
				return pgx.ErrNoRows
			}
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO control.access(node_id,kind,subject,note,tags,mode,quota,expiry,max_ips,max_connections)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(node_id,kind,subject) DO UPDATE SET
 note=EXCLUDED.note,tags=EXCLUDED.tags,mode=EXCLUDED.mode,quota=EXCLUDED.quota,
 expiry=EXCLUDED.expiry,max_ips=EXCLUDED.max_ips,max_connections=EXCLUDED.max_connections`,
				node, input.Kind, input.Subject, input.Note, input.Tags, input.Mode, input.Quota, input.Expiry, input.MaxIPs, input.MaxConnections)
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
	// Alias is the administrator-linked identity for a node-local user
	// pseudonym; unlinked subjects report an empty alias. Identities only
	// exist for user subjects, so IP rows never match the join.
	rows, err := s.db.Query(ctx, `SELECT s.subject,coalesce(s.mode,'normal'),coalesce(s.note,''),coalesce(s.tags,''),
 coalesce(s.quota,0),coalesce(s.expiry,0),coalesce(s.max_ips,0),coalesce(s.max_connections,0),
 greatest(coalesce(s.usage,0)-coalesce(s.baseline,0),0),s.first_at,s.last_at,coalesce(i.alias,'')
 FROM (SELECT * FROM traffic.subjects t FULL JOIN control.access a USING(node_id,kind,subject)
 WHERE node_id=$1 AND kind=$2) s
 LEFT JOIN control.identities i ON i.node_id=s.node_id AND i.user_id=s.subject AND s.kind='user'
 WHERE strpos(lower(concat_ws(' ',s.subject,s.note,s.tags)),lower($3))>0
 ORDER BY (s.mode IS NOT NULL) DESC,s.last_at DESC NULLS LAST,s.subject LIMIT 501`, node, kind, q)
	if err != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	items := []principal{}
	for rows.Next() {
		v := principal{rule: rule{Kind: kind}}
		if err = rows.Scan(&v.Subject, &v.Mode, &v.Note, &v.Tags, &v.Quota, &v.Expiry, &v.MaxIPs, &v.MaxConnections, &v.Used, &v.First, &v.Last, &v.Alias); err != nil {
			rows.Close()
			fail(w, 503, "对象读取失败")
			return
		}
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
		if cur := s.rules.current.Load(); cur != nil && cur.LocationCount() > 0 {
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
