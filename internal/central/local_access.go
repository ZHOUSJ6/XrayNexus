//go:build standalone

package central

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"xraynexus/internal/classify"
	"xraynexus/internal/meter"
	"xraynexus/internal/share"
)

// A pseudonym shared across multiple inbounds counts once per user.
const localUserTotals = `WITH totals AS (
 SELECT b.user_id,sum(t.usage) used,sum(t.uplink) up,sum(t.downlink) down
 FROM (SELECT DISTINCT user_id,node_id,pseudonym FROM user_bindings WHERE pseudonym<>'') b
 JOIN traffic_subjects t ON t.node_id=b.node_id AND t.kind='user' AND t.subject=b.pseudonym
 GROUP BY b.user_id
) `

const localResetUser = localUserTotals + `UPDATE users AS u SET (baseline,baseline_up,baseline_down)=(
 SELECT coalesce(used,0),coalesce(up,0),coalesce(down,0) FROM (SELECT 1) LEFT JOIN totals ON user_id=u.id),
 last_reset_at=unixepoch(),updated_at=unixepoch() WHERE `

func advanceLocalPeriodicResets(ctx context.Context, tx *sql.Tx) error {
	const due = `reset_days>0 AND last_reset_at+reset_days*86400<=unixepoch()`
	if _, err := tx.ExecContext(ctx, `UPDATE access AS a SET (baseline,baseline_up,baseline_down)=(
 SELECT coalesce(max(usage),0),coalesce(max(uplink),0),coalesce(max(downlink),0)
 FROM traffic_subjects WHERE node_id=a.node_id AND kind='user' AND subject=a.subject),
 last_reset_at=unixepoch() WHERE kind='user' AND `+due); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, localResetUser+due)
	return err
}

func localMillis(v *int64) *time.Time {
	if v == nil {
		return nil
	}
	at := time.UnixMilli(*v).UTC()
	return &at
}

func localSeconds(v *int64) *time.Time {
	if v == nil {
		return nil
	}
	at := time.Unix(*v, 0).UTC()
	return &at
}

func (s *localServer) localCompiledPolicy(ctx context.Context) (meter.Policy, error) {
	p := meter.Policy{Users: map[string]meter.UserLimit{}, Allowed: map[string]bool{}, Blocked: map[string]bool{}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	if err = advanceLocalPeriodicResets(ctx, tx); err != nil {
		return p, err
	}
	rows, err := tx.QueryContext(ctx, localUserTotals+`SELECT a.kind,a.subject,a.mode,a.expiry,a.max_ips,a.max_connections,
 a.quota>0 AND coalesce(t.usage,0)-a.baseline>=(a.quota+1)/2 FROM access a LEFT JOIN traffic_subjects t USING(node_id,kind,subject)
 WHERE a.node_id=?1 AND (a.mode<>'normal' OR a.quota>0 OR a.expiry>0 OR a.max_ips>0 OR a.max_connections>0)
 UNION ALL
 SELECT DISTINCT 'user',b.pseudonym,CASE WHEN u.enabled THEN 'normal' ELSE 'block' END,
 u.expiry,u.max_ips,u.max_connections,u.quota>0 AND coalesce(totals.used,0)-u.baseline>=(u.quota+1)/2
 FROM user_bindings b JOIN users u ON u.id=b.user_id
 LEFT JOIN totals ON totals.user_id=u.id
 WHERE b.node_id=?1 AND b.pseudonym<>''`, s.node)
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
	if err = rows.Err(); err != nil {
		return p, err
	}
	return p, tx.Commit()
}

func (s *localServer) localAccess(w http.ResponseWriter, r *http.Request) {
	node := s.node
	ctx := r.Context()
	if r.Method == "GET" {
		s.listLocalSubjects(w, r)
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
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		var used, up, down, n int64
		err := tx.QueryRowContext(ctx, `SELECT coalesce(t.usage,0),coalesce(t.uplink,0),coalesce(t.downlink,0)
  FROM (SELECT 1) seed LEFT JOIN traffic_subjects t ON t.node_id=?1 AND t.kind=?2 AND t.subject=?3
  WHERE ?2='ip' OR t.subject IS NOT NULL
   OR EXISTS(SELECT 1 FROM node_clients WHERE node_id=?1 AND user_id=?3)
   OR EXISTS(SELECT 1 FROM user_bindings WHERE node_id=?1 AND pseudonym=?3)`, node, input.Kind, input.Subject).Scan(&used, &up, &down)
		if err != nil {
			return err
		}
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM access WHERE node_id=?1 AND (kind,subject)<>(?2,?3)`, node, input.Kind, input.Subject).Scan(&n); err != nil {
			return err
		}
		if n >= 8192 {
			return errConflict
		}
		action := "policy"
		if input.Reset {
			action = "reset_usage"
			result, err := tx.ExecContext(ctx, `UPDATE access SET baseline=?3,baseline_up=?4,baseline_down=?5,last_reset_at=unixepoch() WHERE node_id=?1 AND kind='user' AND subject=?2`, node, input.Subject, used, up, down)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n == 0 {
				return sql.ErrNoRows
			}
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO access(node_id,kind,subject,note,tags,mode,quota,expiry,max_ips,max_connections,reset_days,last_reset_at)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,CASE WHEN ?11>0 THEN unixepoch() END) ON CONFLICT(node_id,kind,subject) DO UPDATE SET
 note=EXCLUDED.note,tags=EXCLUDED.tags,mode=EXCLUDED.mode,quota=EXCLUDED.quota,
 expiry=EXCLUDED.expiry,max_ips=EXCLUDED.max_ips,max_connections=EXCLUDED.max_connections,
 reset_days=EXCLUDED.reset_days,last_reset_at=CASE WHEN EXCLUDED.reset_days>0 THEN coalesce(access.last_reset_at,unixepoch()) END`,
				node, input.Kind, input.Subject, input.Note, input.Tags, input.Mode, input.Quota, input.Expiry, input.MaxIPs, input.MaxConnections, input.ResetDays)
			if err != nil {
				return err
			}
		}
		return s.localAudit(ctx, tx, action)
	})
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, errConflict) {
		fail(w, 409, "对象不可用或已达策略上限，重置前需先保存用户策略")
		return
	}
	if err != nil {
		fail(w, 503, "策略保存失败")
		return
	}
	reply(w, 202, map[string]any{"status": "saved"})
}

func (s *localServer) listLocalSubjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	kind, q := r.URL.Query().Get("kind"), r.URL.Query().Get("q")
	if kind != "ip" && kind != "user" || len(q) > 512 {
		fail(w, 400, "筛选无效")
		return
	}
	node := s.node
	p, err := s.localCompiledPolicy(ctx)
	if err != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	rows, err := s.db.QueryContext(ctx, `WITH clients AS (
 SELECT user_id subject,min(label) label,min(inbound_tag) inbound_tag,min(protocol) protocol
 FROM node_clients WHERE node_id=?1 AND ?2='user' GROUP BY user_id
 ), subjects AS (
 SELECT subject FROM traffic_subjects WHERE node_id=?1 AND kind=?2
 UNION SELECT subject FROM access WHERE node_id=?1 AND kind=?2
 UNION SELECT subject FROM clients
 )
 SELECT s.subject,coalesce(a.mode,'normal'),coalesce(a.note,''),coalesce(a.tags,''),
 coalesce(a.quota,0),coalesce(a.expiry,0),coalesce(a.max_ips,0),coalesce(a.max_connections,0),
 max(coalesce(t.usage,0)-coalesce(a.baseline,0),0),t.first_ms,t.last_ms,coalesce(i.alias,''),
 coalesce(a.reset_days,0),a.last_reset_at,coalesce(c.label,''),coalesce(c.inbound_tag,''),coalesce(c.protocol,''),
 max(coalesce(t.uplink,0)-coalesce(a.baseline_up,0),0),max(coalesce(t.downlink,0)-coalesce(a.baseline_down,0),0)
 FROM subjects s
 LEFT JOIN traffic_subjects t ON t.node_id=?1 AND t.kind=?2 AND t.subject=s.subject
 LEFT JOIN access a ON a.node_id=?1 AND a.kind=?2 AND a.subject=s.subject
 LEFT JOIN clients c ON c.subject=s.subject
 LEFT JOIN identities i ON i.node_id=?1 AND i.user_id=s.subject AND ?2='user'
 WHERE ?3='' OR instr(lower(concat_ws(' ',s.subject,a.note,a.tags,i.alias,c.label,c.inbound_tag)),lower(?3))>0
 ORDER BY (a.mode IS NOT NULL) DESC,t.last_ms DESC NULLS LAST,s.subject LIMIT 501`, node, kind, q)
	if err != nil {
		fail(w, 503, "策略读取失败")
		return
	}
	items := []principal{}
	for rows.Next() {
		v := principal{rule: rule{Kind: kind}}
		var first, last, reset *int64
		if err = rows.Scan(&v.Subject, &v.Mode, &v.Note, &v.Tags, &v.Quota, &v.Expiry, &v.MaxIPs, &v.MaxConnections, &v.Used, &first, &last, &v.Alias, &v.ResetDays, &reset, &v.ClientLabel, &v.InboundTag, &v.Protocol, &v.Uplink, &v.Downlink); err != nil {
			rows.Close()
			fail(w, 503, "对象读取失败")
			return
		}
		v.Used = bidirectional(v.Used)
		v.Uplink = bidirectional(v.Uplink)
		v.Downlink = bidirectional(v.Downlink)
		v.First, v.Last, v.LastReset = localMillis(first), localMillis(last), localSeconds(reset)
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
	var applied bool
	now := time.Now().UnixMilli()
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM traffic_cursors WHERE node_id=? AND policy=? AND observed_ms>? AND observed_ms<=?)`, node, p.Hash(), now-5000, now+2000).Scan(&applied)
	if err != nil {
		fail(w, 503, "无法读取生效状态")
		return
	}
	reply(w, 200, map[string]any{"items": items[:min(500, len(items))], "more": len(items) > 500, "applied": applied, "allowlist": len(p.Allowed) > 0})
}

func (s *localServer) localFleet(w http.ResponseWriter, r *http.Request) {
	id := s.node
	var input struct {
		PublicHost *string `json:"public_host"`
		Role       string  `json:"role"`
		User       string  `json:"user"`
		Alias      string  `json:"alias"`
		Confirm    bool    `json:"confirm"`
	}
	if !decode(w, r, &input) {
		return
	}
	action := "identity"
	if input.PublicHost != nil {
		if input.Role != "" || input.User != "" || input.Alias != "" {
			fail(w, 400, "请单独修改公网地址")
			return
		}
		action = "host"
		*input.PublicHost = strings.TrimSpace(*input.PublicHost)
		if *input.PublicHost != "" {
			host, err := share.ValidateHost(*input.PublicHost)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			*input.PublicHost = host
		}
	}
	input.Alias = strings.TrimSpace(input.Alias)
	if !input.Confirm || input.Role != "" || (action == "identity" && (input.User == "" || len(input.Alias) > 96 || strings.IndexFunc(input.Alias, unicode.IsControl) >= 0)) {
		fail(w, 400, "请确认节点角色或关联账号")
		return
	}
	ctx := r.Context()
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		if action == "host" {
			if _, err := tx.ExecContext(ctx, "UPDATE traffic_meta SET public_host=? WHERE singleton=1", *input.PublicHost); err != nil {
				return err
			}
		} else if input.Alias == "" {
			if _, err := tx.ExecContext(ctx, "DELETE FROM identities WHERE node_id=?1 AND user_id=?2", id, input.User); err != nil {
				return err
			}
		} else {
			var user string
			if err := tx.QueryRowContext(ctx, `INSERT INTO identities(node_id,user_id,alias)
    SELECT ?1,?2,?3 WHERE EXISTS(
     SELECT 1 FROM traffic_subjects WHERE node_id=?1 AND kind='user' AND subject=?2
     UNION ALL SELECT 1 FROM node_clients WHERE node_id=?1 AND user_id=?2
     UNION ALL SELECT 1 FROM user_bindings WHERE node_id=?1 AND pseudonym=?2
    )
    ON CONFLICT(node_id,user_id) DO UPDATE SET alias=excluded.alias RETURNING user_id`, id, input.User, input.Alias).Scan(&user); err != nil {
				return err
			}
		}
		return s.localAudit(ctx, tx, action)
	})
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 409, "节点不可用或没有该用户的上报记录")
		return
	}
	if err != nil {
		fail(w, 503, "无法保存节点设置")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
