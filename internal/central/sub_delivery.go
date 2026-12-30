package central

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/share"
	"xraynexus/internal/xconfig"
)

type subscriber struct {
	enabled                       bool
	label                         string
	secret                        userSecret
	up, down, used, quota, expiry int64
}

func (u subscriber) blocked(now int64) bool {
	return u.expiry > 0 && u.expiry <= now || u.quota > 0 && u.used >= u.quota
}

func (s *Server) subscriber(ctx context.Context, tx pgx.Tx, sub *dynamicSub) (subscriber, error) {
	var u subscriber
	if sub.UserID == "" {
		return u, nil
	}
	id, err := uuid.Parse(sub.UserID)
	if err != nil {
		return u, err
	}
	var sealed []byte
	err = tx.QueryRow(ctx, `SELECT u.enabled,coalesce(nullif(u.email,''),u.name),u.secret_ciphertext,u.quota,u.expiry,
 greatest(t.up-u.baseline_up,0),greatest(t.down-u.baseline_down,0),greatest(t.used-u.baseline,0)
 FROM control.users u CROSS JOIN LATERAL (`+userTotalsSQL+`) t WHERE u.id=$1`, id).Scan(&u.enabled, &u.label, &sealed, &u.quota, &u.expiry, &u.up, &u.down, &u.used)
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
	rows, err := tx.Query(ctx, `SELECT node_id,inbound_tag FROM control.user_bindings WHERE user_id=$1 ORDER BY node_id,inbound_tag`, id)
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

func (s *Server) resolveEntries(ctx context.Context, tx pgx.Tx, sub dynamicSub, u subscriber, preview bool) ([]share.NodeEntry, []share.SkipWarning, error) {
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
		err := tx.QueryRow(ctx, `SELECT n.name,n.public_host,m.applied,coalesce(c.revision,0),c.ciphertext
   FROM control.nodes n LEFT JOIN control.managed m ON m.node_id=n.id
   LEFT JOIN LATERAL (SELECT revision,ciphertext FROM control.configs
    WHERE node_id=n.id AND (revision=m.applied OR ($2 AND m.applied IS NULL))
    ORDER BY revision DESC LIMIT 1) c ON true
   WHERE n.id=$1 AND n.token_sha IS NOT NULL`, k.node, preview).Scan(&name, &host, &applied, &rev, &sealed)
		warn := func(reason string) { warnings = append(warnings, share.SkipWarning{Node: name, Reason: reason}) }
		if errors.Is(err, pgx.ErrNoRows) {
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
		meta, err := loadInboundMeta(ctx, tx, k.node)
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

func (r *Rules) subscriptionRoutes() (opts share.RenderOptions) {
	if r != nil {
		set := r.current.Load()
		opts.Ads.Suffix, opts.Ads.Full = set.AdDomains()
		opts.Mainland.Suffix, opts.Mainland.Full, opts.MainlandIP = set.MainlandRoutes()
	}
	return opts
}

func (rules *Rules) deliveryOptions(r *http.Request, target string) share.RenderOptions {
	if target == "html" {
		return share.RenderOptions{Target: "xray", MetadataOnly: true}
	}
	var opts share.RenderOptions
	if target == "singbox" || target == "xray" {
		opts = rules.subscriptionRoutes()
	}
	opts.Target, opts.UDP, opts.XrayNode = target, true, r.URL.Query().Get("node")
	return opts
}

func (rules *Rules) renderSub(ctx context.Context, sub dynamicSub, entries []share.NodeEntry, opts share.RenderOptions) (share.RenderResult, error) {
	o := sub.Options
	opts.ProfileName = sub.Name
	opts.Include, opts.Exclude = o.Include, o.Exclude
	opts.UDP, opts.Sort = o.UDP, o.Sort
	if o.Emoji && rules != nil {
		opts.CountryByHost = subscriptionCountries(ctx, rules.current.Load(), entries, net.DefaultResolver)
	}
	return share.Render(entries, opts)
}

func (s *Server) previewSub(w http.ResponseWriter, r *http.Request, sub dynamicSub, target string) {
	ctx := r.Context()
	if target == "" {
		target = sub.Options.DefaultTarget
	}
	if target == "auto" {
		target = "base64"
	}
	var entries []share.NodeEntry
	var warnings []share.SkipWarning
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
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

func subscriptionTarget(r *http.Request, o subOptions) string {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return ""
	}
	target := q.Get("target")
	if target == "" {
		target = q.Get("format")
	}
	ua, accept := r.UserAgent(), r.Header.Get("Accept")
	if target == "" {
		if !q.Has("node") && o.AllowPortal && share.DetectTarget(ua, accept, "", true) == "html" {
			return "html"
		}
		target = o.DefaultTarget
	}
	target = share.DetectTarget(ua, accept, target, false)
	if target == "html" && !o.AllowPortal {
		return ""
	}
	if q.Has("node") && (target != "xray" || len(q["node"]) != 1 || q.Get("node") == "") {
		return ""
	}
	return target
}

func attachment(filename string) string {
	fallback := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r) {
			return r
		}
		return '_'
	}, filename)
	escaped := strings.ReplaceAll(url.QueryEscape(filename), "+", "%20")
	return `attachment; filename="` + fallback + `"; filename*=UTF-8''` + escaped
}

func (s *Server) consumeDynamic(w http.ResponseWriter, r *http.Request, digest []byte) bool {
	ctx := r.Context()
	var sub dynamicSub
	var expires *time.Time
	err := s.db.QueryRow(ctx, `SELECT id,name,coalesce(user_id::text,''),targets,options,expires_at FROM control.dynamic_subscriptions
 WHERE token_sha=$1 AND token_sha IS NOT NULL AND (expires_at IS NULL OR expires_at>now())`, digest).Scan(&sub.ID, &sub.Name, &sub.UserID, &sub.Targets, &sub.Options, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	target := subscriptionTarget(r, sub.Options)
	if err != nil || target == "" {
		http.NotFound(w, r)
		return true
	}
	if sub.UserID != "" {
		_ = advancePeriodicResets(ctx, s.db)
	}
	var u subscriber
	var entries []share.NodeEntry
	var warnings []share.SkipWarning
	var blocked bool
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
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
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Cache-Control", "no-store")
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
