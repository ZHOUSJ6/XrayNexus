package central

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/classify"
)

const (
	// DefaultGeoIPURL is the managed GeoIP source preloaded into control.geoip.
	DefaultGeoIPURL = "https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat"
	// DefaultGeoSiteURL is the managed geosite source preloaded into
	// control.geoip next to the GeoIP one.
	DefaultGeoSiteURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	// maxGeoIPBytes caps one downloaded database at 64 MiB.
	maxGeoIPBytes = 64 << 20
	// maxChecksumBytes caps one downloaded checksum file at 4 KiB.
	maxChecksumBytes = 4 << 10
	// geoIPAdvisoryLock serializes database publication between central
	// replicas, next to the migration (…111), retention (…112) and alert
	// (…113) locks.
	geoIPAdvisoryLock int64 = 791834115
)

var errGeoIPBusy = errors.New("GeoIP 正在更新，请稍后重试")

// sameRules compares rule lists; classify.Rule is comparable, so plain
// element equality decides whether the download must recompile.
func sameRules(a, b []classify.Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// isPublicIP accepts only global unicast addresses: never private, loopback,
// link-local, multicast, unspecified or CGNAT space.
func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// validateGeoIPURL accepts only a plain HTTPS .dat direct link: no userinfo,
// query, fragment or oversized URL. An IP-literal host must be public, unless
// tests explicitly allow loopback. Non-literal hosts are re-checked per
// connection by the dialer.
func validateGeoIPURL(raw string, allowLoopback bool) (string, error) {
	if raw == "" || len(raw) > 512 {
		return "", errors.New("更新源地址无效")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("更新源地址无法解析")
	}
	if u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Hostname() == "" || !strings.HasSuffix(strings.ToLower(u.Path), ".dat") {
		return "", errors.New("更新源必须是 HTTPS 的 .dat 直链")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if !(allowLoopback && ip.IsLoopback()) && !isPublicIP(ip) {
			return "", errors.New("更新源地址不是公网 IP")
		}
	}
	return raw, nil
}

// geoIPDialContext resolves each host itself and dials only addresses that
// pass the public-IP policy, so a redirect to another host cannot turn the
// download into a probe of internal networks.
func geoIPDialContext(allowLoopback bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("拨号地址无效: %w", err)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("更新源域名解析失败: %w", err)
		}
		var approved []netip.Addr
		for _, ip := range ips {
			a := ip.Unmap()
			if (allowLoopback && a.IsLoopback()) || isPublicIP(a) {
				approved = append(approved, a)
			}
		}
		if len(approved) == 0 {
			return nil, errors.New("更新源解析到非公网地址，已拒绝连接")
		}
		var last error
		for _, ip := range approved {
			conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return conn, nil
			}
			last = e
		}
		return nil, last
	}
}

// geoIPCheckRedirect allows at most five hops and refuses any hop that leaves
// HTTPS or carries credentials; the dialer still validates every target host.
func geoIPCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("已停止跟随重定向")
	}
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return errors.New("重定向目标不是安全的 HTTPS 地址")
	}
	return nil
}

// geoIPClient builds the download client: TLS 1.2+, SSRF-guarded dialing and
// a bounded redirect policy.
func geoIPClient(allowLoopback bool) *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			DialContext:     geoIPDialContext(allowLoopback),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: geoIPCheckRedirect,
	}
}

// parseSHA256Sum reads the first field of the first line of a .sha256sum file
// ("<hex>  geoip.dat") and accepts only a strict 64-character lowercase hex
// digest.
func parseSHA256Sum(body []byte) (string, error) {
	line, _, _ := bytes.Cut(body, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return "", errors.New("校验和文件无效")
	}
	sum := strings.ToLower(fields[0])
	if len(sum) != 64 || strings.IndexFunc(sum, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
	}) >= 0 {
		return "", errors.New("校验和文件无效")
	}
	return sum, nil
}

// geoIPGet performs one bounded GET: an independent deadline, a 200 status and
// a strict size limit on the body.
func geoIPGet(ctx context.Context, client *http.Client, timeout time.Duration, raw string, limit int64, what string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, fmt.Errorf("%s下载失败: %w", what, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s下载失败: %w", what, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s下载返回 %d", what, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s下载失败: %w", what, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s超过大小限制", what)
	}
	return data, nil
}

// fetchVerifiedDat downloads one rule library: its published checksum first,
// a skip when the loaded copy already matches, then the size- and
// checksum-verified payload itself. It never compiles, so it serves the
// GeoIP and the geosite pipeline alike.
func fetchVerifiedDat(ctx context.Context, client *http.Client, sourceURL, currentSHA string, currentLoaded, allowLoopback bool, what string) (data []byte, sha string, unchanged bool, err error) {
	sourceURL, err = validateGeoIPURL(sourceURL, allowLoopback)
	if err != nil {
		return nil, "", false, err
	}
	checksum, err := geoIPGet(ctx, client, 15*time.Second, sourceURL+".sha256sum", maxChecksumBytes, "校验和")
	if err != nil {
		return nil, "", false, err
	}
	wantSHA, err := parseSHA256Sum(checksum)
	if err != nil {
		return nil, "", false, err
	}
	if wantSHA == currentSHA && currentLoaded {
		return nil, "", true, nil
	}
	data, err = geoIPGet(ctx, client, 90*time.Second, sourceURL, maxGeoIPBytes, what)
	if err != nil {
		return nil, "", false, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != wantSHA {
		return nil, "", false, errors.New(what + "校验和不匹配")
	}
	return data, wantSHA, false, nil
}

// fetchAndCompileGeoIP downloads and verifies one GeoIP database and proves
// it compiles with live rules. It runs without r.mu so a slow download never
// blocks rule edits.
func fetchAndCompileGeoIP(ctx context.Context, client *http.Client, sourceURL, currentSHA string, currentLoaded, allowLoopback bool, curRules []classify.Rule, sitesBytes []byte) (data []byte, sha string, set *classify.Set, unchanged bool, err error) {
	data, sha, unchanged, err = fetchVerifiedDat(ctx, client, sourceURL, currentSHA, currentLoaded, allowLoopback, "归属库")
	if err != nil || unchanged {
		return nil, "", nil, unchanged, err
	}
	set, err = classify.Compile(curRules, sitesBytes, data)
	if err != nil {
		return nil, "", nil, false, fmt.Errorf("归属库编译失败: %w", err)
	}
	if set.LocationCount() <= 0 {
		return nil, "", nil, false, errors.New("归属库没有可用网段")
	}
	return data, sha, set, false, nil
}

// UpdateGeoIP runs one managed refresh of every side that is not mounted
// from a local file: single-flight, download and verify without holding mu,
// then publish the compiled set and the database row together. Failures only
// touch last_error.
func (r *Rules) UpdateGeoIP(ctx context.Context) (bool, error) {
	if r.geo != "" && r.sites != "" {
		return false, errors.New("已挂载本地规则库，未启用在线更新")
	}
	if !r.updating.CompareAndSwap(false, true) {
		return false, errGeoIPBusy
	}
	defer r.updating.Store(false)
	return r.runGeoIPUpdate(ctx)
}

// runGeoIPUpdate is the update body once the single-flight slot is held. It
// refreshes the managed geoip.dat and geosite.dat sources in one pass so
// both sides are always published against one compiled set: download and
// verify without holding mu, compile the combined result, then write the
// updated columns and the serving set together. Failures only touch
// last_error.
func (r *Rules) runGeoIPUpdate(ctx context.Context) (bool, error) {
	if r.db == nil {
		return false, errors.New("数据库不可用")
	}
	managedGeo, managedSites := r.geo == "", r.sites == ""
	if !managedGeo && !managedSites {
		return false, errors.New("已挂载本地规则库，未启用在线更新")
	}
	var sourceURL, siteURL string
	if err := r.db.QueryRow(ctx, "SELECT source_url,geosite_url FROM control.geoip WHERE singleton").Scan(&sourceURL, &siteURL); err != nil {
		return false, r.failGeoIP(err)
	}
	// The "unchanged" decision compares against the in-memory copy so every
	// replica converges on what it actually serves, not just what the row says.
	r.mu.Lock()
	currentSHA, currentSitesSHA := r.geoSHA, r.sitesSHA
	r.mu.Unlock()
	cur := r.current.Load()
	currentLoaded := cur.LocationCount() > 0 && currentSHA != ""
	currentSitesLoaded := cur.SiteCount() > 0 && currentSitesSHA != ""
	client := r.httpClient
	if client == nil {
		client = geoIPClient(r.allowTestLoopback)
	}
	var geoBytes, sitesBytes []byte
	var geoSHA, sitesSHA string
	geoChanged, sitesChanged := false, false
	if managedGeo {
		data, sha, unchanged, err := fetchVerifiedDat(ctx, client, sourceURL, currentSHA, currentLoaded, r.allowTestLoopback, "归属库")
		if err != nil {
			return false, r.failGeoIP(err)
		}
		if !unchanged {
			geoBytes, geoSHA, geoChanged = data, sha, true
		}
	}
	if managedSites {
		data, sha, unchanged, err := fetchVerifiedDat(ctx, client, siteURL, currentSitesSHA, currentSitesLoaded, r.allowTestLoopback, "站点库")
		if err != nil {
			return false, r.failGeoIP(err)
		}
		if !unchanged {
			sitesBytes, sitesSHA, sitesChanged = data, sha, true
		}
	}
	if !geoChanged && !sitesChanged {
		if _, err := r.db.Exec(ctx, "UPDATE control.geoip SET last_checked_at=now(), last_error='' WHERE singleton"); err != nil {
			return false, err
		}
		return false, nil
	}
	var err error
	if geoBytes == nil {
		if geoBytes, err = r.geoSource(ctx); err != nil {
			return false, r.failGeoIP(err)
		}
	}
	if sitesBytes == nil {
		if sitesBytes, err = r.sitesSource(ctx); err != nil {
			return false, r.failGeoIP(err)
		}
	}
	// Prove the combined result compiles and each updated side carries data
	// before touching the database or the serving set.
	curRules := r.current.Load().Rules
	set, err := classify.Compile(curRules, sitesBytes, geoBytes)
	if err != nil {
		return false, r.failGeoIP(err)
	}
	if geoChanged && set.LocationCount() <= 0 {
		return false, r.failGeoIP(errors.New("归属库没有可用网段"))
	}
	if sitesChanged && set.SiteCount() <= 0 {
		return false, r.failGeoIP(errors.New("站点库没有可用站点"))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur := r.current.Load(); !sameRules(cur.Rules, set.Rules) {
		// Rules changed while downloading; recompile once against the latest
		// set so publication never rolls a rule edit back.
		if set, err = classify.Compile(cur.Rules, sitesBytes, geoBytes); err != nil {
			return false, r.failGeoIP(err)
		}
	}
	err = pgx.BeginFunc(ctx, r.db, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", geoIPAdvisoryLock).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return errGeoIPBusy
		}
		if geoChanged && sitesChanged {
			_, err := tx.Exec(ctx, "UPDATE control.geoip SET data=$1,sha256=$2,entries=$3,updated_at=now(),geosite_data=$4,geosite_sha256=$5,geosite_entries=$6,geosite_updated_at=now(),last_checked_at=now(),last_error='' WHERE singleton", geoBytes, geoSHA, set.LocationCount(), sitesBytes, sitesSHA, set.SiteCount())
			return err
		}
		if geoChanged {
			_, err := tx.Exec(ctx, "UPDATE control.geoip SET data=$1,sha256=$2,entries=$3,updated_at=now(),last_checked_at=now(),last_error='' WHERE singleton", geoBytes, geoSHA, set.LocationCount())
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE control.geoip SET geosite_data=$1,geosite_sha256=$2,geosite_entries=$3,geosite_updated_at=now(),last_checked_at=now(),last_error='' WHERE singleton", sitesBytes, sitesSHA, set.SiteCount())
		return err
	})
	if err != nil {
		return false, r.failGeoIP(err)
	}
	r.geoPrevVersion = r.current.Load().Version
	if geoChanged {
		r.geoSHA = geoSHA
	}
	if sitesChanged {
		r.sitesSHA = sitesSHA
	}
	r.current.Store(set)
	return true, nil
}

// failGeoIP records a short sanitized failure for the status endpoint on a
// context of its own — the update context may already be cancelled — and
// never records plain contention as a failure.
func (r *Rules) failGeoIP(err error) error {
	if errors.Is(err, errGeoIPBusy) {
		return err
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = strings.ToValidUTF8(msg[:200], "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, e := r.db.Exec(ctx, "UPDATE control.geoip SET last_checked_at=now(), last_error=$1 WHERE singleton", msg); e != nil {
		log.Print("geoip: cannot record update failure")
	}
	return err
}

// serviceContext returns the long-lived context for HTTP-triggered updates:
// the scheduler's context once RunGeoIPUpdater started, else Background.
func (r *Rules) serviceContext() context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.serviceCtx != nil {
		return r.serviceCtx
	}
	return context.Background()
}

// RunGeoIPUpdater drives the scheduled managed updates until shutdown. With
// both library files mounted locally or NEXUS_GEOIP_AUTO=false it makes no
// outbound requests at all.
func (r *Rules) RunGeoIPUpdater(ctx context.Context, db *pgxpool.Pool) {
	r.mu.Lock()
	r.serviceCtx = ctx
	r.mu.Unlock()
	if r.geo != "" && r.sites != "" || r.envDisabled || db == nil {
		return
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay := r.geoIPCheck(ctx)
		timer.Reset(delay)
	}
}

// geoIPCheck runs one schedule pass: a failed first fetch retries after ten
// minutes, otherwise the configured interval decides. A side is still on its
// first fetch until its own timestamp exists and a local mount never counts.
// It never blocks shutdown — every operation runs on the cancellable service
// context.
func (r *Rules) geoIPCheck(ctx context.Context) time.Duration {
	var auto bool
	var hours int
	var updated, siteUpdated, checked *time.Time
	err := r.db.QueryRow(ctx, "SELECT auto_update,interval_hours,updated_at,geosite_updated_at,last_checked_at FROM control.geoip WHERE singleton").Scan(&auto, &hours, &updated, &siteUpdated, &checked)
	if err != nil {
		log.Print("geoip schedule check failed, will retry")
		return 10 * time.Minute
	}
	if !auto {
		return time.Hour
	}
	firstFetch := r.geo == "" && updated == nil || r.sites == "" && siteUpdated == nil
	due := false
	if firstFetch {
		due = checked == nil || time.Since(*checked) >= 10*time.Minute
	} else {
		due = checked == nil || time.Since(*checked) >= time.Duration(hours)*time.Hour
	}
	if !due {
		if firstFetch {
			return 10 * time.Minute
		}
		return time.Hour
	}
	workCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if _, err := r.UpdateGeoIP(workCtx); err != nil && !errors.Is(err, errGeoIPBusy) {
		log.Print("geoip scheduled update failed, will retry")
		if firstFetch {
			return 10 * time.Minute
		}
	}
	return time.Hour
}

// GeoIPStatus is the /api/v1/geoip payload: what is serving now plus the
// persisted schedule, one block for the GeoIP database and one for geosite.
type GeoIPStatus struct {
	Mode             string          `json:"mode"`
	Loaded           bool            `json:"loaded"`
	Format           string          `json:"format"`
	Entries          int             `json:"entries"`
	SHA256           string          `json:"sha256"`
	GeositeMode      string          `json:"geosite_mode"`
	GeositeLoaded    bool            `json:"geosite_loaded"`
	GeositeEntries   int             `json:"geosite_entries"`
	GeositeSHA256    string          `json:"geosite_sha256"`
	GeositeURL       string          `json:"geosite_url"`
	GeositeUpdatedAt *time.Time      `json:"geosite_updated_at"`
	AutoUpdate       bool            `json:"auto_update"`
	IntervalHours    int             `json:"interval_hours"`
	SourceURL        string          `json:"source_url"`
	UpdatedAt        *time.Time      `json:"updated_at"`
	LastCheckedAt    *time.Time      `json:"last_checked_at"`
	LastError        string          `json:"last_error"`
	Updating         bool            `json:"updating"`
	EnvDisabled      bool            `json:"env_disabled"`
	Backfilling      bool            `json:"backfilling"`
	LastBackfill     *BackfillResult `json:"last_backfill,omitempty"`
}

// geoipStatus merges the in-memory serving state with the persisted row.
func (s *Server) geoipStatus(ctx context.Context) (GeoIPStatus, error) {
	cur := s.rules.current.Load()
	st := GeoIPStatus{
		Mode:           "managed",
		Loaded:         cur.LocationCount() > 0,
		Format:         cur.LocationFormat(),
		Entries:        cur.LocationCount(),
		GeositeMode:    "managed",
		GeositeLoaded:  cur.SiteCount() > 0,
		GeositeEntries: cur.SiteCount(),
		Updating:       s.rules.updating.Load(),
		EnvDisabled:    s.rules.envDisabled,
	}
	if s.rules.geo != "" {
		st.Mode = "local"
	}
	if s.rules.sites != "" {
		st.GeositeMode = "local"
	}
	s.rules.mu.Lock()
	st.SHA256 = s.rules.geoSHA
	st.GeositeSHA256 = s.rules.sitesSHA
	st.Backfilling = s.rules.backfilling.Load()
	if s.rules.lastBackfill != nil {
		last := *s.rules.lastBackfill
		st.LastBackfill = &last
	}
	s.rules.mu.Unlock()
	err := s.db.QueryRow(ctx, "SELECT auto_update,interval_hours,source_url,updated_at,last_checked_at,last_error,geosite_url,geosite_updated_at FROM control.geoip WHERE singleton").Scan(&st.AutoUpdate, &st.IntervalHours, &st.SourceURL, &st.UpdatedAt, &st.LastCheckedAt, &st.LastError, &st.GeositeURL, &st.GeositeUpdatedAt)
	return st, err
}

func (s *Server) geoip(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		st, err := s.geoipStatus(r.Context())
		if err != nil {
			fail(w, 503, "暂时无法读取 GeoIP 状态")
			return
		}
		reply(w, 200, st)
		return
	}
	var input struct {
		Action        string  `json:"action"`
		AutoUpdate    *bool   `json:"auto_update"`
		IntervalHours int     `json:"interval_hours"`
		SourceURL     string  `json:"source_url"`
		GeositeURL    *string `json:"geosite_url"`
		Confirm       bool    `json:"confirm"`
	}
	if !decodeLimit(w, r, &input, 64<<10) {
		return
	}
	switch input.Action {
	case "save":
		if s.rules.geo != "" && s.rules.sites != "" {
			fail(w, 400, "已挂载本地规则库，不支持托管更新")
			return
		}
		if input.IntervalHours < 24 || input.IntervalHours > 720 {
			fail(w, 400, "更新周期需为 24 到 720 小时")
			return
		}
		sourceURL := strings.TrimSpace(input.SourceURL)
		if sourceURL == "" {
			sourceURL = DefaultGeoIPURL
		} else if _, err := validateGeoIPURL(sourceURL, false); err != nil {
			fail(w, 400, "更新源必须是 HTTPS 的 .dat 直链")
			return
		}
		// Omitted keeps the persisted geosite source; an empty string resets
		// it to the built-in default.
		var siteURL any
		if input.GeositeURL != nil {
			trimmed := strings.TrimSpace(*input.GeositeURL)
			if trimmed == "" {
				siteURL = DefaultGeoSiteURL
			} else if _, err := validateGeoIPURL(trimmed, false); err != nil {
				fail(w, 400, "更新源必须是 HTTPS 的 .dat 直链")
				return
			} else {
				siteURL = trimmed
			}
		}
		if _, err := s.db.Exec(r.Context(), "UPDATE control.geoip SET auto_update=coalesce($1,auto_update),interval_hours=$2,source_url=$3,geosite_url=coalesce($4,geosite_url) WHERE singleton", input.AutoUpdate, input.IntervalHours, sourceURL, siteURL); err != nil {
			fail(w, 503, "GeoIP 设置保存失败")
			return
		}
	case "update":
		if s.rules.geo != "" && s.rules.sites != "" {
			fail(w, 400, "已挂载本地规则库，不支持托管更新")
			return
		}
		// Claim the single-flight slot here so concurrent triggers cannot each
		// spawn an update; the download runs on the long-lived service context
		// with its own deadline, outside this request's 10-second budget.
		if s.rules.updating.CompareAndSwap(false, true) {
			ctx, cancel := context.WithTimeout(s.rules.serviceContext(), 3*time.Minute)
			go func() {
				defer cancel()
				defer s.rules.updating.Store(false)
				_, _ = s.rules.runGeoIPUpdate(ctx)
			}()
		}
		for deadline := time.Now().Add(1500 * time.Millisecond); s.rules.updating.Load() && time.Now().Before(deadline); {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	case "backfill":
		// Historical backfill also serves deployments that mount local GeoIP/
		// geosite files, so unlike save/update it never hits the local-mount
		// interception. Rewriting history stays explicit: an admin must send
		// confirm=true, a running rule update defers it, and the heavy work
		// runs single-flight on the long-lived service context while this
		// request waits up to three seconds for small libraries.
		if !input.Confirm {
			fail(w, 400, "请确认后再补全历史记录")
			return
		}
		if s.rules.updating.Load() {
			fail(w, 409, "规则库正在更新，请等待更新完成后再补全历史")
			return
		}
		if s.rules.backfilling.CompareAndSwap(false, true) {
			ctx, cancel := context.WithTimeout(s.rules.serviceContext(), 5*time.Minute)
			go func() {
				defer cancel()
				defer s.rules.backfilling.Store(false)
				s.rules.runBackfill(ctx)
			}()
		}
		for deadline := time.Now().Add(3 * time.Second); s.rules.backfilling.Load() && time.Now().Before(deadline); {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	default:
		fail(w, 400, "action 无效")
		return
	}
	st, err := s.geoipStatus(r.Context())
	if err != nil {
		fail(w, 503, "暂时无法读取 GeoIP 状态")
		return
	}
	reply(w, 200, st)
}
