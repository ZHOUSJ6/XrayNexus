//go:build standalone

package central

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"

	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"xraynexus/internal/classify"
	"xraynexus/internal/hoststats"
	"xraynexus/internal/meter"
	"xraynexus/internal/share"
	"xraynexus/internal/supervisor"
)

type localFixture struct {
	*localServer
	t       *testing.T
	opts    LocalServerOptions
	handler http.Handler
	cookie  *http.Cookie
	prefix  string
}

type localPayload = map[string]any

const localSubject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newLocalFixture(t *testing.T) *localFixture {
	t.Helper()
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	opts := LocalServerOptions{State: state, Files: fstest.MapFS{}, AdminPassword: randomKey(), ConfigKey: strings.Repeat("ab", 32), NodeToken: "nx_" + randomKey(), ControlToken: "nc_" + randomKey()}
	s, err := NewLocalServer(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	f := &localFixture{localServer: s, t: t, opts: opts, handler: s.Handler(), prefix: "nodes/" + s.node.String() + "/"}
	t.Cleanup(func() { f.Close() })
	f.cookie = f.call("login", localPayload{"password": opts.AdminPassword}, 200).Result().Cookies()[0]
	return f
}

func (f *localFixture) call(path string, body any, want int, headers ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	method := "GET"
	var raw []byte
	if body != nil {
		method = "POST"
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	if !strings.HasPrefix(path, "/") {
		path = "/api/v1/" + path
	}
	r := httptest.NewRequestWithContext(f.t.Context(), method, "http://127.0.0.1"+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	switch path {
	case "/api/v2/control":
		r.Header.Set("Authorization", "Bearer "+f.opts.ControlToken)
	case "/api/v2/batches", "/api/v2/system":
		r.Header.Set("Authorization", "Bearer "+f.opts.NodeToken)
	default:
		if strings.HasPrefix(path, "/api/v1/") {
			r.Header.Set("X-Nexus-Request", "console")
			if f.cookie != nil {
				r.AddCookie(f.cookie)
			}
		}
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatalf("%s %s returned %d, expected %d", method, strings.Split(path, "?")[0], w.Code, want)
	}
	if strings.HasPrefix(path, "/sub/") && (w.Header().Get("X-Robots-Tag") != "noindex, nofollow" || want == 404 && w.Body.String() != "404 page not found\n") {
		f.t.Fatal("subscription disclosed server details")
	}
	return w
}

func localDecodeTest[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *localFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *localFixture) report(r supervisor.Report) supervisor.Job {
	f.t.Helper()
	r.State = "running"
	job := localDecodeTest[supervisor.Job](f.t, f.call("/api/v2/control", r, 200))
	if job.Policy == nil {
		f.t.Fatal("missing policy")
	}
	return job
}

func localBatch(user, policy string) meter.Batch {
	now := time.Now().UnixMilli()
	return meter.Batch{Epoch: strings.Repeat("b", 32), Seq: 1, At: now, Policy: policy, Flows: []meter.Sample{
		{ID: 1, Started: now - 150, Up: 10, Down: 30, Labels: meter.Labels{Source: "192.0.2.1", Target: "198.51.100.3", Network: "tcp", User: user, Inbound: "in"}},
		{ID: 2, Started: now - 50, Up: 2, Down: 8, Labels: meter.Labels{Source: "192.0.2.1", Target: "198.51.100.4", Network: "tcp", User: user, Inbound: "in"}},
	}}
}

func stubLocalIP(t *testing.T, detect func(string) string) {
	old := detectLocalPublicIP
	detectLocalPublicIP = detect
	t.Cleanup(func() { detectLocalPublicIP = old })
}

func TestStandalonePublicIP(t *testing.T) {
	stubLocalIP(t, func(device string) string {
		if device == "eth0" {
			return "192.0.2.4"
		}
		return "192.0.2.1"
	})
	f := newLocalFixture(t)
	check := func(want string) {
		t.Helper()
		var got string
		if err := f.db.QueryRow("SELECT public_host FROM traffic_meta WHERE singleton=1").Scan(&got); err != nil || got != want {
			t.Fatalf("host %q, want %q: %v", got, want, err)
		}
	}
	set := func(host string) {
		t.Helper()
		f.call(f.prefix+"fleet", localPayload{"public_host": host, "confirm": true}, 204)
	}
	check("192.0.2.1")
	sample := publicIPSample()
	for _, tc := range []struct {
		path   string
		body   any
		status int
	}{
		{"/api/v2/system", sample, 204},
		{"/api/v2/control", supervisor.Report{State: "running"}, 200},
		{"/api/v2/batches", localBatch(localSubject, ""), 200},
	} {
		for _, host := range []string{"", "manual.test", ""} {
			set(host)
			f.call(tc.path, tc.body, tc.status, hoststats.PublicIPHeader, "::ffff:203.0.113.8")
			if host == "" {
				check("203.0.113.8")
			} else {
				check(host)
			}
		}
	}
	set("")
	f.call("/api/v2/system", sample, 204, hoststats.PublicIPHeader, "10.0.0.1")
	check("192.0.2.4")
	set("manual.test")
	if err := f.initTraffic(); err != nil {
		t.Fatal(err)
	}
	check("manual.test")
}

func TestStandaloneManagementUpgrade(t *testing.T) {
	stubLocalIP(t, func(string) string { return "" })
	f := newLocalFixture(t)
	f.call("/api/v2/batches", localBatch(localSubject, ""), 200)
	f.exec("DROP TABLE traffic_subjects")
	f.exec("ALTER TABLE traffic_meta DROP COLUMN public_host")
	f.exec("DROP TABLE operations")
	f.exec(`CREATE TABLE operations(id INTEGER PRIMARY KEY,node_id TEXT NOT NULL,
 action TEXT NOT NULL CHECK(action IN ('config','apply','start','host')),at INTEGER NOT NULL,
 epoch TEXT,flow_id INTEGER,expires_at INTEGER,outcome TEXT,revision INTEGER)`)
	f.exec("CREATE INDEX operations_node ON operations(node_id)")
	f.exec("CREATE UNIQUE INDEX one_core_command ON operations(node_id) WHERE outcome='queued'")
	f.exec(`INSERT INTO operations(id,node_id,action,at,expires_at,outcome,revision)
 VALUES(42,?,'apply',100,120,'queued',7)`, f.node)
	for range 2 {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		s, err := NewLocalServer(t.Context(), f.opts)
		if err != nil {
			t.Fatal(err)
		}
		f.localServer = s
		var ok bool
		err = s.db.QueryRow(`SELECT
   (SELECT public_host FROM traffic_meta)='' AND
   (SELECT count(*) FROM traffic_subjects WHERE usage=50 AND uplink=12 AND downlink=38)=2 AND
   (SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('operations_node','one_core_command'))=2 AND
   EXISTS(SELECT 1 FROM operations WHERE id=42 AND outcome='queued' AND revision=7)`).Scan(&ok)
		if err != nil || !ok {
			t.Fatal("migration lost data or indexes", err)
		}
	}
	if _, err := f.db.Exec(`INSERT INTO operations(node_id,action,at,outcome) VALUES(?,'start',200,'queued')`, f.node); err == nil {
		t.Fatal("duplicate queued command accepted")
	}
	f.exec(`INSERT INTO operations(node_id,action,at) VALUES(?,'host',210)`, f.node)
	snap, err := f.localSnapshot(t.Context(), "24h", nil, time.UTC)
	f.exec(`INSERT INTO operations(node_id,action,at) VALUES(?,'inbound_meta',220)`, f.node)
	if err != nil || len(snap.Operations) != 2 || snap.Operations[0].Action != "host" || snap.Operations[1].At.Unix() != 100 || snap.Operations[1].Outcome == nil || *snap.Operations[1].Outcome != "expired" {
		t.Fatal("invalid operation history", err)
	}
}

func TestStandalonePolicyAndAnalysis(t *testing.T) {
	f := newLocalFixture(t)
	access, fleet := f.prefix+"access", f.prefix+"fleet"
	session := f.cookie
	f.cookie = nil
	for _, path := range []string{access, fleet, "users", "keygen", "subscriptions", f.prefix + "subscriptions"} {
		f.call(path, localPayload{}, 401)
	}
	f.cookie = session
	f.call("nodes/"+uuid.NewString()+"/access?kind=user", nil, 404)
	f.call(fleet, localPayload{"role": "relay", "confirm": true}, 400)
	f.call(fleet, localPayload{"public_host": "https://bad", "confirm": true}, 400)
	f.call(fleet, localPayload{"public_host": "edge.test"}, 400)
	f.call(fleet, localPayload{"public_host": "edge.test", "confirm": true}, 204)
	f.call(access, localPayload{"kind": "user", "subject": localSubject, "mode": "block"}, 409)
	c := supervisor.ClientBinding{InboundTag: "in", UserID: localSubject, Protocol: "vless", Label: "alice@test"}
	f.call("/api/v2/control", supervisor.Report{State: "running", Clients: []supervisor.ClientBinding{c, c}}, 400)
	clients := []supervisor.ClientBinding{c}
	for i := 1; i < 100; i++ {
		other := c
		other.ClientIndex = i
		other.UserID = fmt.Sprintf("%032x", i)
		other.Label = "other"
		clients = append(clients, other)
	}
	fp := strings.Repeat("f", 64)
	f.report(supervisor.Report{Fingerprint: fp, Clients: clients})
	type accessView struct {
		Items              []principal
		Applied, Allowlist bool
	}
	list := func() accessView {
		return localDecodeTest[accessView](t, f.call(access+"?kind=user&q=Alice", nil, 200))
	}
	if v := list(); len(v.Items) != 1 || v.Items[0].ClientLabel != c.Label || v.Items[0].First != nil || v.Applied {
		t.Fatal("pre-traffic client unavailable", v)
	}
	f.call(access, localPayload{"kind": "user", "subject": localSubject, "mode": "block", "max_ips": 2, "max_connections": 4}, 202)
	ip := localPayload{"kind": "ip", "subject": "192.0.2.1", "mode": "allow", "note": "home-address"}
	f.call(access, ip, 400)
	ip["confirm_allow"] = true
	f.call(access, ip, 202)
	p := f.report(supervisor.Report{Fingerprint: fp}).Policy
	if !p.Users[localSubject].Disabled || p.Users[localSubject].MaxIPs != 2 || p.Users[localSubject].MaxConnections != 4 || !p.Allowed["192.0.2.1"] {
		t.Fatal("missing applied limits")
	}
	b := localBatch(localSubject, p.Hash())
	f.call("/api/v2/batches", b, 200)
	f.call("/api/v2/batches", b, 200)
	if v := list(); !v.Applied || !v.Allowlist || len(v.Items) != 1 || v.Items[0].Used != 100 || v.Items[0].Uplink != 24 || v.Items[0].Downlink != 76 || v.Items[0].First.UnixMilli() != b.Flows[0].Started {
		t.Fatal("incorrect subject usage", v)
	}
	live := func() string {
		v := localDecodeTest[struct{ Nodes []liveNode }](t, f.call("live", nil, 200))
		if len(v.Nodes) != 1 || len(v.Nodes[0].Flows) != 2 {
			t.Fatal("missing live flows")
		}
		return v.Nodes[0].Flows[0].UserLabel
	}
	if live() != c.Label {
		t.Fatal("client label missing")
	}
	f.call(fleet, localPayload{"user": localSubject, "alias": "AliceAlias", "confirm": true}, 204)
	if live() != "AliceAlias" {
		t.Fatal("alias must override client label")
	}
	snap := localDecodeTest[Snapshot](t, f.call("overview", nil, 200))
	if len(snap.Nodes) != 1 || snap.Nodes[0].PublicHost != "edge.test" || snap.Operations[0].Action != "identity" {
		t.Fatal("overview metadata missing")
	}
	path := "analysis?group=identity,user_id,source_ip,node&q=192.0.2.1"
	result := localDecodeTest[analysisResult](t, f.call(path, nil, 200))
	if len(result.Rows) != 1 || result.Rows[0].Keys[0] != "AliceAlias" || result.UserLabels[localSubject] != "AliceAlias" || result.IPNotes["192.0.2.1"] != "home-address" || result.Up != 24 || result.Down != 76 {
		t.Fatal("analysis mismatch", result)
	}
	filtered := localDecodeTest[analysisResult](t, f.call("analysis?group=user_id&f.identity=AliceAlias", nil, 200))
	if filtered.Starts != 2 {
		t.Fatal("identity filter")
	}
	masked := f.call(path+"&format=masked", nil, 200).Body.String()
	if !strings.Contains(masked, "hidden-") || strings.Contains(masked, localSubject) || strings.Contains(masked, "AliceAlias") || strings.Contains(masked, "192.0.2.1") || strings.Contains(masked, "home-address") {
		t.Fatal("unmasked export")
	}
	f.exec("UPDATE traffic_cursors SET observed_ms=observed_ms-10000")
	if list().Applied {
		t.Fatal("stale policy acknowledgement")
	}
	f.call(access, localPayload{"kind": "user", "mode": "normal", "subject": localSubject, "quota": 100, "reset_days": 1}, 202)
	ip["mode"] = "block"
	f.call(access, ip, 202)
	p = f.report(supervisor.Report{Fingerprint: fp}).Policy
	if p.Users[localSubject].Disabled || !p.Users[localSubject].Exhausted || !p.Blocked["192.0.2.1"] {
		t.Fatal("quota or block lost")
	}
	f.exec("UPDATE access SET last_reset_at=unixepoch()-86401 WHERE kind='user'")
	if v := list(); v.Items[0].Used != 0 || v.Items[0].Uplink != 0 || v.Items[0].Downlink != 0 || v.Items[0].LastReset == nil {
		t.Fatal("scheduled reset failed", v)
	}
	b.Seq++
	b.At = time.Now().UnixMilli()
	b.Flows[0].Up += 5
	f.call("/api/v2/batches", b, 200)
	if list().Items[0].Used != 10 {
		t.Fatal("incorrect incremental accounting")
	}
	f.call(access, localPayload{"kind": "user", "mode": "normal", "subject": localSubject, "reset": true}, 202)
	if list().Items[0].Used != 0 {
		t.Fatal("manual reset failed")
	}
	f.call(fleet, localPayload{"user": localSubject, "alias": "", "confirm": true}, 204)
	f.report(supervisor.Report{Fingerprint: strings.Repeat("e", 64)})
	all := localDecodeTest[accessView](t, f.call(access+"?kind=user", nil, 200))
	if len(all.Items) != 1 || all.Items[0].ClientLabel != "" || all.Items[0].Alias != "" {
		t.Fatal("stale client directory or alias")
	}
}

type localIssued struct {
	ID      uuid.UUID
	Token   string
	Results []syncResult `json:"sync_results"`
}

func (f *localFixture) issue(path string, req localPayload) localIssued {
	f.t.Helper()
	v := localDecodeTest[localIssued](f.t, f.call(path, req, 200))
	if v.ID == uuid.Nil {
		f.t.Fatal("missing object ID")
	}
	return v
}

func (f *localFixture) confirm(job supervisor.Job, clients []supervisor.ClientBinding) supervisor.Job {
	f.t.Helper()
	if job.Action != "apply" || job.Text == "" || job.ID == 0 {
		f.t.Fatal("missing apply job")
	}
	digest := sha256.Sum256([]byte(job.Text))
	return f.report(supervisor.Report{ID: job.ID, Result: "confirmed", Fingerprint: hex.EncodeToString(digest[:]), Clients: clients})
}

func (f *localFixture) checkStorage(secrets ...string) {
	f.t.Helper()
	for _, file := range []string{"nexus.db", "nexus.db-wal"} {
		data, err := os.ReadFile(filepath.Join(f.opts.State, file))
		if err != nil {
			f.t.Fatal(err)
		}
		for _, secret := range secrets {
			if secret == "" || bytes.Contains(data, []byte(secret)) {
				f.t.Fatalf("empty fixture or exposed secret in %s", file)
			}
		}
	}
}

func TestStandaloneUsersAndSubscriptions(t *testing.T) {
	f := newLocalFixture(t)
	f.call("keygen", localPayload{"kind": "uuid", "extra": 1}, 400)
	keys := localDecodeTest[map[string]string](t, f.call("keygen", localPayload{"kind": "reality"}, 200))
	if keys["private_key"] == "" || keys["public_key"] == "" || keys["short_id"] == "" {
		t.Fatal("incomplete REALITY keys")
	}
	f.call(f.prefix+"fleet", localPayload{"public_host": "edge.test", "confirm": true}, 204)
	otherID, clientID, password := uuid.NewString(), uuid.NewString(), randomKey()
	text := fmt.Sprintf(`// private fixture
 {"inbounds":[{"tag":"in","protocol":"vless","port":443,
 "settings":{"decryption":"none","clients":[{"id":"%s","email":"other@test"},
 {"id":"%s","level": 7, /* keep */ "email":"alice@test"}]},
 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
 "privateKey":"%s","serverNames":["example.com"],"shortIds":["%s"],"target":"127.0.0.1:443"}}}],
 "outbounds":[{"protocol":"freedom"}],"advanced": 12345678901234567890}`, otherID, uuid.NewString(), keys["private_key"], keys["short_id"])
	f.call(f.prefix+"configs", localPayload{"save": true, "text": text}, 201, "If-Match", `"0"`)
	f.report(supervisor.Report{})
	target := localPayload{"node_id": f.node, "inbound_tag": "in"}
	f.call("users", localPayload{"action": "create", "name": "foreign", "targets": []localPayload{{"node_id": uuid.New(), "inbound_tag": "in"}}}, 409)
	user := f.issue("users", localPayload{"action": "create", "name": "alice", "email": "alice@test", "uuid": clientID, "password": password, "flow": "xtls-rprx-vision", "quota": 100, "reset_days": 1, "max_ips": 3, "targets": []localPayload{target}, "sync_config": true, "apply": true})
	if len(user.Results) != 1 || !user.Results[0].Applied || user.Results[0].Revision != 2 || user.Results[0].Error != "" {
		t.Fatal("auto-apply", user.Results)
	}
	f.call("users", localPayload{"action": "create", "name": "alice"}, 409)
	f.call(f.prefix+"manager", localPayload{"action": "restart", "confirm": true}, 409)
	checkUsers := func() userView {
		t.Helper()
		w := f.call("users", nil, 200)
		for _, secret := range []string{password, clientID, keys["private_key"], `"password"`, `"uuid"`} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("users exposed secret")
			}
		}
		data := localDecodeTest[struct {
			Users []userView
			Nodes []configNode `json:"node_inbounds"`
		}](t, w)
		if len(data.Users) != 1 || len(data.Nodes) != 1 || data.Nodes[0].PublicHost != "edge.test" || len(data.Nodes[0].Inbounds) != 1 || data.Nodes[0].Inbounds[0].Tag != "in" {
			t.Fatal("wrong users or inbounds")
		}
		u := data.Users[0]
		if u.ID != user.ID || !u.HasPassword || !u.HasUUID || len(u.Bindings) != 1 || u.Bindings[0].Protocol != "vless" {
			t.Fatal("missing user metadata")
		}
		return u
	}
	if u := checkUsers(); u.Flow != "xtls-rprx-vision" || u.Bindings[0].SyncedRevision != 2 {
		t.Fatal("lost sync fields")
	}
	preview := f.call("subscriptions", localPayload{"action": "preview", "user_id": user.ID, "target": "clash"}, 200).Body.String()
	if !strings.Contains(preview, `"count":1`) || !strings.Contains(preview, "预览") || strings.Contains(preview, clientID) || strings.Contains(preview, "://") {
		t.Fatal("preview fallback or credential leakage")
	}
	sub := f.issue("subscriptions", localPayload{"action": "create", "name": "Private", "user_id": user.ID, "options": localPayload{"allow_portal": true, "update_interval": 12}, "days": 30})
	fetch := func(q string, want int, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		return f.call("/sub/"+sub.Token+q, nil, want, headers...)
	}
	if len(sub.Token) != 46 || !strings.HasPrefix(sub.Token, "ns_") || fetch("?target=links", 200).Body.Len() != 0 {
		t.Fatal("invalid token or unapplied export")
	}
	job := f.report(supervisor.Report{})
	for _, piece := range []string{"// private fixture", "/* keep */", `"level": 7`, `"advanced": 12345678901234567890`, clientID, otherID} {
		if !strings.Contains(job.Text, piece) {
			t.Fatal("JSONC edit lost a field or comment")
		}
	}
	clients := []supervisor.ClientBinding{{InboundTag: "in", ClientIndex: 1, Label: "alice@test", Protocol: "vless", UserID: localSubject}}
	confirmed := f.confirm(job, clients)
	if confirmed.Policy.Users[localSubject].MaxIPs != 3 || checkUsers().Bindings[0].Pseudonym != localSubject {
		t.Fatal("label reconciliation failed")
	}
	w := fetch("", 200)
	raw, err := base64.StdEncoding.DecodeString(w.Body.String())
	if err != nil || !strings.Contains(string(raw), "vless://"+clientID+"@edge.test") || strings.Contains(string(raw), otherID) || strings.Contains(string(raw), keys["private_key"]) {
		t.Fatal("wrong base64 delivery")
	}
	if w.Header().Get("Subscription-Userinfo") != share.FormatUserInfo(0, 0, 100, 0) || w.Header().Get("Profile-Title") != share.FormatProfileTitle("Private") || w.Header().Get("Profile-Update-Interval") != "12" {
		t.Fatal("subscription headers")
	}
	for _, tc := range []struct{ query, agent, contains string }{
		{"?target=clash", "", "proxy-groups:"}, {"", "Mihomo", "proxy-groups:"}, {"?format=singbox", "", `"outbounds"`}, {"?target=xray", "", `"outbounds"`},
	} {
		w := fetch(tc.query, 200, "User-Agent", tc.agent)
		if !strings.Contains(w.Body.String(), tc.contains) || !strings.Contains(w.Body.String(), clientID) || strings.Contains(w.Body.String(), otherID) || w.Header().Get("Content-Disposition") == "" {
			t.Fatal("incorrect subscription format", tc.query, tc.agent)
		}
		if tc.contains == `"outbounds"` && !json.Valid(w.Body.Bytes()) {
			t.Fatal("invalid JSON subscription")
		}
	}
	portal := func() string { return fetch("", 200, "User-Agent", "Mozilla/5.0", "Accept", "text/html").Body.String() }
	if page := portal(); !strings.Contains(page, "<svg") || strings.Contains(page, "<script") || strings.Contains(page, "Xray Nexus") || strings.Contains(page, clientID) {
		t.Fatal("unsafe portal")
	}
	fetch("?target=invalid", 404)
	f.call("/sub/ns_bad", nil, 404)
	f.call("/sub/ns_"+randomKey(), nil, 404)
	list := f.call("subscriptions", nil, 200)
	if strings.Contains(list.Body.String(), clientID) || strings.Contains(list.Body.String(), sub.Token) {
		t.Fatal("secret in subscription inventory")
	}
	inventory := localDecodeTest[struct {
		Subscriptions []subView
		Clients       []availableClient `json:"available_clients"`
	}](t, list)
	if len(inventory.Subscriptions) != 1 || !inventory.Subscriptions[0].Active || inventory.Subscriptions[0].NodeCount != 1 || len(inventory.Clients) != 2 {
		t.Fatal("missing exportable clients")
	}
	f.call("sub-templates", nil, 404)
	f.call("sub-templates", localPayload{"action": "create"}, 404)
	templateID := uuid.NewString()
	f.exec("INSERT INTO sub_templates(id,name,target,content,created_at,updated_at) VALUES(?,'legacy','clash','obsolete',0,0)", templateID)
	originalClash := fetch("?target=clash", 200).Body.String()
	for _, previous := range []string{"nodes_only", "mini", "standard", "full", templateID} {
		f.exec("UPDATE dynamic_subscriptions SET options=json_set(options,'$.template',?) WHERE id=?", previous, sub.ID)
		if got := fetch("?target=clash", 200).Body.String(); got != originalClash {
			t.Fatal("old policy changed subscription output", previous)
		}
	}
	if strings.Contains(f.call("subscriptions", nil, 200).Body.String(), `"template"`) {
		t.Fatal("old template in inventory")
	}
	// Only the JSON clients receive the server's GeoSite snapshot.
	geo, err := classify.Compile(classify.Defaults(), buildGeoSiteDat(map[string][]siteDomain{
		"CATEGORY-ADS-ALL": {{2, "ad.qq.com"}, {3, "ads.example.org"}},
		"GEOLOCATION-CN":   {{2, "domestic.example"}},
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.rules.current.Store(geo)
	if !strings.Contains(f.call("subscriptions", nil, 200).Body.String(), `"geosite_ad_count":2`) {
		t.Fatal("missing active GeoSite count")
	}
	if body := fetch("?target=clash", 200).Body.String(); body != originalClash || !strings.Contains(body, DefaultGeoSiteURL) ||
		!strings.Contains(body, "GEOSITE,category-ads-all,REJECT") || !strings.Contains(body, "GEOSITE,cn,DIRECT") {
		t.Fatal("Mihomo must use its own GeoSite database")
	}
	for _, target := range []string{"singbox", "xray"} {
		body := fetch("?target="+target, 200).Body.String()
		if !strings.Contains(body, "ad.qq.com") || !strings.Contains(body, "ads.example.org") || strings.Contains(body, "adservice.google.com") || !strings.Contains(body, "domestic.example") {
			t.Fatal("unexpected GeoSite rules", target)
		}
	}
	if strings.Contains(portal(), "ad.qq.com") {
		t.Fatal("portal includes the domain payload")
	}
	fetch("?target=xray&node=unknown", 404)
	// The same exported host override drives the preview, portal and client profile.
	f.rules.current.Store(subscriptionGeoFixture(t))
	flagged := localPayload{"action": "preview", "target": "clash", "user_id": user.ID, "name": "GeoIP",
		"targets": []localPayload{{"node_id": f.node, "inbound_tag": "in", "host_override": "8.8.8.8"}},
		"options": localPayload{"emoji": true, "allow_portal": true}}
	previewNames := localDecodeTest[struct{ Names []string }](t, f.call("subscriptions", flagged, 200)).Names
	if len(previewNames) != 1 || !strings.HasPrefix(previewNames[0], "🇺🇸 ") {
		t.Fatal("wrong GeoIP preview", previewNames)
	}
	flagged["action"], flagged["id"] = "update", sub.ID
	f.issue("subscriptions", flagged)
	if !strings.Contains(fetch("?target=clash", 200).Body.String(), previewNames[0]) || !strings.Contains(portal(), previewNames[0]) {
		t.Fatal("GeoIP name differs between preview, portal and download")
	}
	f.rules.current.Store(geo)
	// Deliberately point at the other client. A linked user's credentials must override that index.
	target["client_index"] = 0
	f.issue("subscriptions", localPayload{"action": "update", "id": sub.ID, "name": "Changed", "user_id": user.ID, "targets": []localPayload{target}, "options": localPayload{"template": templateID, "allow_portal": true}})
	if body := fetch("?target=clash", 200).Body.String(); !strings.Contains(body, "DOMAIN-SUFFIX,steampowered.com,PROXY") || !strings.Contains(body, clientID) || strings.Contains(body, otherID) {
		t.Fatal("unified rules or explicit user selector")
	}
	legacyPath := f.prefix + "subscriptions"
	legacyReq := localPayload{"action": "links", "name": "legacy", "days": 2, "host": "edge.test", "revision": 2, "selections": []share.Selection{{Inbound: 0, Client: 1}}}
	if !strings.Contains(f.call(legacyPath, legacyReq, 200).Body.String(), clientID) {
		t.Fatal("legacy links")
	}
	legacyReq["action"] = "subscribe"
	legacy := f.issue(legacyPath, legacyReq)
	original := legacy.Token
	legacy = f.issue(legacyPath, localPayload{"action": "rotate_subscription", "id": legacy.ID})
	f.call("/sub/"+original, nil, 404)
	if !strings.Contains(f.call("/sub/"+legacy.Token+"?format=links", nil, 200).Body.String(), clientID) || !strings.Contains(f.call(legacyPath, nil, 200).Body.String(), `"active":true`) {
		t.Fatal("legacy subscription not active")
	}
	if body := f.call("/sub/"+legacy.Token+"?target=clash", nil, 200).Body.String(); !strings.Contains(body, "DOMAIN-SUFFIX,steamcontent.com,DIRECT") || !strings.Contains(body, "GEOSITE,category-ads-all,REJECT") || !strings.Contains(body, clientID) || strings.Contains(body, otherID) {
		t.Fatal("legacy config must apply rules only to authorized picks")
	}
	f.issue(legacyPath, localPayload{"action": "revoke_subscription", "id": legacy.ID})
	f.call("/sub/"+legacy.Token, nil, 404)
	legacy = f.issue(legacyPath, legacyReq)
	var digests int
	if err := f.db.QueryRow("SELECT count(*) FROM dynamic_subscriptions d, subscriptions l WHERE typeof(d.token_sha)='blob' AND length(d.token_sha)=32 AND typeof(l.token_sha)='blob' AND length(l.token_sha)=32").Scan(&digests); err != nil || digests != 1 {
		t.Fatal("token hash storage", err)
	}
	f.checkStorage(clientID, password, keys["private_key"], sub.Token, original, legacy.Token, "// private fixture")
	sync := f.issue("users", localPayload{"action": "sync", "id": user.ID, "apply": true})
	if len(sync.Results) != 1 || !sync.Results[0].Applied || sync.Results[0].Revision != 3 {
		t.Fatal("explicit sync failed")
	}
	f.confirm(f.report(supervisor.Report{}), clients)
	f.call("/sub/"+legacy.Token, nil, 404)
	f.call(legacyPath, legacyReq, 409)
	if !strings.Contains(fetch("?target=links", 200).Body.String(), clientID) {
		t.Fatal("dynamic token lost after apply")
	}
	f.call(f.prefix+"access", localPayload{"kind": "user", "subject": localSubject, "mode": "normal", "max_ips": 1}, 202)
	f.call("/api/v2/batches", localBatch(localSubject, ""), 200)
	p, err := f.localCompiledPolicy(t.Context())
	if err != nil || p.Users[localSubject].MaxIPs != 1 || !p.Users[localSubject].Exhausted {
		t.Fatal("merged policy", err)
	}
	if u := checkUsers(); u.Used != 100 || u.Subscriptions != 1 {
		t.Fatal("usage or subscription count")
	}
	if w := fetch("?target=links", 200); w.Body.Len() != 0 || w.Header().Get("Subscription-Userinfo") != share.FormatUserInfo(24, 76, 100, 0) || !strings.Contains(portal(), "流量已用尽") {
		t.Fatal("quota enforcement")
	}
	f.exec("UPDATE users SET last_reset_at=unixepoch()-86401")
	if w := fetch("?target=links", 200); w.Body.Len() == 0 || w.Header().Get("Subscription-Userinfo") != share.FormatUserInfo(0, 0, 100, 0) {
		t.Fatal("periodic user reset")
	}
	f.exec("UPDATE traffic_subjects SET usage=usage+1,uplink=uplink+1 WHERE kind='user'")
	if checkUsers().Used != 2 {
		t.Fatal("reset repeated too early")
	}
	f.issue("users", localPayload{"action": "reset_usage", "id": user.ID})
	if checkUsers().Used != 0 {
		t.Fatal("manual user reset")
	}
	f.issue("users", localPayload{"action": "toggle", "id": user.ID, "enabled": false})
	fetch("", 404)
	if policy, err := f.localCompiledPolicy(t.Context()); err != nil || !policy.Users[localSubject].Disabled {
		t.Fatal("disabled policy")
	}
	f.issue("users", localPayload{"action": "toggle", "id": user.ID, "enabled": true})
	f.issue("users", localPayload{"action": "update", "id": user.ID, "name": "alice", "email": "alice@test", "expiry": 1})
	if fetch("?target=links", 200).Body.Len() != 0 || !strings.Contains(portal(), "已过期") {
		t.Fatal("expired user")
	}
	f.issue("users", localPayload{"action": "update", "id": user.ID, "name": "alice", "email": "alice@test"})
	old := sub.Token
	sub = f.issue("subscriptions", localPayload{"action": "rotate", "id": sub.ID})
	f.call("/sub/"+old, nil, 404)
	fetch("", 200)
	f.issue("subscriptions", localPayload{"action": "revoke", "id": sub.ID})
	fetch("", 404)
	f.call("subscriptions", localPayload{"action": "rotate", "id": sub.ID}, 404)
	sub = f.issue("subscriptions", localPayload{"action": "create", "name": "expire", "user_id": user.ID, "days": 1})
	f.exec("UPDATE dynamic_subscriptions SET expires_at=unixepoch()-1 WHERE id=?", sub.ID)
	fetch("", 404)
	sub = f.issue("subscriptions", localPayload{"action": "create", "name": "delete", "user_id": user.ID, "targets": []localPayload{target}})
	fetch("", 200)
	f.issue("users", localPayload{"action": "delete", "id": user.ID, "sync_config": true})
	fetch("", 404)
	if err := f.db.QueryRow("SELECT count(*) FROM dynamic_subscriptions WHERE token_sha IS NOT NULL OR user_id IS NOT NULL").Scan(&digests); err != nil || digests != 0 {
		t.Fatal("orphaned subscription", err)
	}
	doc, err := f.loadLocalConfig(t.Context(), f.node, 0)
	if err != nil || strings.Contains(doc.Text, clientID) || !strings.Contains(doc.Text, otherID) {
		t.Fatal("incorrect client removed", err)
	}
	f.exec("PRAGMA wal_checkpoint(FULL)")
	f.checkStorage(clientID, password, keys["private_key"], sub.Token, old, legacy.Token, "// private fixture")
}

func TestStandaloneUnlabelledAndSharedSubjects(t *testing.T) {
	f := newLocalFixture(t)
	id := uuid.NewString()
	text := fmt.Sprintf(`{"inbounds":[{"tag":"a","protocol":"vmess","port":443,"settings":{"clients":[{"id":"%s"}]}},
 {"tag":"b","protocol":"vmess","port":8443,"settings":{"clients":[{"id":"%s","email":"shared"}]}}]}`, id, id)
	f.call(f.prefix+"configs", localPayload{"save": true, "text": text}, 201, "If-Match", `"0"`)
	f.report(supervisor.Report{})
	f.call(f.prefix+"manager", localPayload{"action": "apply", "revision": 1, "confirm": true}, 202)
	job := f.report(supervisor.Report{})
	user := f.issue("users", localPayload{"action": "create", "name": "shared", "uuid": id, "quota": 101, "targets": []localPayload{
		{"node_id": f.node, "inbound_tag": "a"}, {"node_id": f.node, "inbound_tag": "b"},
	}})
	clients := []supervisor.ClientBinding{
		{InboundTag: "a", Protocol: "vmess", UserID: localSubject},
		{InboundTag: "b", Protocol: "vmess", UserID: localSubject, Label: "shared"},
	}
	f.report(supervisor.Report{ID: job.ID, Result: "confirmed", Fingerprint: strings.Repeat("f", 64), Clients: clients})
	binding := func(tag string) string {
		t.Helper()
		var value string
		if err := f.db.QueryRow("SELECT pseudonym FROM user_bindings WHERE user_id=? AND inbound_tag=?", user.ID, tag).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if binding("a") != "" || binding("b") != localSubject {
		t.Fatal("trusted stale client index")
	}
	f.call(f.prefix+"manager", localPayload{"action": "apply", "revision": 1, "confirm": true}, 202)
	f.confirm(f.report(supervisor.Report{Fingerprint: strings.Repeat("f", 64)}), clients)
	if binding("a") != localSubject {
		t.Fatal("verified client not matched")
	}
	f.call("/api/v2/batches", localBatch(localSubject, ""), 200)
	p, err := f.localCompiledPolicy(t.Context())
	if err != nil || p.Users[localSubject].Exhausted {
		t.Fatal("shared subject counted twice", err)
	}
	data := localDecodeTest[struct{ Users []userView }](t, f.call("users", nil, 200))
	if len(data.Users) != 1 || data.Users[0].Used != 100 || len(data.Users[0].Bindings) != 2 {
		t.Fatal("wrong deduplicated totals")
	}
	f.issue("users", localPayload{"action": "reset_usage", "id": user.ID})
	f.exec("UPDATE traffic_subjects SET usage=usage+51,downlink=downlink+51 WHERE kind='user'")
	p, err = f.localCompiledPolicy(t.Context())
	if err != nil || !p.Users[localSubject].Exhausted {
		t.Fatal("post-reset quota missed", err)
	}
}

func TestStandaloneGeoAndAccessLimit(t *testing.T) {
	f := newLocalFixture(t)
	f.call("/api/v2/batches", localBatch(localSubject, ""), 200)
	geo, err := classify.Compile(nil, nil, []byte("cidr,country,region,isp,asn\n192.0.2.0/24,US,,ISP,64500\n198.51.100.0/24,JP,,Other,64501\n"))
	if err != nil {
		t.Fatal(err)
	}
	f.rules.current.Store(geo)
	live := localDecodeTest[struct{ Nodes []liveNode }](t, f.call("live", nil, 200))
	if len(live.Nodes) != 1 || len(live.Nodes[0].Flows) != 2 || live.Nodes[0].Flows[0].SourceGeo.Country != "US" || live.Nodes[0].Flows[0].TargetGeo.Country != "JP" {
		t.Fatal("live geolocation fallback")
	}
	path := f.prefix + "access"
	type subjects struct {
		Items []principal
		More  bool
	}
	ips := localDecodeTest[subjects](t, f.call(path+"?kind=ip", nil, 200))
	if len(ips.Items) != 1 || ips.Items[0].Geo == nil || ips.Items[0].Geo.Country != "US" || ips.Items[0].Used != 100 {
		t.Fatal("IP metadata")
	}
	f.exec(`WITH RECURSIVE seq(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM seq WHERE i<8191)
 INSERT INTO access(node_id,kind,subject) SELECT ?,'ip',printf('10.0.%d.%d',i/256,i%256) FROM seq`, f.node)
	ips = localDecodeTest[subjects](t, f.call(path+"?kind=ip", nil, 200))
	if len(ips.Items) != 500 || !ips.More {
		t.Fatal("access pagination")
	}
	f.call(path, localPayload{"kind": "ip", "subject": "192.0.2.1", "mode": "block"}, 409)
	f.call(path, localPayload{"kind": "ip", "subject": "10.0.0.1", "mode": "block"}, 202)
}

func TestStandaloneInboundMeta(t *testing.T) {
	f := newLocalFixture(t)
	path := f.prefix + "inbound-meta"
	cookie := f.cookie
	f.cookie = nil
	f.call(path, nil, 401)
	f.call(path, localPayload{}, 401)
	f.cookie = cookie
	foreign := "nodes/" + uuid.NewString() + "/inbound-meta"
	f.call(foreign, nil, 404)
	f.call(foreign, localPayload{"inbound_tag": "hy"}, 404)
	testInvalidMeta(t, func(body string) string { return f.call(path, json.RawMessage(body), 400).Body.String() })
	testMetaChanges(t, func(body string) string {
		if body == "" {
			return f.call(path, nil, 200).Body.String()
		}
		return f.call(path, json.RawMessage(body), 200).Body.String()
	})
	var count int
	if err := f.db.QueryRow("SELECT count(*) FROM operations WHERE node_id=? AND action='inbound_meta'", f.node).Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
}

func TestStandaloneHysteriaDelivery(t *testing.T) {
	f := newLocalFixture(t)
	f.call(f.prefix+"fleet", localPayload{"public_host": "edge.test", "confirm": true}, 204)
	text := `{"inbounds":[{"tag":"hy","protocol":"hysteria","port":443,"settings":{"version":2,"users":[{"auth":"unselected","email":"bob"}]},"streamSettings":{"network":"hysteria","security":"tls"}}]}`
	f.call(f.prefix+"configs", localPayload{"save": true, "text": text}, 201, "If-Match", `"0"`)
	f.report(supervisor.Report{})
	password := randomKey()
	user := f.issue("users", localPayload{"action": "create", "name": "alice", "email": "alice@test", "password": password, "sync_config": true, "apply": true, "targets": []localPayload{{"node_id": f.node, "inbound_tag": "hy"}}})
	if len(user.Results) != 1 || !user.Results[0].Applied || user.Results[0].Revision != 2 {
		t.Fatal(user.Results)
	}
	job := f.report(supervisor.Report{})
	if !strings.Contains(job.Text, password) || !strings.Contains(job.Text, "unselected") {
		t.Fatal("同步凭据错误")
	}
	f.confirm(job, []supervisor.ClientBinding{{InboundTag: "hy", ClientIndex: 1, Label: "alice@test", Protocol: "hysteria", UserID: localSubject}})
	pin := strings.Repeat("ab", 32)
	f.call(f.prefix+"inbound-meta", localPayload{"inbound_tag": "hy", "meta": localPayload{"port_hopping": "26000-32000", "hop_interval": 30, "sni": "www.bing.com", "insecure": true, "pin_sha256": strings.ToUpper(pin)}}, 200)
	sub := f.issue("subscriptions", localPayload{"action": "create", "name": "Private", "user_id": user.ID, "days": 30})
	fetch := func(token, target string) string {
		t.Helper()
		body := f.call("/sub/"+token+"?target="+target, nil, 200).Body.String()
		if strings.Contains(body, "unselected") {
			t.Fatal("导出了其他客户端")
		}
		return body
	}
	check := func(body string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(body, part) {
				t.Fatal("订阅缺少", part)
			}
		}
	}
	checkClash := func(body string) {
		t.Helper()
		check(body, "type: hysteria2", "port: 443", `ports: "26000-32000"`, "hop-interval: 30", `sni: "www.bing.com"`, "skip-cert-verify: true", `fingerprint: "`+pin+`"`, `password: "`+password+`"`)
	}
	checkClash(fetch(sub.Token, "clash"))
	checkLink := func(link string) {
		t.Helper()
		check(link, "hysteria2://"+password+"@edge.test:443?", "mport=26000-32000", "hop-interval=30", "sni=www.bing.com", "insecure=1", "pinSHA256="+pin)
		if strings.Contains(link, "\n") {
			t.Fatal("多余的链接")
		}
	}
	link := fetch(sub.Token, "links")
	checkLink(link)
	decoded, err := base64.StdEncoding.DecodeString(fetch(sub.Token, "base64"))
	if err != nil || string(decoded) != link {
		t.Fatal("订阅编码错误", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(fetch(sub.Token, "singbox"))); err != nil {
		t.Fatal(err)
	}
	check(compact.String(), `"type":"hysteria2"`, `"server":"edge.test"`, `"password":"`+password+`"`, `"server_ports":["26000:32000"]`, `"hop_interval":"30s"`, `"server_name":"www.bing.com"`, `"insecure":true`)
	xray := fetch(sub.Token, "xray")
	var cfg struct{ Outbounds []struct{ Protocol string } }
	if err := json.Unmarshal([]byte(xray), &cfg); err != nil || len(cfg.Outbounds) != 2 || cfg.Outbounds[0].Protocol != "freedom" || cfg.Outbounds[1].Protocol != "blackhole" || strings.Contains(xray, password) {
		t.Fatal("Xray 应跳过 Hysteria2", err)
	}
	req := localPayload{"action": "links", "host": "edge.test", "revision": 2, "selections": []share.Selection{{Inbound: 0, Client: 1}}}
	got := localDecodeTest[struct{ Links []string }](t, f.call(f.prefix+"subscriptions", req, 200))
	if len(got.Links) != 1 {
		t.Fatal("即时链接数量错误")
	}
	checkLink(got.Links[0])
	req["action"], req["name"], req["days"] = "subscribe", "legacy", 30
	legacy := f.issue(f.prefix+"subscriptions", req)
	if fetch(legacy.Token, "links") != got.Links[0] {
		t.Fatal("旧版订阅链接不一致")
	}
	checkClash(fetch(legacy.Token, "clash"))
}
