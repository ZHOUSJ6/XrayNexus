package central

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/meter"
	"xraynexus/internal/share"
	"xraynexus/internal/supervisor"
	"xraynexus/internal/xconfig"
)

func TestKeygenSessionAndVaultBoundary(t *testing.T) {
	h := Handler(nil, fstest.MapFS{}, "test", "fixture", true, nil, PanelAccess{}, nil, nil)
	var session *http.Cookie
	post := func(path, payload string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "https://panel.test/api/v1/"+path, strings.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Nexus-Request", "console")
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		return w
	}
	path := "nodes/" + uuid.NewString() + "/inbound-meta"
	post(path, `{}`, 401)
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, httptest.NewRequest("GET", "https://panel.test/api/v1/"+path, nil))
	if wGet.Code != 401 {
		t.Fatal(wGet.Code)
	}
	session = post("login", `{"password":"fixture"}`, 200).Result().Cookies()[0]
	testInvalidMeta(t, func(body string) string { return post(path, body, 400).Body.String() })
	w := post("keygen", `{"kind":"uuid"}`, 200)
	var generated map[string]string
	if json.Unmarshal(w.Body.Bytes(), &generated) != nil || uuid.Validate(generated["uuid"]) != nil || len(generated) != 1 {
		t.Fatal("invalid keygen response")
	}
	post("keygen", `{"kind":"unknown"}`, 400)
	post("keygen", `{"kind":"uuid","extra":true}`, 400)
	post("users", `{"action":"create","name":"test"}`, 503)
	post("subscriptions", `{"action":"create","name":"test","targets":[]}`, 400)
	post("sub-templates", `{"action":"create"}`, 404)
}

func TestEditUserClient(t *testing.T) {
	doc, err := xconfig.Parse(`// retain
 {"inbounds":[{"tag":"in","protocol":"vless","settings":{"decryption":"none","clients":[
 {"email":"old","id":"previous","level": 7, /* keep */ "flow":"old-flow"},
 {"email":"other","id":"untouched"}]}}],"advanced": 12345678901234567890}`)
	if err != nil {
		t.Fatal(err)
	}
	change := clientChange{bindingEdit: bindingEdit{tag: "in"}, label: "new", oldLabel: "old", secret: userSecret{UUID: uuid.NewString()}}
	updated, protocol, err := editUserClient(doc, change)
	if err != nil || protocol != "vless" {
		t.Fatal(protocol, err)
	}
	for _, s := range []string{"// retain", "/* keep */", `"level": 7`, `"advanced": 12345678901234567890`, `{"email":"other","id":"untouched"}`, change.secret.UUID} {
		if !strings.Contains(updated.Text, s) {
			t.Fatal("lost field or comment", s)
		}
	}
	if strings.Contains(updated.Text, "old-flow") {
		t.Fatal("flow not cleared")
	}
	change.remove = true
	removed, _, err := editUserClient(updated, change)
	if err != nil || strings.Contains(removed.Text, change.secret.UUID) || !strings.Contains(removed.Text, "untouched") {
		t.Fatal("remove failed", err)
	}
	change.remove = false
	change.secret.Flow = "xtls-rprx-vision"
	added, _, err := editUserClient(removed, change)
	if err != nil || !strings.Contains(added.Text, change.secret.Flow) {
		t.Fatal("append failed", err)
	}
	if summary, err := added.Check(); err != nil || summary.Clients != 2 {
		t.Fatal(summary, err)
	}
	for _, settings := range []string{`{}`, `{"clients":[]}`, `null`} {
		doc, err = xconfig.Parse(`{"inbounds":[{"tag":"in","protocol":"trojan","settings":` + settings + `}]}`)
		if err != nil {
			t.Fatal(err)
		}
		change.secret.Password = "fixture"
		added, _, err = editUserClient(doc, change)
		if err != nil || !strings.Contains(added.Text, `"password":"fixture"`) || strings.Contains(added.Text, change.secret.UUID) {
			t.Fatal("creation failed", err)
		}
	}
	if checkSSPassword("2022-blake3-aes-128-gcm", "short") == nil || checkSSPassword("2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString(make([]byte, 32))) != nil {
		t.Fatal("invalid SS2022 key check")
	}
}

func TestUserPolicyMergeAndValidation(t *testing.T) {
	a := meter.UserLimit{Disabled: true, Expiry: 23, MaxIPs: 3}
	b := meter.UserLimit{Exhausted: true, Expiry: 24, MaxIPs: 1, MaxConnections: 10}
	want := meter.UserLimit{Disabled: true, Exhausted: true, Expiry: 23, MaxIPs: 1, MaxConnections: 10}
	if mergeLimits(a, b) != want || mergeLimits(b, a) != want {
		t.Fatal("policy merge weakened a limit")
	}
	x := rule{Kind: "user", Subject: strings.Repeat("a", 32), Mode: "normal"}
	for _, days := range []int{-1, 0, 1, 365, 366} {
		x.ResetDays = days
		if x.valid() != (days >= 0 && days <= 365) {
			t.Fatalf("reset interval %d", days)
		}
	}
	x.Kind, x.Subject, x.ResetDays = "ip", "127.0.0.1", 1
	if x.valid() {
		t.Fatal("IP reset accepted")
	}
	c := supervisor.ClientBinding{InboundTag: "a", ClientIndex: 1}
	if validClientDirectory([]supervisor.ClientBinding{c, c}) {
		t.Fatal("duplicate client index")
	}
	res := analysisResult{UserLabels: map[string]string{"id": "alice"}}
	maskAnalysis(&res)
	if res.UserLabels != nil {
		t.Fatal("unmasked labels")
	}
}

func TestSubscriptionTargetAndHeaders(t *testing.T) {
	for _, tc := range []struct {
		query, ua, defaultTarget string
		portal                   bool
		want                     string
	}{
		{"", "Mozilla/5.0", "clash", true, "html"},
		{"", "Mozilla/5.0", "clash", false, "clash"},
		{"", "Mihomo", "auto", true, "clash"},
		{"", "sing-box", "links", true, "links"},
		{"?format=links", "Mihomo", "auto", true, "links"},
		{"?target=xray&format=links", "Mozilla/5.0", "auto", true, "xray"},
		{"?target=html", "Mozilla/5.0", "auto", false, ""},
		{"?target=invalid", "Mihomo", "auto", true, ""},
		{"?target=xray&node=HK%20%232", "Mozilla/5.0", "auto", true, "xray"},
		{"?target=xray&node=HK&node=JP", "", "auto", false, ""},
		{"?target=xray&node=%xx", "", "auto", false, ""},
		{"?target=clash&node=HK", "", "auto", false, ""},
	} {
		r := httptest.NewRequest("GET", "https://example.test/sub/test"+tc.query, nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", tc.ua)
		if got := subscriptionTarget(r, subOptions{DefaultTarget: tc.defaultTarget, AllowPortal: tc.portal}); got != tc.want {
			t.Errorf("%+v got %q", tc, got)
		}
	}
	if h := attachment("测试 x\r\n.yaml"); strings.ContainsAny(h, "\r\n") || !strings.Contains(h, "filename*=UTF-8''%E6%B5%8B%E8%AF%95%20x") {
		t.Fatal(h)
	}
	u := subscriber{used: 19, quota: 20, expiry: 100}
	if u.blocked(99) || !u.blocked(100) {
		t.Fatal("expiry boundary")
	}
	u.used++
	if !u.blocked(99) {
		t.Fatal("quota boundary")
	}
}

func TestLegacyVMessStrictSelections(t *testing.T) {
	raw := json.RawMessage(`{"inbounds":[{"protocol":"vmess","tag":"vm","port":443,"settings":{"clients":[{"id":"` + uuid.NewString() + `"}]}}]}`)
	pick := share.Selection{Inbound: 0, Client: 0}
	links, err := legacyLinks(raw, "host.test", []share.Selection{pick}, nil)
	if err != nil || len(links) != 1 || !strings.HasPrefix(links[0], "vmess://") {
		t.Fatal(err)
	}
	for _, bad := range [][]share.Selection{nil, {pick, pick}, {pick, {Client: 1}}, {{Inbound: -1}}} {
		if _, err = legacyLinks(raw, "host.test", bad, nil); err == nil {
			t.Fatal("accepted ambiguous selection")
		}
	}
}

// Called only from the pipeline's network-isolated disposable PostgreSQL fixture.
func testUserLedger(t *testing.T, db *pgxpool.Pool) {
	ctx := t.Context()
	vault, err := openCipher(strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, vault: vault}
	first, second := uuid.New(), uuid.New()
	subject := strings.Repeat("f", 32)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	call := func(fn http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		if token, ok := strings.CutPrefix(r.URL.Path, "/sub/"); ok {
			r.SetPathValue("token", token)
		}
		w := httptest.NewRecorder()
		fn(w, r)
		if w.Code != 200 {
			t.Fatalf("%s returned %d", method, w.Code)
		}
		return w
	}
	for i, id := range []uuid.UUID{first, second} {
		if _, err := s.changeNode(ctx, id, "quota-"+id.String(), "create"); err != nil {
			t.Fatal(err)
		}
		exec("UPDATE control.nodes SET public_host='edge.test' WHERE id=$1", id)
		exec(`INSERT INTO traffic.subjects(node_id,kind,subject,usage,first_at,last_at,uplink,downlink)
   VALUES($1,'user',$2,50,now(),now(),$3,$4)`, id, subject, 10+i, 40-i)
		exec(`INSERT INTO control.node_clients(node_id,inbound_tag,client_index,protocol,label,user_id)
   VALUES($1,'in',0,'trojan','alice',$2),($1,'other',0,'trojan','alice',$2)`, id, subject)
		raw := []byte(`{"inbounds":[{"tag":"in","protocol":"trojan","port":443,"settings":{"clients":[]},"streamSettings":{"security":"tls"}},
   {"tag":"other","protocol":"vmess","port":80,"settings":{}}]}`)
		exec("INSERT INTO control.configs(node_id,revision,ciphertext) VALUES($1,1,$2)", id, vault.Seal(nil, nil, raw, associated(id, 1)))
	}
	exec(`INSERT INTO control.access(node_id,kind,subject,note,tags,mode,quota,expiry,max_ips,max_connections,reset_days,last_reset_at)
  VALUES($1,'user',$2,'','','normal',0,0,2,0,7,now()-interval '8 days')`, first, subject)
	var created struct {
		ID      uuid.UUID
		Results []syncResult `json:"sync_results"`
	}
	body := `{"action":"create","name":"alice","quota":200,"reset_days":7,"max_ips":4,"sync_config":true,"apply":true,
 "targets":[{"node_id":"` + first.String() + `","inbound_tag":"in"},{"node_id":"` + first.String() + `","inbound_tag":"other"},{"node_id":"` + second.String() + `","inbound_tag":"in"}]}`
	if json.Unmarshal(call(s.users, "/users", body).Body.Bytes(), &created) != nil || len(created.Results) != 2 {
		t.Fatal("create failed")
	}
	for _, r := range created.Results {
		if r.Revision != 2 || r.Applied || r.Error != "" {
			t.Fatal("offline sync", r)
		}
	}
	policy, err := s.compiled(ctx, first)
	if err != nil || !policy.Users[subject].Exhausted || policy.Users[subject].MaxIPs != 2 {
		t.Fatal("cross-node quota", policy, err)
	}
	var a, b, c int64
	if err = db.QueryRow(ctx, "SELECT baseline,baseline_up,baseline_down FROM control.access WHERE node_id=$1", first).Scan(&a, &b, &c); err != nil || a != 50 || b != 10 || c != 40 {
		t.Fatal("access reset", a, b, c, err)
	}
	var sub struct {
		ID    uuid.UUID
		Token string
	}
	payload := `"name":"quota","user_id":"` + created.ID.String() + `","options":{"default_target":"links"}`
	if json.Unmarshal(call(s.dynamicSubscriptions, "/subscriptions", `{"action":"create",`+payload+`}`).Body.Bytes(), &sub) != nil || len(sub.Token) != 46 {
		t.Fatal("subscription creation failed")
	}
	fetch := func() *httptest.ResponseRecorder { return call(s.consume, "/sub/"+sub.Token, "") }
	w := fetch()
	if w.Body.Len() != 0 || w.Header().Get("Subscription-Userinfo") != share.FormatUserInfo(42, 158, 200, 0) {
		t.Fatal("exhausted user or duplicate accounting")
	}
	exec("UPDATE control.users SET last_reset_at=now()-interval '7 days' WHERE id=$1", created.ID)
	w = fetch()
	if w.Body.Len() != 0 || w.Header().Get("Subscription-Userinfo") != share.FormatUserInfo(0, 0, 200, 0) {
		t.Fatal("lazy reset or unapplied config leak")
	}
	preview := call(s.dynamicSubscriptions, "/subscriptions", `{"action":"preview",`+payload+`}`).Body.String()
	if !strings.Contains(preview, `"count":3`) || !strings.Contains(preview, "预览") || strings.Contains(preview, "://") {
		t.Fatal("preview fallback or secret leak")
	}
	exec("INSERT INTO control.managed(node_id,applied) VALUES($1,2)", first)
	original := call(s.consume, "/sub/"+sub.Token+"?target=clash", "").Body.String()
	if !strings.Contains(original, "DOMAIN-SUFFIX,steamcontent.com,DIRECT") || !strings.Contains(original, "DOMAIN-SUFFIX,steampowered.com,PROXY") {
		t.Fatal("missing subscription rules")
	}
	templateID := uuid.New()
	exec("INSERT INTO control.sub_templates(id,name,target,content) VALUES($1,'legacy','clash','obsolete')", templateID)
	for _, previous := range []string{"full", "mini", "nodes_only", "standard", templateID.String()} {
		exec("UPDATE control.dynamic_subscriptions SET options=options || jsonb_build_object('template',$2::text) WHERE id=$1", sub.ID, previous)
		if got := call(s.consume, "/sub/"+sub.Token+"?target=clash", "").Body.String(); got != original {
			t.Fatal("old policy changed subscription output", previous)
		}
	}
	if strings.Contains(call(s.dynamicSubscriptions, "/subscriptions", "").Body.String(), `"template"`) {
		t.Fatal("obsolete template in inventory")
	}
	// Refuse to trust an unlabelled index after an unrelated configuration change.
	applied, err := s.loadConfig(ctx, first, 2)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(applied.Text))
	exec("UPDATE control.node_clients SET label='',protocol='vmess' WHERE node_id=$1 AND inbound_tag='other'", first)
	exec("UPDATE control.user_bindings SET pseudonym='' WHERE node_id=$1 AND inbound_tag='other'", first)
	for _, fp := range []string{"", hex.EncodeToString(digest[:])} {
		exec("UPDATE control.managed SET fingerprint=$2 WHERE node_id=$1", first, fp)
		if err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return s.reconcileBindings(ctx, tx, first) }); err != nil {
			t.Fatal(err)
		}
		var got string
		if err = db.QueryRow(ctx, "SELECT pseudonym FROM control.user_bindings WHERE node_id=$1 AND inbound_tag='other'", first).Scan(&got); err != nil || fp == "" && got != "" || fp != "" && got != subject {
			t.Fatal("unlabelled match", got, err)
		}
	}
	if w = fetch(); !strings.Contains(w.Body.String(), "trojan://") || !strings.Contains(w.Body.String(), "vmess://") {
		t.Fatal("missing applied entries")
	}
	call(s.dynamicSubscriptions, "/subscriptions", `{"action":"update","id":"`+sub.ID.String()+`",`+payload+`}`)
	if fetch().Body.Len() == 0 {
		t.Fatal("update revoked token")
	}
	call(s.dynamicSubscriptions, "/subscriptions", "")
	exec("UPDATE traffic.subjects SET usage=usage+1,uplink=uplink+1 WHERE node_id=$1", second)
	if fetch().Header().Get("Subscription-Userinfo") != share.FormatUserInfo(2, 0, 200, 0) {
		t.Fatal("early reset")
	}
	call(s.users, "/users", `{"action":"reset_usage","id":"`+created.ID.String()+`"}`)
	if fetch().Header().Get("Subscription-Userinfo") != share.FormatUserInfo(0, 0, 200, 0) {
		t.Fatal("manual reset")
	}
	call(s.users, "/users", `{"action":"update","id":"`+created.ID.String()+`","name":"renamed","targets":[{"node_id":"`+first.String()+`","inbound_tag":"in"}],"sync_config":true}`)
	for _, id := range []uuid.UUID{first, second} {
		v, err := s.loadConfig(ctx, id, 3)
		if err != nil || strings.Contains(v.Text, "alice") || strings.Contains(v.Text, "renamed") != (id == first) {
			t.Fatal("stale binding after update", err)
		}
	}
	call(s.users, "/users", `{"action":"delete","id":"`+created.ID.String()+`","sync_config":true}`)
	v, err := s.loadConfig(ctx, first, 4)
	if err != nil || v.Summary.Clients != 0 {
		t.Fatal("client not removed", err)
	}
	metaCall := func(id uuid.UUID, body string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequestWithContext(ctx, method, "/", strings.NewReader(body))
		r.SetPathValue("id", id.String())
		w := httptest.NewRecorder()
		s.inboundMeta(w, r)
		if w.Code != want {
			t.Fatalf("inbound-meta %s got %d want %d", method, w.Code, want)
		}
		return w.Body.String()
	}
	missing := uuid.New()
	metaCall(missing, "", 404)
	metaCall(missing, `{"inbound_tag":"hy","meta":{}}`, 404)
	testMetaChanges(t, func(body string) string { return metaCall(first, body, 200) })
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM control.operations WHERE node_id=$1 AND action='inbound_meta'", first).Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
	if _, err := s.changeNode(ctx, second, "", "revoke"); err != nil {
		t.Fatal(err)
	}
	metaCall(second, `{"inbound_tag":"hy","meta":{}}`, 409)
}

func testDeleteNode(t *testing.T, db *pgxpool.Pool) {
	ctx := t.Context()
	vault, err := openCipher(strings.Repeat("02", 32))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(ctx, db, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, vault: vault, rules: rules}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	call := func(fn http.HandlerFunc, method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		if token, ok := strings.CutPrefix(r.URL.Path, "/sub/"); ok {
			r.SetPathValue("token", token)
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/nodes/"); ok {
			if nodeID, act, ok := strings.Cut(rest, "/"); ok {
				r.SetPathValue("id", nodeID)
				r.SetPathValue("action", act)
			}
		}
		w := httptest.NewRecorder()
		fn(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}

	victim, survivor, revoked := uuid.New(), uuid.New(), uuid.New()
	victimName := "del-victim-" + victim.String()[:8]
	victimTok, err := s.changeNode(ctx, victim, victimName, "create")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.changeNode(ctx, survivor, "del-survivor-"+survivor.String()[:8], "create"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.changeNode(ctx, revoked, "del-revoked-"+revoked.String()[:8], "create"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.changeNode(ctx, revoked, "", "revoke"); err != nil {
		t.Fatal(err)
	}

	// Populate every node-owned table on victim to verify complete FK deletion.
	ctrlTok := "nc_" + randomKey()
	ctrlSum := sha256.Sum256([]byte(ctrlTok))
	subject := strings.Repeat("d", 32)
	epoch := strings.Repeat("e", 32)
	rawCfg := []byte(`{"inbounds":[{"tag":"in","protocol":"trojan","port":443,"settings":{"clients":[{"password":"pw-del","email":"bob"}]},"streamSettings":{"security":"tls"}}]}`)
	for _, id := range []uuid.UUID{victim, survivor} {
		exec("UPDATE control.nodes SET public_host='edge.test' WHERE id=$1", id)
		exec("INSERT INTO control.configs(node_id,revision,ciphertext) VALUES($1,1,$2)", id, vault.Seal(nil, nil, rawCfg, associated(id, 1)))
		exec("INSERT INTO control.inbound_export_meta(node_id,inbound_tag,meta) VALUES($1,'in','{\"sni\":\"edge.test\"}')", id)
	}
	exec("INSERT INTO control.managed(node_id,token_sha,applied,last_seen,state) VALUES($1,$2,1,now(),'running')", victim, ctrlSum[:])
	exec("INSERT INTO control.managed(node_id,applied,last_seen,state) VALUES($1,1,now(),'running')", survivor)
	legacySubTok := sha256.Sum256([]byte("ns_legacy_del"))
	exec(`INSERT INTO control.subscriptions(id,node_id,revision,name,selections,host,expires_at,token_sha)
 VALUES($1,$2,1,'legacy','[{"inbound":0,"client":0}]','edge.test',now()+interval '1 day',$3)`, uuid.New(), victim, legacySubTok[:])
	exec(`INSERT INTO control.systems(node_id,sample,diff,first_at) VALUES($1,'{"at_ms":1000,"device":"eth0","memory_total":100,"memory_available":50,"disk_total":100,"disk_available":50}','{}',now())`, victim)
	exec(`INSERT INTO control.access(node_id,kind,subject,note,tags,mode,quota,expiry,max_ips,max_connections) VALUES($1,'user',$2,'','','normal',0,0,0,0)`, victim, subject)
	exec(`INSERT INTO control.roles(node_id,role) VALUES($1,'entry')`, victim)
	exec(`INSERT INTO control.identities(node_id,user_id,alias) VALUES($1,$2,'bob')`, victim, subject)
	enrollID := uuid.New()
	exec(`INSERT INTO control.enrollments(id,label,role,max_uses,used,expires_at) VALUES($1,'k','entry',1,1,now()+interval '1 hour')`, enrollID)
	exec(`INSERT INTO control.enrollment_nodes(enrollment_id,node_id) VALUES($1,$2)`, enrollID, victim)
	exec(`INSERT INTO control.node_clients(node_id,inbound_tag,client_index,protocol,label,user_id) VALUES($1,'in',0,'trojan','bob',$2)`, victim, subject)
	exec(`INSERT INTO traffic.receipts(node_id,report_id,digest) VALUES($1,$2,$3)`, victim, uuid.New(), ctrlSum[:])
	exec(`INSERT INTO traffic.node_hour(node_id,bucket,uplink,downlink) VALUES($1,date_trunc('hour',now()),100,200)`, victim)
	exec(`INSERT INTO traffic.epochs(node_id,epoch) VALUES($1,$2)`, victim, epoch)
	exec(`INSERT INTO traffic.cursors(node_id,epoch,seq,last_id,observed_at,skipped,live) VALUES($1,$2,1,1,now(),0,'[]')`, victim, epoch)
	exec(`INSERT INTO traffic.batch_receipts(node_id,epoch,seq,digest) VALUES($1,$2,1,$3)`, victim, epoch, ctrlSum[:])
	exec(`INSERT INTO traffic.gaps(node_id,observed_at,reason,affected) VALUES($1,now(),'test',1)`, victim)
	exec(`INSERT INTO traffic.minute(node_id,bucket,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,uplink,downlink,starts,first_at,last_at)
 VALUES($1,date_trunc('minute',now()),'203.0.113.1',$2,'example.com','','in','direct','tcp','','','',false,10,20,1,now(),now())`, victim, subject)
	exec(`INSERT INTO traffic.interface_minute(node_id,bucket,device,rx,tx,partial) VALUES($1,date_trunc('minute',now()),'eth0',50,60,false)`, victim)
	exec(`INSERT INTO traffic.subjects(node_id,kind,subject,usage,first_at,last_at,uplink,downlink) VALUES($1,'user',$2,30,now(),now(),10,20)`, victim, subject)
	var incidentID int64
	if err := db.QueryRow(ctx, "INSERT INTO control.incidents(object,kind) VALUES($1,'offline') RETURNING id", victim.String()).Scan(&incidentID); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO control.deliveries(incident,phase,channel) VALUES($1,'active','webhook')", incidentID)

	// Unified user bound to both victim and survivor.
	var userRes struct{ ID uuid.UUID }
	if err := json.Unmarshal(call(s.users, "POST", "/users", `{"action":"create","name":"bob-del-`+victim.String()[:6]+`","password":"pw-del","targets":[{"node_id":"`+victim.String()+`","inbound_tag":"in"},{"node_id":"`+survivor.String()+`","inbound_tag":"in"}]}`, 200).Body.Bytes(), &userRes); err != nil {
		t.Fatal(err)
	}
	// Three dynamic subscriptions:
	// 1) user-bound with empty targets (follows all bindings -> survives on survivor)
	// 2) user-bound with explicit target restricted to victim only (-> MUST revoke, never widen to survivor)
	// 3) explicit multi-node targets [victim, survivor] (-> trims victim, keeps survivor)
	var subAll, subOnlyVictim, subBoth struct {
		ID    uuid.UUID
		Token string
	}
	json.Unmarshal(call(s.dynamicSubscriptions, "POST", "/subscriptions", `{"action":"create","name":"sub-all","user_id":"`+userRes.ID.String()+`","targets":[]}`, 200).Body.Bytes(), &subAll)
	json.Unmarshal(call(s.dynamicSubscriptions, "POST", "/subscriptions", `{"action":"create","name":"sub-only-victim","user_id":"`+userRes.ID.String()+`","targets":[{"node_id":"`+victim.String()+`","inbound_tag":"in"}]}`, 200).Body.Bytes(), &subOnlyVictim)
	json.Unmarshal(call(s.dynamicSubscriptions, "POST", "/subscriptions", `{"action":"create","name":"sub-both","user_id":"`+userRes.ID.String()+`","targets":[{"node_id":"`+victim.String()+`","inbound_tag":"in"},{"node_id":"`+survivor.String()+`","inbound_tag":"in"}]}`, 200).Body.Bytes(), &subBoth)

	// Deleting a missing node returns 404.
	call(s.edit, "POST", "/api/v1/nodes/"+uuid.NewString()+"/delete", `{}`, 404)

	// Delete the active victim node via HTTP handler.
	call(s.edit, "POST", "/api/v1/nodes/"+victim.String()+"/delete", `{}`, 200)
	// Second delete returns 404.
	call(s.edit, "POST", "/api/v1/nodes/"+victim.String()+"/delete", `{}`, 404)

	// Reporter and controller tokens are immediately rejected with 401.
	repReq := httptest.NewRequest("POST", "/api/v1/reports", strings.NewReader(`{"report_id":"`+uuid.NewString()+`","uplink_bytes":1,"downlink_bytes":1,"active_connections":1}`)).WithContext(ctx)
	repReq.Header.Set("Authorization", "Bearer "+victimTok)
	repW := httptest.NewRecorder()
	s.report(repW, repReq)
	if repW.Code != 401 {
		t.Fatalf("deleted node report got %d want 401", repW.Code)
	}
	ctrlReq := httptest.NewRequest("POST", "/api/v2/control", strings.NewReader(`{"state":"running"}`)).WithContext(ctx)
	ctrlReq.Header.Set("Authorization", "Bearer "+ctrlTok)
	ctrlW := httptest.NewRecorder()
	s.control(ctrlW, ctrlReq)
	if ctrlW.Code != 401 {
		t.Fatalf("deleted node control got %d want 401", ctrlW.Code)
	}

	// Deleted node is removed from active nodes & systems, while history is preserved.
	snap, err := s.snapshot(ctx, "24h", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range snap.Nodes {
		if n.ID == victim {
			t.Fatal("deleted node still present in active snapshot nodes")
		}
	}
	var archived *Node
	for i := range snap.DeletedNodes {
		if snap.DeletedNodes[i].ID == victim {
			archived = &snap.DeletedNodes[i]
			break
		}
	}
	if archived == nil || !archived.Deleted || archived.Up != 200 || archived.Down != 400 {
		t.Fatalf("expected deleted node history in DeletedNodes, got %+v", archived)
	}
	sysNodes, err := s.readSystems(ctx, snap.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, sn := range sysNodes {
		if sn.ID == victim {
			t.Fatal("deleted node still present in systems")
		}
	}
	// Historical traffic, operations (including 'delete') and closed alerts remain intact.
	var hourRows, minRows, openInc, closedInc, pendingDel, delOp int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM traffic.node_hour WHERE node_id=$1", victim).Scan(&hourRows); err != nil || hourRows != 1 {
		t.Fatalf("node_hour history lost: %d %v", hourRows, err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FROM traffic.minute WHERE node_id=$1", victim).Scan(&minRows); err != nil || minRows != 1 {
		t.Fatalf("minute history lost: %d %v", minRows, err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FILTER(WHERE closed IS NULL), count(*) FILTER(WHERE closed IS NOT NULL) FROM control.incidents WHERE object=$1", victim.String()).Scan(&openInc, &closedInc); err != nil || openInc != 0 || closedInc != 1 {
		t.Fatalf("expected 0 open and 1 closed incident, got open=%d closed=%d err=%v", openInc, closedInc, err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FROM control.deliveries WHERE sent_at IS NULL AND incident=$1", incidentID).Scan(&pendingDel); err != nil || pendingDel != 0 {
		t.Fatalf("unsent delivery remained pending: %d %v", pendingDel, err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FROM control.operations WHERE node_id=$1 AND action='delete'", victim).Scan(&delOp); err != nil || delOp != 1 {
		t.Fatalf("missing delete operation record: %d %v", delOp, err)
	}
	// Historical analysis still returns the deleted node's traffic.
	analysisW := call(s.analysis, "GET", "/api/v1/analysis?group=node&period=24h", "", 200)
	if !strings.Contains(analysisW.Body.String(), victim.String()) {
		t.Fatalf("analysis dropped deleted node history: %s", analysisW.Body.String())
	}
	// Legacy node subscription is revoked.
	call(s.consume, "GET", "/sub/ns_legacy_del", "", 404)
	// Cannot rotate/revoke/edit plan/save config on deleted node.
	call(s.edit, "POST", "/api/v1/nodes/"+victim.String()+"/rotate", `{}`, 404)
	call(s.edit, "POST", "/api/v1/nodes/"+victim.String()+"/revoke", `{}`, 404)

	// Dynamic subscription behavior:
	// subAll -> 200 (still delivers survivor)
	// subOnlyVictim -> 404 (revoked; never widened to survivor!)
	// subBoth -> 200 (trimmed to survivor only)
	call(s.consume, "GET", "/sub/"+subAll.Token+"?target=links", "", 200)
	call(s.consume, "GET", "/sub/"+subOnlyVictim.Token+"?target=links", "", 404)
	bothBody := call(s.consume, "GET", "/sub/"+subBoth.Token+"?target=links", "", 200).Body.String()
	if !strings.Contains(bothBody, "trojan://") {
		t.Fatalf("subBoth lost surviving node: %q", bothBody)
	}
	var remLen int
	if err := db.QueryRow(ctx, "SELECT jsonb_array_length(targets) FROM control.dynamic_subscriptions WHERE id=$1", subBoth.ID).Scan(&remLen); err != nil || remLen != 1 {
		t.Fatalf("subBoth targets not trimmed: %d %v", remLen, err)
	}

	// Already-revoked node can also be deleted cleanly.
	call(s.edit, "POST", "/api/v1/nodes/"+revoked.String()+"/delete", `{}`, 200)

	// Deleted node's name can be immediately reused both manually and via enroll.
	reused := uuid.New()
	if _, err := s.changeNode(ctx, reused, victimName, "create"); err != nil {
		t.Fatalf("could not reuse deleted node name: %v", err)
	}
	if err := s.deleteNode(ctx, reused); err != nil {
		t.Fatalf("delete reused node: %v", err)
	}
	s.limits = make(map[string]attempts)
	enrollKey := "ne_" + randomKey()
	enrollHash := sha256.Sum256([]byte(enrollKey))
	exec("INSERT INTO control.enrollments(id,expires_at,token_sha) VALUES ($1,clock_timestamp()+interval '1 minute',$2)", uuid.New(), enrollHash[:])
	enReq := httptest.NewRequest("POST", "/api/v2/enroll", strings.NewReader(`{"name":"`+victimName+`"}`)).WithContext(ctx)
	enReq.Header.Set("Authorization", "Bearer "+enrollKey)
	enW := httptest.NewRecorder()
	s.enroll(enW, enReq)
	if enW.Code != 200 || !strings.Contains(enW.Body.String(), `"`+victimName+`"`) {
		t.Fatalf("enroll failed to reuse deleted node name: %d %s", enW.Code, enW.Body.String())
	}

	// Alert evaluation does not reopen or resurrect incidents for deleted nodes.
	if err := s.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FROM control.incidents WHERE object=$1 AND closed IS NULL", victim.String()).Scan(&openInc); err != nil || openInc != 0 {
		t.Fatalf("evaluate reopened incident for deleted node: %d %v", openInc, err)
	}
}

func TestSubscriptionIdentity(t *testing.T) {
	vault, err := openCipher(strings.Repeat("ba", 32))
	if err != nil {
		t.Fatal(err)
	}
	a, b := uuid.NewString(), uuid.NewString()
	node := configNode{NodeID: uuid.New()}
	doc := func(ids ...string) json.RawMessage {
		var clients []map[string]string
		for _, id := range ids {
			clients = append(clients, map[string]string{"id": id, "email": "same"})
		}
		raw, _ := json.Marshal(clients)
		return json.RawMessage(`{"inbounds":[{"tag":"in","protocol":"vmess","port":443,"settings":{"clients":` + string(raw) + `}}]}`)
	}
	clients := subscriptionClients(vault, node, doc(a, b))
	if len(clients) != 2 || clients[0].ClientRef == clients[1].ClientRef {
		t.Fatal("missing distinct references")
	}
	zero := 0
	target := subTarget{bindingTarget: bindingTarget{NodeID: node.NodeID, InboundTag: "in"}, ClientIndex: &zero, ClientEmail: "same", ClientRef: clients[0].ClientRef}
	for _, user := range []string{"", uuid.NewString()} {
		u := subscriber{label: "same", secret: userSecret{UUID: a}}
		picks := func(raw json.RawMessage) []share.Selector {
			return subscriptionPicks(vault, raw, []subTarget{target}, user, u)
		}
		if got := picks(doc(b, a)); len(got) != 1 || got[0].ClientID != a {
			t.Fatal("reorder changed identity")
		}
		if len(picks(doc(b))) != 0 || len(picks(doc(a, a))) != 0 {
			t.Fatal("missing or ambiguous credentials exposed")
		}
	}
	target.ClientRef = ""
	if len(subscriptionPicks(vault, doc(b), []subTarget{target}, "", subscriber{})) != 0 {
		t.Fatal("unsafe legacy selection")
	}
}

func testInvalidMeta(t *testing.T, post func(string) string) {
	t.Helper()
	post(`{"inbound_tag":""}`)
	post(`{"inbound_tag":"a\nb"}`)
	post(`{"inbound_tag":"` + strings.Repeat("a", 129) + `"}`)
	post(`{"inbound_tag":"hy","extra":true}`)
	post(`{"inbound_tag":"hy","meta":{"extra":true}}`)
	body := post(`{"inbound_tag":"hy","meta":{"hop_interval":1}}`)
	_, err := share.ValidateInboundExportMeta(share.InboundExportMeta{HopInterval: 1})
	if !strings.Contains(body, err.Error()) {
		t.Fatal(body)
	}
}

func testMetaChanges(t *testing.T, call func(string) string) {
	t.Helper()
	check := func(want string) {
		t.Helper()
		if body := strings.TrimSpace(call("")); body != want {
			t.Fatal(body)
		}
	}
	check(`{"items":{}}`)
	for _, sni := range []string{"first.test", "second.test", ""} {
		body := call(`{"inbound_tag":"hy","meta":{"sni":" ` + sni + ` "}}`)
		var got inboundMetaRequest
		if err := json.Unmarshal([]byte(body), &got); err != nil || got.Tag != "hy" || got.Meta.SNI != sni {
			t.Fatal(body, err)
		}
		if sni == "" {
			check(`{"items":{}}`)
		} else {
			check(`{"items":{"hy":{"sni":"` + sni + `"}}}`)
		}
	}
}

func TestHysteriaEdit(t *testing.T) {
	for _, key := range []string{"clients", "users"} {
		doc, err := xconfig.Parse(`{"inbounds":[{"tag":"hy","protocol":"hysteria","settings":{"version":2,"` + key + `":[{"auth":"old","level": 7,/* keep */"extra":true},{"auth":"other"}]}}]}`)
		if err != nil {
			t.Fatal(err)
		}
		change := clientChange{bindingEdit: bindingEdit{tag: "hy"}, label: "alice", previous: userSecret{Password: "old"}, secret: userSecret{Password: "new"}}
		for i, remove := range []bool{false, true, false} {
			change.remove = remove
			edited, protocol, err := editUserClient(doc, change)
			if err != nil || protocol != "hysteria" {
				t.Fatal(err, protocol)
			}
			doc = edited
			in := configInbounds(doc.JSON)[0]
			name, clients := in.clientArray()
			if name != key || !strings.Contains(doc.Text, `{"auth":"other"}`) || strings.Contains(doc.Text, "old") || strings.Contains(doc.Text, "password") {
				t.Fatal(doc.Text)
			}
			if remove {
				if len(clients) != 1 || strings.Contains(doc.Text, "new") {
					t.Fatal(doc.Text)
				}
			} else if len(clients) != 2 || !strings.Contains(doc.Text, `"auth":"new"`) || !strings.Contains(doc.Text, "alice") {
				t.Fatal(doc.Text)
			}
			if i == 0 && !strings.Contains(doc.Text, `"level": 7,/* keep */"extra":true`) {
				t.Fatal(doc.Text)
			}
		}
	}
	doc, err := xconfig.Parse(`{"inbounds":[{"tag":"hy","protocol":"hysteria"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err = editUserClient(doc, clientChange{bindingEdit: bindingEdit{tag: "hy"}, label: "alice", secret: userSecret{Password: "new"}})
	if err != nil {
		t.Fatal(err)
	}
	in := configInbounds(doc.JSON)[0]
	if in.Settings.Version != 2 || len(in.Settings.Clients) != 1 || clientCredentials(in)[0] != "new" || listInbounds(doc.JSON)[0].Network != "hysteria" {
		t.Fatal(doc.Text)
	}
}

func TestHysteriaIdentity(t *testing.T) {
	vault, err := openCipher(strings.Repeat("ba", 32))
	if err != nil {
		t.Fatal(err)
	}
	node := configNode{NodeID: uuid.New()}
	doc := func(settings, auth string) json.RawMessage {
		return json.RawMessage(`{"inbounds":[{"tag":"hy","protocol":"hysteria","port":443,"settings":{"version":2,` + settings + `},"streamSettings":{"method":"hysteria","security":"tls","hysteriaSettings":{"auth":"` + auth + `"}}}]}`)
	}
	first := doc(`"clients":[{"auth":"a"},{"auth":"b"}],"users":[{"auth":"c"}]`, "d")
	clients := subscriptionClients(vault, node, first)
	if len(clients) != 2 || clients[0].ClientRef == clients[1].ClientRef {
		t.Fatal("缺少独立的客户端标识")
	}
	target := subTarget{bindingTarget: bindingTarget{NodeID: node.NodeID, InboundTag: "hy"}, ClientRef: clients[0].ClientRef}
	users := doc(`"clients":[],"users":[{"auth":"b"},{"auth":"a"}]`, "d")
	single := doc(`"users":[]`, "a")
	for _, raw := range []json.RawMessage{users, single} {
		listed := subscriptionClients(vault, node, raw)
		if len(listed) == 0 || listed[len(listed)-1].ClientRef != target.ClientRef {
			t.Fatal("凭据标识不一致")
		}
	}
	for _, user := range []string{"", uuid.NewString()} {
		picks := func(raw json.RawMessage) []share.Selector {
			return subscriptionPicks(vault, raw, []subTarget{target}, user, subscriber{secret: userSecret{Password: "a"}})
		}
		for _, raw := range []json.RawMessage{first, users, single} {
			if got := picks(raw); len(got) != 1 || got[0].ClientID != "a" {
				t.Fatal(got)
			}
		}
		if len(picks(doc(`"clients":[{"auth":"b"}]`, "a"))) != 0 || len(picks(doc(`"users":[{"auth":"a"},{"auth":"a"}]`, "d"))) != 0 {
			t.Fatal("误选客户端")
		}
	}
}
