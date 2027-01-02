package share

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func secret(t *testing.T, kind string) GeneratedSecret {
	t.Helper()
	value, err := Generate(kind)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func checkContains(t *testing.T, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if !strings.Contains(s, v) {
			t.Errorf("missing %q", v)
		}
	}
}
func checkAbsent(t *testing.T, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if v != "" && strings.Contains(s, v) {
			t.Error("unexpected or sensitive value exposed")
		}
	}
}

func sample(t *testing.T) (json.RawMessage, []NodeEntry) {
	t.Helper()
	keys := secret(t, "reality")
	raw := json.RawMessage(fmt.Sprintf(`{"inbounds":[
	{"tag":"HK-1","protocol":"vless","port":"443","settings":{"decryption":"none","clients":[{"id":"%s","flow":"xtls-rprx-vision","email":"one"},{"id":"%s","email":"two"}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"privateKey":"%s","serverNames":["test.example"],"shortIds":["0001"]}}},
	{"tag":"Tokyo","protocol":"vmess","port":9000,"settings":{"clients":[{"id":"%s"}]},"streamSettings":{"network":"ws","wsSettings":{"headers":{"Host":"ws.example"},"path":"/ws?a=1"}}},
	{"tag":"DE","protocol":"trojan","port":443,"settings":{"clients":[{"password":"%s"}]},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"hello"},"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"]}}},
	{"tag":"US","protocol":"shadowsocks","port":9001,"settings":{"method":"2022-blake3-aes-128-gcm","password":"%s","clients":[{"password":"%s","email":"ss-user"}]}},
	{"tag":"SG","protocol":"shadowsocks","port":9002,"settings":{"method":"aes-256-gcm","password":"%s"}}
	]}`, uuid.NewString(), uuid.NewString(), keys["private_key"], uuid.NewString(), secret(t, "password")["password"], secret(t, "ss2022_128")["password"], secret(t, "ss2022_128")["password"], secret(t, "password")["password"]))
	nodes, w, err := ExtractNodes(raw, ExtractOptions{Host: "2001:db8::5", Strict: true}, nil)
	if err != nil || len(w) != 0 || len(nodes) != 6 {
		t.Fatalf("sample extraction: %v, %d warnings, %d entries", err, len(w), len(nodes))
	}
	if nodes[0].PublicKey != keys["public_key"] || nodes[0].Fingerprint != "chrome" || nodes[0].ShortID != "0001" {
		t.Fatal("bad REALITY parameters")
	}
	for _, target := range []string{"links", "clash", "singbox", "xray"} {
		r := renderTest(t, nodes[:1], RenderOptions{Target: target})
		checkAbsent(t, r.Body, keys["private_key"], nodes[1].UUID, nodes[3].Password)
	}
	return raw, nodes
}

func renderTest(t *testing.T, nodes []NodeEntry, opts RenderOptions) RenderResult {
	t.Helper()
	r, err := Render(nodes, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count != len(r.Names) || r.ContentType == "" || r.Filename == "" {
		t.Fatal("invalid render metadata")
	}
	return r
}

func TestHostAndSelectors(t *testing.T) {
	for _, h := range []string{"", "host:123", "https://host", "127.0.0.1:80", "fe80::1%en0", "a/b", "[::1]", "a..b", "bad name"} {
		if _, err := ValidateHost(h); err == nil {
			t.Errorf("accepted %s", h)
		}
	}
	if h, err := ValidateHost("例子.中国"); err != nil || !strings.HasPrefix(h, "xn--") {
		t.Fatal("IDNA failed")
	}
	raw, nodes := sample(t)
	if nodes[1].Name != "HK-1 #2" || nodes[2].Security != "none" || nodes[2].WSHost != "ws.example" || nodes[3].SNI != "2001:db8::5" || !strings.Contains(nodes[4].Password, ":") || nodes[5].Method != "aes-256-gcm" {
		t.Fatal("lost protocol options")
	}
	if _, err := Links(raw, "host", []Selection{{3, 0}}); err == nil {
		t.Fatal("legacy SS behavior changed")
	}
	zero, one, bad := 0, 1, 777
	picks := []Selector{
		{InboundTag: "HK-1", Inbound: &bad, ClientID: nodes[1].UUID, ClientEmail: "one", Client: &zero},
		{Inbound: &zero, Client: &one}, {Inbound: &zero, ClientEmail: "one"},
		{InboundTag: "DE", ClientID: nodes[3].Password}, {InboundTag: "SG", Client: &zero},
		{Inbound: &bad, ClientID: nodes[3].Password}, {Inbound: &zero, ClientID: "missing", Client: &zero},
	}
	opts := ExtractOptions{Host: "host.example", NodeName: "香港", Fingerprint: "ios"}
	got, w, err := ExtractNodes(raw, opts, picks)
	if err != nil || len(got) != 4 || len(w) != 2 || got[0].UUID != nodes[1].UUID || got[1].UUID != nodes[0].UUID || got[0].Fingerprint != "ios" || got[0].Name != "香港 · HK-1" {
		t.Fatal("selector priority, de-duplication or defaults failed")
	}
	items, err := ListExportable(raw)
	if err != nil || len(items) != 6 || items[1].ClientIndex != 1 || items[1].Email != "two" || items[5].InboundIndex != 4 {
		t.Fatal("bad picker data")
	}
	meta, _ := json.Marshal([]any{items, w, got})
	for _, n := range nodes {
		checkAbsent(t, string(meta), n.Password, n.UUID)
	}
	opts.Strict = true
	if out, _, err := ExtractNodes(raw, opts, picks); err == nil || len(out) > 0 {
		t.Fatal("strict extraction returned partial data")
	}
	opts.Fingerprint = "bot"
	if _, _, err := ExtractNodes(raw, opts, nil); err == nil {
		t.Fatal("accepted invalid fingerprint")
	}
}

func TestRejectInsecureAndAmbiguous(t *testing.T) {
	id := uuid.NewString()
	raw := json.RawMessage(fmt.Sprintf(`{"inbounds":[
	{"protocol":"trojan","port":443,"settings":{"clients":[{"password":"%s"}]}},
	{"protocol":"vless","port":443,"settings":{"clients":[{"id":"%s"}]}},
	{"protocol":"shadowsocks","port":1,"settings":{"method":"aes-256-gcm","password":"%s","clients":[{"password":"%s"}]}},
	{"protocol":"vmess","port":443,"settings":{"clients":[{"id":"bad"}]}},
	{"protocol":"vless","port":443,"settings":{"decryption":"other","clients":[{"id":"%s"}]},"streamSettings":{"security":"tls"}},
	{"protocol":"vless","port":443,"settings":{"clients":[{"id":"%s"}]},"streamSettings":{"security":"tls","network":"xhttp","xhttpSettings":{"extra":{"a":[],"nested":{"privateKey":"%s"}}}}},
	{"protocol":"socks","port":1}]}`, id, id, id, id, id, id, id))
	nodes, w, err := ExtractNodes(raw, ExtractOptions{Host: "example.org"}, nil)
	if len(nodes) != 0 || len(w) != 7 || err != nil {
		t.Fatal("accepted unsupported combination")
	}
	b, _ := json.Marshal(w)
	checkAbsent(t, string(b), id)
	raw, _ = sample(t)
	ambiguous := strings.ReplaceAll(string(raw), `"email":"two"`, `"email":"one"`)
	_, _, err = ExtractNodes([]byte(ambiguous), ExtractOptions{Host: "example.org", Strict: true}, []Selector{{InboundTag: "HK-1", ClientEmail: "one"}})
	if err == nil {
		t.Fatal("ambiguous email matched")
	}
}

func TestRenderURIs(t *testing.T) {
	_, nodes := sample(t)
	r := renderTest(t, nodes, RenderOptions{Target: "links"})
	b64 := renderTest(t, nodes, RenderOptions{Target: "base64"})
	b, err := base64.StdEncoding.DecodeString(b64.Body)
	if err != nil || string(b) != r.Body || strings.HasSuffix(r.Body, "\n") {
		t.Fatal("base64 mismatch")
	}
	lines := strings.Split(r.Body, "\n")
	if len(lines) != 6 {
		t.Fatal("bad link count")
	}
	v, err := url.Parse(lines[0])
	if err != nil || v.Query().Get("pbk") != nodes[0].PublicKey || v.Query().Get("flow") != "xtls-rprx-vision" || v.Host != "[2001:db8::5]:443" {
		t.Fatal("incomplete VLESS URI")
	}
	vmess, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(lines[2], "vmess://"))
	var m map[string]string
	if err != nil || json.Unmarshal(vmess, &m) != nil || m["id"] != nodes[2].UUID || m["path"] != "/ws?a=1" || m["aid"] != "0" || m["net"] != "ws" {
		t.Fatal("invalid VMess URI")
	}
	checkContains(t, lines[3], "trojan://", "serviceName=hello", "alpn=h2%2Chttp%2F1.1")
	ss, err := url.Parse(lines[4])
	if err != nil {
		t.Fatal("malformed SS link")
	}
	if p, ok := ss.User.Password(); !ok || p != nodes[4].Password {
		t.Fatal("lost composite key")
	}
	legacy, _ := url.Parse(lines[5])
	cred, err := base64.RawURLEncoding.DecodeString(legacy.User.Username())
	if err != nil || string(cred) != nodes[5].Method+":"+nodes[5].Password {
		t.Fatal("SS SIP002 credentials")
	}
}

func TestXHTTPAndMLDSA(t *testing.T) {
	keys := secret(t, "reality")
	seed := secret(t, "reality")["private_key"]
	raw := fmt.Sprintf(`{"inbounds":[{"protocol":"vless","port":443,"settings":{"clients":[{"id":"%s"}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/api","host":"edge.example","mode":"packet-up","extra":{"xPaddingBytes":"1-9","xmux":{"maxConcurrency":8}}},"security":"reality","realitySettings":{"privateKey":"%s","mldsa65Seed":"%s","serverNames":["example.org"],"shortIds":[""]}}}]}`, uuid.NewString(), keys["private_key"], seed)
	nodes, w, err := ExtractNodes([]byte(raw), ExtractOptions{Host: "host", Strict: true}, nil)
	if err != nil || len(w) != 0 || len(nodes) != 1 || !nodes[0].MLDSA65 {
		t.Fatal("MLDSA extraction failed")
	}
	for _, target := range []string{"clash", "singbox", "links", "base64"} {
		r := renderTest(t, nodes, RenderOptions{Target: target})
		if r.Count != 0 || len(r.Warnings) != 1 || r.Warnings[0].Target != target {
			t.Fatal("silent loss of advanced settings")
		}
		checkAbsent(t, r.Body, seed, keys["private_key"], nodes[0].UUID)
	}
	r := renderTest(t, nodes, RenderOptions{Target: "xray"})
	checkAbsent(t, r.Body, seed, keys["private_key"], "privateKey", "mldsa65Seed")
	b, _ := base64.RawURLEncoding.DecodeString(seed)
	k, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
	checkContains(t, r.Body, base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), `"maxConcurrency": 8`, `"xPaddingBytes": "1-9"`, `"mode": "packet-up"`)
	nodes[0].MLDSA65 = false
	if r := renderTest(t, nodes, RenderOptions{Target: "links"}); len(r.Warnings) != 1 {
		t.Fatal("lost extra")
	}
	nodes[0].XHTTPExtra = nil
	checkContains(t, renderTest(t, nodes, RenderOptions{Target: "links"}).Body, "type=xhttp", "mode=packet-up", "path=%2Fapi")
}

func TestUnifiedConfig(t *testing.T) {
	_, nodes := sample(t)
	clash := renderTest(t, nodes, RenderOptions{Target: "clash", UDP: true})
	checkContains(t, clash.Body, "proxies:\n  - name:", "proxy-groups:", "udp: true", "reality-opts:", "ws-opts:", "grpc-opts:", "type: ss", "type: vmess", "type: trojan")
	const realityOption = "      short-id: \"0001\"\n      support-x25519mlkem768: true\n"
	if strings.Count(clash.Body, realityOption) != 2 || strings.Count(clash.Body, "support-x25519mlkem768:") != 2 {
		t.Fatal("expected the Mihomo option in both REALITY nodes only")
	}
	_, groups, ok := strings.Cut(clash.Body, "proxy-groups:\n")
	if !ok || strings.Count(groups, "  - name:") != 2 {
		t.Fatal("expected a single selector and speed test")
	}
	checkContains(t, groups, "name: \"PROXY\"\n    type: select\n    proxies:\n      - \"自动选择\"\n"+yamlNames(clash.Names),
		"name: \"自动选择\"\n    type: url-test\n    proxies:\n"+yamlNames(clash.Names),
		testURL, "interval: 300", "tolerance: 50", "IP-CIDR,149.154.160.0/20,PROXY,no-resolve", "IP-CIDR6,2a0a:f280::/32,PROXY,no-resolve")
	if !strings.HasSuffix(groups, "  - MATCH,PROXY\n") {
		t.Fatal("unmatched destinations must use the selector")
	}

	config := func(target string) clientConfig {
		out := renderTest(t, nodes, RenderOptions{Target: target})
		checkAbsent(t, out.Body, "support-x25519mlkem768")
		var c clientConfig
		if json.Unmarshal([]byte(out.Body), &c) != nil {
			t.Fatal("invalid client JSON")
		}
		return c
	}
	sing := config("singbox")
	if sing.Route["final"] != "proxy" || len(sing.Outbounds) != len(nodes)+3 {
		t.Fatal("bad sing-box default")
	}
	manual, auto := sing.Outbounds[1], sing.Outbounds[2]
	if manual["type"] != "selector" || manual["default"] != "auto" || auto["type"] != "urltest" || auto["url"] != testURL || auto["interval"] != "5m" {
		t.Fatal("bad sing-box selection")
	}
	expected := make([]any, len(clash.Names))
	for i, name := range clash.Names {
		expected[i] = name
	}
	if !reflect.DeepEqual(manual["outbounds"], append([]any{"auto"}, expected...)) || !reflect.DeepEqual(auto["outbounds"], expected) {
		t.Fatal("incomplete sing-box choices")
	}
	xray := config("xray")
	if len(xray.Inbounds) != 2 || xray.Inbounds[0]["port"] != float64(10808) || xray.Inbounds[1]["port"] != float64(10809) || xray.Outbounds[0]["tag"] != "direct" {
		t.Fatal("bad Xray defaults")
	}
	balancer := xray.Routing["balancers"].([]any)[0].(object)
	if xray.Observatory["probeUrl"] != testURL || !reflect.DeepEqual(xray.Observatory["subjectSelector"], []any{"node/"}) ||
		!reflect.DeepEqual(balancer["selector"], xray.Observatory["subjectSelector"]) || balancer["strategy"].(object)["type"] != "leastPing" || balancer["fallbackTag"] != xray.Outbounds[1]["tag"] {
		t.Fatal("bad Xray selection")
	}
	sr, xr := sing.Route["rules"].([]any), xray.Routing["rules"].([]any)
	if sr[0].(object)["action"] != "reject" || xr[0].(object)["outboundTag"] != "block" ||
		!reflect.DeepEqual(xray.Outbounds[len(xray.Outbounds)-1], object{"protocol": "blackhole", "tag": "block"}) {
		t.Fatal("ads must be blocked before routing to a direct or proxy outbound")
	}
	if sr[1].(object)["outbound"] != "direct" || sr[2].(object)["outbound"] != "proxy" || sr[3].(object)["outbound"] != "proxy" ||
		xr[1].(object)["outboundTag"] != "direct" || xr[2].(object)["balancerTag"] != "auto" || xr[3].(object)["balancerTag"] != "auto" || sr[4].(object)["outbound"] != "direct" || sr[5].(object)["outbound"] != "direct" ||
		xr[4].(object)["outboundTag"] != "direct" || xr[5].(object)["outboundTag"] != "direct" ||
		!reflect.DeepEqual(xr[len(xr)-1], object{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}) {
		t.Fatal("inconsistent route order")
	}
	for i, list := range [][]string{fallbackAds, directDomains, proxyDomains} {
		sd := sr[i].(object)["domain_suffix"].([]any)
		xd := xr[i].(object)["domain"].([]any)
		if len(sd) != len(list) || len(xd) != len(list) {
			t.Fatal("incomplete domains")
		}
		for j, d := range list {
			if sd[j] != d || xd[j] != "domain:"+d {
				t.Fatal("inconsistent domain", d)
			}
		}
	}
	if !reflect.DeepEqual(sr[3].(object)["ip_cidr"], xr[3].(object)["ip"]) || len(xr[3].(object)["ip"].([]any)) != len(proxyNetworks) {
		t.Fatal("inconsistent IP routes")
	}

	if !reflect.DeepEqual(sr[5].(object)["ip_cidr"], xr[5].(object)["ip"]) || len(xr[5].(object)["ip"].([]any)) != len(localNetworks) {
		t.Fatal("inconsistent local networks")
	}
	checkContains(t, groups, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve")
	// Small category fixtures exercise precedence independently of downloaded data.
	geo := map[string][]string{
		"category-ads-all":                 fallbackAds,
		"apple-cn":                         {"adcdownload.apple.com"},
		"google-cn":                        {"adservice.google.com", "cache.pack.google.com"},
		"category-game-platforms-download": {"game-download.example"},
		"win-update":                       {"os-update.example"},
		"gfw":                              {"restricted.example"},
		"cn":                               {"qq.com", "jd.com", "baidu.com", "taobao.com", "restricted.example", "steamserver.net"},
	}
	_, rules, _ := strings.Cut(groups, "rules:\n")
	for want, domains := range map[string][]string{
		"REJECT": {
			"chrome.cloudflare-dns.com",
			"doubleclick.net", "ad.doubleclick.net", "pagead2.googlesyndication.com", "www.googleadservices.com",
			"app-measurement.com", "app.adjust.com", "adservice.google.com", "test.adservice.google.com",
		},
		"DIRECT": {
			"router.lan", "localhost", "printer.local",
			"adcdownload.apple.com", "cache.pack.google.com", "game-download.example", "os-update.example",
			"mesu.apple.com", "swcdn.apple.com", "updates.cdn-apple.com", "updates-http.cdn-apple.com",
			"apps.apple.com", "www.qq.com", "jd.com", "www.baidu.com", "www.taobao.com",
			"example.cn", "fonts.googleapis.com", "dl.google.com", "update.googleapis.com", "cdn.content.steampowered.com",
			"client-update.steampowered.com", "client-update.fastly.steamstatic.com", "client-update.akamai.steamstatic.com",
			"cache1-hkg1.steamcontent.com", "cdn-qc.content.steamchina.com", "xz.pphimalayanrt.com",
			"steampipe.akamaized.net", "st.dl.eccdnx.com", "dl.delivery.mp.microsoft.com", "dl.playstation.net",
		},
		"PROXY": {
			"cloudflare-dns.com", "sub.chrome.cloudflare-dns.com",
			"restricted.example",
			"unlisted.example", "panel.example.xyz", "gemini.google.com", "gemini.gstatic.com",
			"notdoubleclick.net", "doubleclick.net.example", "adservice.google.com.example", "adjust.com.example",
			"notgithub.com", "github.com.example", "unrelated.akamaized.net", "notqq.com", "jd.com.example",
			"login.steampowered.com", "api.steampowered.com", "cm0-fra1.steamserver.net", "store.steampowered.com",
			"steamcommunity.com", "store.akamai.steamstatic.com", "www.google.com", "notadservice.google.com", "generativelanguage.googleapis.com",
			"chatgpt.com", "api.anthropic.com", "github.com", "raw.githubusercontent.com", "www.youtube.com", "telegram.org", "x.com",
		},
	} {
		for _, host := range domains {
			got := ""
			for line := range strings.Lines(rules) {
				fields := strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "  - ")), ",")
				if fields[0] == "MATCH" {
					got = fields[1]
					break
				}
				if fields[0] == "DOMAIN" && host == fields[1] {
					got = fields[2]
					break
				}
				domains := geo[fields[1]]
				if fields[0] == "DOMAIN-SUFFIX" {
					domains = []string{fields[1]}
				}
				if slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) }) {
					got = fields[2]
					break
				}
			}
			if got != want {
				t.Errorf("%s routed to %s, want %s", host, got, want)
			}
		}
	}
}

func TestNodeSelection(t *testing.T) {
	_, nodes := sample(t)
	nodes[0].Name, nodes[1].Name = "direct", "HK #1 & JP"
	x := renderTest(t, nodes, RenderOptions{Target: "xray", XrayNode: nodes[1].Name})
	if x.Count != 1 || x.Names[0] != nodes[1].Name {
		t.Fatal("wrong pinned name")
	}
	checkContains(t, x.Body, nodes[1].UUID, `"outboundTag": "node/HK #1 \u0026 JP"`, "domain:steamcontent.com", "domain:adservice.google.com", `"protocol": "blackhole"`)
	checkAbsent(t, x.Body, nodes[0].UUID, "balancerTag", "observatory")
	if _, err := Render(nodes, RenderOptions{Target: "xray", XrayNode: nodes[1].Name, Exclude: "HK"}); err == nil {
		t.Fatal("pinned a filtered node")
	}
	for _, target := range []string{"clash", "singbox", "xray"} {
		r := renderTest(t, nodes, RenderOptions{Target: target, Exclude: ".*"})
		checkAbsent(t, r.Body, "urltest", "url-test", "balancerTag", "observatory", ",PROXY", `"outbound": "proxy"`)
		if target == "clash" {
			checkContains(t, r.Body, "GEOSITE,category-ads-all,REJECT", "GEOSITE,gfw,REJECT")
			if !strings.HasSuffix(r.Body, "  - MATCH,REJECT\n") {
				t.Fatal("no proxy available")
			}
			continue
		}
		checkContains(t, r.Body, "doubleclick.net", "adservice.google.com")
		var c clientConfig
		if err := json.Unmarshal([]byte(r.Body), &c); err != nil {
			t.Fatal(err)
		}
		where, key, want := c.Route, "action", "reject"
		if target == "xray" {
			where, key, want = c.Routing, "outboundTag", "block"
		}
		rules := where["rules"].([]any)
		if rules[len(rules)-1].(object)[key] != want {
			t.Fatal("empty subscription leaked unmatched traffic", target)
		}
	}
	nodes[0].Name, nodes[1].Name = "proxy", "auto"
	r := renderTest(t, nodes[:2], RenderOptions{Target: "singbox"})
	checkContains(t, r.Body, "proxy #2", "auto #2")
	nodes[0].Name = "PROXY"
	nodes[1].Name = "a\n  - bad: \"quoted\" \\"
	nodes[2].Name = "自动选择"
	nodes[3].Password = "pw\nproxy-groups: []\x00"
	r = renderTest(t, nodes, RenderOptions{Target: "clash"})
	checkContains(t, r.Body, `name: "PROXY #2"`, `name: "自动选择 #2"`, `\"quoted\"`, `pw\nproxy-groups: []\u0000`)
	checkAbsent(t, r.Body, "\n  - bad:", "\nproxy-groups: []")
	r = renderTest(t, nodes, RenderOptions{Target: "clash", Exclude: ".*"})
	checkContains(t, r.Body, "proxies: []", "MATCH,REJECT")
}

func TestFilteringAndEmoji(t *testing.T) {
	for code, flag := range map[string]string{"hk": "🇭🇰", "JP": "🇯🇵", "US": "🇺🇸", "ID": "🇮🇩", "IN": "🇮🇳", "PRIVATE": "", "ZZ": "", "XX": "", "1A": "", "": ""} {
		if got := countryFlag(code); got != flag {
			t.Errorf("%q mapped to %q", code, got)
		}
	}
	_, n := sample(t)
	n[0].Name = "日本 HK · vless-in"
	if got := renderTest(t, n[:1], RenderOptions{Target: "links"}).Names[0]; got != n[0].Name {
		t.Fatal("guessed a flag from the name or inbound")
	}
	n[0].Host = "one.example"
	countries := map[string]string{n[0].Host: "CA", n[1].Host: "JP"}
	n[0].Name, n[1].Name, n[2].Name, n[3].Name = "US 1", "HK 2", "hk 3", "HK 2"
	r := renderTest(t, n[:4], RenderOptions{Target: "links", Sort: "name", Include: "^(hk|us)", Exclude: "3$", CountryByHost: countries})
	if !reflect.DeepEqual(r.Names, []string{"🇯🇵 HK 2", "🇯🇵 HK 2 #2", "🇨🇦 US 1"}) || n[0].Name != "US 1" {
		t.Fatal("ordering, filtering or copy failed")
	}
	n[0].Name = "🇺🇸 US [test"
	r = renderTest(t, n, RenderOptions{Target: "links", Include: "[TEST", CountryByHost: countries})
	if r.Count != 1 || r.Names[0] != n[0].Name {
		t.Fatal("literal fallback or flag duplication")
	}
	for _, o := range []RenderOptions{{Target: "unknown"}, {Sort: "bad"}, {Include: strings.Repeat("a", 257)}, {Exclude: strings.Repeat("a", 257)}} {
		if _, err := Render(n, o); err == nil {
			t.Fatal("accepted invalid options")
		}
	}
}

func TestTargetAndHeaders(t *testing.T) {
	for _, tc := range []struct {
		ua, query string
		portal    bool
		want      string
	}{
		{"Mozilla/5.0", "", true, "html"}, {"Mozilla/5.0", "auto", false, "base64"}, {"Mozilla/5.0 Shadowrocket", "", true, "base64"},
		{"Mozilla Clash-Verge", "auto", true, "clash"}, {"Mihomo", "", false, "clash"}, {"stash", "", false, "clash"},
		{"sing-box", "", true, "singbox"}, {"SFI", "", false, "singbox"}, {"Karing", "", false, "singbox"},
		{"clash", "xray", true, "xray"}, {"sing-box", "links", false, "links"}, {"clash", "bogus", true, ""}, {"", "html", false, "html"}, {"curl", "", true, "base64"},
	} {
		if got := DetectTarget(tc.ua, "text/html, */*", tc.query, tc.portal); got != tc.want {
			t.Errorf("target %q = %q, want %q", tc.ua, got, tc.want)
		}
	}
	if DetectTarget("Mozilla", "*/*", "", true) != "base64" || FormatUserInfo(-1, 2, 3, -4) != "upload=0; download=2; total=3; expire=0" || FormatProfileTitle("测试") != "base64:5rWL6K+V" {
		t.Fatal("header formatting")
	}
}

func TestQRStructure(t *testing.T) {
	for v := 1; v <= 15; v++ {
		n := qrVersions[v].data - 2
		if v >= 10 {
			n--
		}
		q, err := encodeQR(strings.Repeat("a", n))
		if err != nil || q.size != 17+4*v {
			t.Fatalf("version %d sizing", v)
		}
		size := q.size
		dark := func(x, y int) bool { return q.dark[y*size+x] }
		for _, corner := range [][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}} {
			for y := range 7 {
				for x := range 7 {
					want := x == 0 || y == 0 || x == 6 || y == 6 || x >= 2 && x <= 4 && y >= 2 && y <= 4
					if dark(corner[0]+x, corner[1]+y) != want {
						t.Fatalf("v%d finder", v)
					}
				}
			}
		}
		for i := 8; i < size-8; i++ {
			if dark(6, i) != (i%2 == 0) || dark(i, 6) != (i%2 == 0) {
				t.Fatalf("v%d timing", v)
			}
		}
		format := 0
		for i := range 15 {
			bit := dark(size-1-i, 8)
			if i >= 8 {
				bit = dark(8, size-15+i)
			}
			if bit {
				format |= 1 << i
			}
		}
		switch format {
		case 0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976:
		default:
			t.Fatalf("v%d invalid L format %x", v, format)
		}
		free := 0
		for _, fixed := range q.fixed {
			if !fixed {
				free++
			}
		}
		if free/8 != qrVersions[v].data+qrVersions[v].blocks*qrVersions[v].parity || !dark(8, size-8) {
			t.Fatalf("v%d capacity or fixed dark module", v)
		}
	}
}

func TestQRSVG(t *testing.T) {
	for _, s := range []string{"a", "https://s.example/" + strings.Repeat("a", 100), strings.Repeat("好", 100), strings.Repeat("a", 520), "<script>alert(0)</script>"} {
		svg, err := GenerateQRSVG(s)
		var root struct {
			XMLName xml.Name
			Path    []struct {
				D string `xml:"d,attr"`
			} `xml:"path"`
		}
		if err != nil || xml.Unmarshal([]byte(svg), &root) != nil || root.XMLName.Local != "svg" || len(root.Path) != 1 || !strings.HasPrefix(root.Path[0].D, "M4 4h7") {
			t.Fatal("malformed SVG")
		}
		checkContains(t, svg, `viewBox="0 0 `, `fill="white"`, `shape-rendering="crispEdges"`)
		checkAbsent(t, svg, "<script", "https://s.example")
	}
	for _, n := range []int{0, 521, 1001} {
		if svg, err := GenerateQRSVG(strings.Repeat("a", n)); err == nil || svg != "" {
			t.Fatal("invalid length accepted")
		}
	}
}

func TestPortal(t *testing.T) {
	d := PortalData{Title: `"><script>alert('test')</script>`, Status: "已启用", StatusKind: "active", Upload: 1024, Download: 1024, Quota: 4096, Expiry: time.Date(2026, 12, 1, 11, 0, 0, 0, time.FixedZone("Asia", 8*3600)), SubURL: "https://sub.example/s/token", NodeNames: []string{"<img src=x>", "HK"}, Warnings: []SkipWarning{{Client: "hidden-client", Reason: "a & b"}}, AllowClash: true, AllowSingbox: true, AllowXray: true}
	body := RenderPortalHTML(d)
	checkContains(t, body, "&lt;script&gt;", "&lt;img src=x&gt;", "已启用", "2026-12-01 03:00:00 UTC", "2.00 KiB", `value="50"`, "<svg", "prefers-color-scheme", "clash://install-config?url=", "sing-box://import-remote-profile?url=", "?target=clash", "?target=singbox", "?target=links", "?target=xray", "?target=xray&amp;node=HK", "?target=base64", "a &amp; b")
	checkAbsent(t, strings.ToLower(body), "hidden-client", "<script", "javascript:", "onclick=", "xraynexus", "xray nexus", "zgotmplz", "<img ")
	d.NodeNames = []string{"🇭🇰 HK #2 + A&B/?=x"}
	_, link, found := strings.Cut(RenderPortalHTML(d), `href="https://sub.example/s/token?target=xray&amp;node=`)
	encoded, _, _ := strings.Cut(link, `"`)
	encoded = html.UnescapeString(encoded)
	name, err := url.QueryUnescape(encoded)
	if !found || err != nil || name != d.NodeNames[0] || strings.ContainsAny(encoded, "#&?") {
		t.Fatal("invalid node link", encoded)
	}
	d.SubURL = "https://s.example/path?key=abc&target=html"
	d.AllowClash, d.AllowSingbox, d.AllowXray = false, false, false
	body = RenderPortalHTML(d)
	checkContains(t, body, "key=abc&amp;target=base64")
	checkAbsent(t, body, "clash://", "sing-box://", "target=xray")
	d.SubURL = "javascript:alert(1)"
	checkAbsent(t, RenderPortalHTML(d), "javascript:", "<svg")
}

func TestGenerate(t *testing.T) {
	id, err := uuid.Parse(secret(t, "uuid")["uuid"])
	if err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		t.Fatal("bad UUID")
	}
	for kind, n := range map[string]int{"password": 24, "ss2022_128": 16, "ss2022_256": 32} {
		p := secret(t, kind)["password"]
		encoding := base64.StdEncoding
		if kind == "password" {
			encoding = base64.RawURLEncoding
		}
		raw, err := encoding.DecodeString(p)
		if err != nil || len(raw) != n || p == secret(t, kind)["password"] {
			t.Fatal("bad password format or entropy")
		}
	}
	k := secret(t, "reality")
	raw, err := base64.RawURLEncoding.DecodeString(k["private_key"])
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()) != k["public_key"] {
		t.Fatal("bad X25519 keys")
	}
	for _, sid := range []string{k["short_id"], secret(t, "short_id")["short_id"]} {
		if b, err := hex.DecodeString(sid); err != nil || len(b) != 8 {
			t.Fatal("bad short ID")
		}
	}
	if _, err := Generate("unknown"); err == nil {
		t.Fatal("invalid secret kind")
	}
}

func TestRenderRejectsUnsafeOverrides(t *testing.T) {
	_, nodes := sample(t)
	nodes[0].Security = "none"
	nodes[1].Network = "tcp\nrules: []"
	nodes[2].Protocol = "vmess\nrules: []"
	nodes[3].Security = "none"
	for _, target := range []string{"links", "clash", "singbox", "xray"} {
		r := renderTest(t, nodes[:4], RenderOptions{Target: target})
		if r.Count != 0 || len(r.Warnings) != 4 {
			t.Fatal("invalid direct entry accepted")
		}
		checkAbsent(t, r.Body, nodes[0].UUID, nodes[3].Password)
	}
}

func TestClashNativeGeoData(t *testing.T) {
	_, nodes := sample(t)
	opts := RenderOptions{Target: "clash", UDP: true}
	plain := renderTest(t, nodes, opts)
	checkContains(t, plain.Body, "geodata-mode: true\ngeo-auto-update: true\ngeo-update-interval: 24\n",
		"geox-url:\n  geosite: \""+DefaultGeoSiteURL+"\"\n  geoip: \""+DefaultGeoIPURL+"\"\n")
	checkContains(t, plain.Body, "\nsniffer:\n  enable: true\n", "\n  parse-pure-ip: true\n",
		"\n  override-destination: true\n", "\n    QUIC:\n", "\ndns:\n  enable: true\n",
		"\n  enhanced-mode: fake-ip\n", "\n  direct-nameserver:\n", "\n  nameserver-policy:\n")
	checkAbsent(t, plain.Body, "listen:", "rule-providers:", "RULE-SET,", "payload:", "steam@cn", "category-games@cn")
	// The server snapshots can exceed Clash Verge's 4 MiB read limit by themselves.
	opts.Ads.Suffix = slices.Repeat([]string{"advertising.service.example"}, 220_000)
	opts.Mainland.Full = []string{"local-only.example"}
	opts.MainlandIP = []string{"192.0.2.0/24"}
	if got := renderTest(t, nodes, opts); got.Body != plain.Body {
		t.Fatal("server snapshots must not affect the Mihomo subscription")
	}
	many := renderTest(t, slices.Repeat(nodes[:1], 200), opts)
	if len(many.Body) >= 4<<20 || many.Count != 200 {
		t.Fatalf("unexpected profile size %d for %d nodes", len(many.Body), many.Count)
	}
}

func TestGeoSiteAdRules(t *testing.T) {
	_, nodes := sample(t)
	ads := GeoSiteDomains{Suffix: []string{"ad.qq.com", "doubleclick.net"}, Full: []string{"ads.example.org"}}
	for _, target := range []string{"clash", "singbox", "xray", "links", "base64"} {
		opts := RenderOptions{Target: target, Ads: ads}
		got := renderTest(t, nodes, opts)
		checkAbsent(t, got.Body, "adservice.google.com")
		switch target {
		case "clash":
			checkContains(t, got.Body, "rules:\n  - GEOSITE,category-ads-all,REJECT\n  - DOMAIN,chrome.cloudflare-dns.com,REJECT\n  - DOMAIN-SUFFIX,localhost,DIRECT")
			checkAbsent(t, got.Body, "ad.qq.com", "doubleclick.net", "ads.example.org", "rule-providers:")
		case "singbox", "xray":
			var c clientConfig
			if err := json.Unmarshal([]byte(got.Body), &c); err != nil {
				t.Fatal(err)
			}
			routes := c.Route
			want := object{"action": "reject", "domain_suffix": []any{"ad.qq.com", "doubleclick.net"}, "domain": []any{"ads.example.org"}}
			if target == "xray" {
				routes = c.Routing
				want = object{"type": "field", "outboundTag": "block", "domain": []any{"domain:ad.qq.com", "domain:doubleclick.net", "full:ads.example.org"}}
			}
			if first := routes["rules"].([]any)[0]; !reflect.DeepEqual(first, want) {
				t.Fatal(target, first)
			}
		default:
			if got.Body != renderTest(t, nodes, RenderOptions{Target: target}).Body {
				t.Fatal("link export changed", target)
			}
		}
		opts.MetadataOnly = true
		meta, err := Render(nodes, opts)
		if err != nil || meta.Body != "" || meta.Count != got.Count || !reflect.DeepEqual(meta.Names, got.Names) || !reflect.DeepEqual(meta.Warnings, got.Warnings) {
			t.Fatal("metadata mismatch", target, err)
		}
	}
}

func TestSubscriptionProxyDefault(t *testing.T) {
	_, nodes := sample(t)
	opts := RenderOptions{
		Target:     "clash",
		Mainland:   GeoSiteDomains{Suffix: []string{"domestic.example"}, Full: []string{"only.example"}},
		MainlandIP: []string{"203.0.113.0/24", "2001:db8::/32"},
	}
	out := renderTest(t, nodes, opts)
	checkAbsent(t, out.Body, "domestic.example", "only.example", "2001:db8::/32", "MATCH,DIRECT", "DOMAIN-SUFFIX,qq.com,DIRECT")
	remaining := out.Body
	for _, rule := range []string{"GEOSITE,category-ads-all,REJECT", "DOMAIN,chrome.cloudflare-dns.com,REJECT",
		"DOMAIN-SUFFIX,steamcontent.com,DIRECT",
		"GEOSITE,apple-cn,DIRECT", "GEOSITE,google-cn,DIRECT", "GEOSITE,win-update,DIRECT", "GEOSITE,category-game-platforms-download,DIRECT",
		"DOMAIN-SUFFIX,steampowered.com,PROXY", "DOMAIN-SUFFIX,steamserver.net,PROXY", "DOMAIN-SUFFIX,google.com,PROXY",
		"GEOSITE,gfw,PROXY", "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,PROXY\n"} {
		var found bool
		_, remaining, found = strings.Cut(remaining, rule)
		if !found {
			t.Fatal("missing or out of order", rule)
		}
	}
	for _, target := range []string{"singbox", "xray"} {
		opts.Target = target
		out = renderTest(t, nodes[:1], opts)
		var c clientConfig
		if err := json.Unmarshal([]byte(out.Body), &c); err != nil {
			t.Fatal(err)
		}
		if target == "xray" {
			rules := c.Routing["rules"].([]any)
			if !reflect.DeepEqual(rules[4].(object)["domain"], []any{"domain:domestic.example", "full:only.example"}) ||
				!reflect.DeepEqual(rules[len(rules)-1], object{"type": "field", "network": "tcp,udp", "outboundTag": c.Outbounds[1]["tag"]}) {
				t.Fatal("wrong Xray direct rule or single-node default")
			}
		} else {
			rules := c.Route["rules"].([]any)
			if !reflect.DeepEqual(rules[4], object{"domain_suffix": []any{"domestic.example"}, "domain": []any{"only.example"}, "outbound": "direct"}) || c.Route["final"] != "proxy" {
				t.Fatal("wrong sing-box direct rule or default")
			}
		}
		checkContains(t, out.Body, "203.0.113.0/24", "2001:db8::/32")
	}
}

func TestValidateInboundExportMeta(t *testing.T) {
	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	m, err := ValidateInboundExportMeta(InboundExportMeta{PortHopping: " 1-65535,8443 ", HopInterval: 5, SNI: " test.example ", PinSHA256: " " + strings.Repeat("AB:", 31) + "AB ", SPKISHA256: " " + spki + " ", UpMbps: 100000, DownMbps: 100000})
	if err != nil || m.PortHopping != "1-65535,8443" || m.SNI != "test.example" || m.PinSHA256 != strings.Repeat("ab", 32) || m.SPKISHA256 != spki {
		t.Fatalf("%+v %v", m, err)
	}
	for _, valid := range []InboundExportMeta{{}, {PortHopping: strings.Repeat("1,", 15) + "65535-65535", HopInterval: 3600, PinSHA256: m.PinSHA256}} {
		if _, err := ValidateInboundExportMeta(valid); err != nil {
			t.Fatal(err)
		}
	}
	for _, ports := range []string{"0", "65536", "1-65536", "2-1", "1-", "-2", "1-2-3", "1,,2", "1,", "a", "+1", strings.Repeat("1,", 16) + "2"} {
		if _, err := ValidateInboundExportMeta(InboundExportMeta{PortHopping: ports}); err == nil {
			t.Errorf("接受了无效端口 %q", ports)
		}
	}
	for _, bad := range []InboundExportMeta{{HopInterval: -1}, {HopInterval: 4}, {HopInterval: 3601}, {SNI: "host:443"}, {PinSHA256: "ab"}, {PinSHA256: strings.Repeat("z", 64)}, {SPKISHA256: "!"}, {SPKISHA256: "YQ=="}, {UpMbps: -1}, {DownMbps: -1}, {UpMbps: 100001}, {DownMbps: 100001}} {
		if _, err := ValidateInboundExportMeta(bad); err == nil {
			t.Errorf("接受了无效配置 %+v", bad)
		}
	}
}

const hyInbound = `{"inbounds":[{"protocol":"Hysteria","tag":"hy","port":443,
 "settings":{"version":2,"clients":[{"auth":"a@b:/?","email":"alice"}],"users":[{"auth":"other","email":"bob"}]},
 "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"tls.example"},
 "hysteriaSettings":{"auth":"anonymous"},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"mask+secret"}}]}}}]}`

func TestHysteriaClients(t *testing.T) {
	opts := ExtractOptions{Host: "host.example", Strict: true}
	users := strings.Replace(hyInbound, `"clients"`, `"clients":[],"unused"`, 1)
	users = strings.Replace(users, `"network"`, `"method"`, 1)
	anonymous := strings.NewReplacer(`"users"`, `"unusedUsers"`, `"serverName":"tls.example"`, `"alpn":["custom"]`, `"finalmask"`, `"unusedMask"`).Replace(users)
	for _, tc := range []struct{ raw, auth, label, sni, alpn string }{
		{hyInbound, "a@b:/?", "alice", "tls.example", "h3"},
		{users, "other", "bob", "tls.example", "h3"},
		{anonymous, "anonymous", "", "host.example", "custom"},
	} {
		nodes, w, err := ExtractNodes([]byte(tc.raw), opts, nil)
		if err != nil || len(w) != 0 || len(nodes) != 1 {
			t.Fatalf("%v %v", err, w)
		}
		e := nodes[0]
		if e.Protocol != "hysteria2" || e.Network != "hysteria" || e.Password != tc.auth || e.ClientLabel != tc.label || e.SNI != tc.sni || !slices.Equal(e.ALPN, []string{tc.alpn}) || e.Fingerprint != "" {
			t.Fatal("入站提取错误")
		}
	}
	for _, pair := range [][2]string{{`"version":2`, `"version":1`}, {"salamander", "other"}, {"mask+secret", ""}, {`"udp":[`, `"udp":[{},`}, {`"network":"hysteria"`, `"network":"tcp"`}, {`"tls"`, `"none"`}, {"a@b:/?", ""}} {
		raw := strings.Replace(hyInbound, pair[0], pair[1], 1)
		if _, _, err := ExtractNodes([]byte(raw), opts, nil); err != incompatible {
			t.Errorf("%s: %v", pair[0], err)
		}
	}
	opts.InboundMeta = map[string]InboundExportMeta{"hy": {HopInterval: 1}}
	if _, _, err := ExtractNodes([]byte(hyInbound), opts, nil); err == nil {
		t.Fatal("未拒绝错误间隔")
	}
	opts.Strict = false
	if n, w, err := ExtractNodes([]byte(hyInbound), opts, nil); err != nil || len(n) != 0 || len(w) != 1 {
		t.Fatal("未跳过错误配置")
	}
}

func TestHysteriaRender(t *testing.T) {
	raw := []byte(hyInbound)
	pin := strings.Repeat("ab", 32)
	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	opts := ExtractOptions{Host: "2001:db8::1", InboundMeta: map[string]InboundExportMeta{"hy": {SNI: "override.example", PortHopping: "26000-32000", HopInterval: 15, Insecure: true, PinSHA256: strings.ToUpper(pin), SPKISHA256: spki, UpMbps: 20, DownMbps: 100}}}
	nodes, w, err := ExtractNodes(raw, opts, []Selector{{InboundTag: "hy", ClientID: "a@b:/?"}})
	if err != nil || len(w) != 0 || len(nodes) != 1 {
		t.Fatalf("%v %v", err, w)
	}
	items, err := ListExportable(raw)
	if err != nil || len(items) != 1 || items[0].Protocol != "hysteria" || items[0].Email != "alice" {
		t.Fatal("公开列表错误", err)
	}
	for _, v := range []any{items, nodes} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		checkAbsent(t, string(b), "a@b:/?", "mask+secret", "ObfsPassword")
	}
	render := func(target string) RenderResult {
		t.Helper()
		r, err := Render(nodes, RenderOptions{Target: target, UDP: true})
		if err != nil || target != "xray" && (r.Count != 1 || len(r.Warnings) != 0) {
			t.Fatalf("%s %v %v", target, err, r.Warnings)
		}
		return r
	}
	clash := render("clash").Body
	checkContains(t, clash, "type: hysteria2", "port: 443", "udp: true", `ports: "26000-32000"`, "hop-interval: 15", `password: "a@b:/?"`, `up: "20 Mbps"`, `down: "100 Mbps"`, `obfs: "salamander"`, `obfs-password: "mask+secret"`, `sni: "override.example"`, "skip-cert-verify: true", `fingerprint: "`+pin+`"`, "alpn:\n      - \"h3\"")
	checkAbsent(t, clash, "network:", "tls:", "client-fingerprint:")
	link := render("links").Body
	decoded, err := base64.StdEncoding.DecodeString(render("base64").Body)
	if err != nil || string(decoded) != link {
		t.Fatal("链接编码错误")
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "hysteria2" || u.Host != "[2001:db8::1]:443" || u.User.Username() != "a@b:/?" || u.Fragment != "hy" || !reflect.DeepEqual(u.Query(), url.Values{"mport": {"26000-32000"}, "hop-interval": {"15"}, "pinSHA256": {pin}, "sni": {"override.example"}, "insecure": {"1"}, "obfs": {"salamander"}, "obfs-password": {"mask+secret"}}) {
		t.Fatal("分享链接错误")
	}
	var cfg clientConfig
	if err := json.Unmarshal([]byte(render("singbox").Body), &cfg); err != nil {
		t.Fatal(err)
	}
	want := object{"type": "hysteria2", "tag": "hy", "server": opts.Host, "password": "a@b:/?", "server_ports": []any{"26000:32000"}, "hop_interval": "15s", "up_mbps": float64(20), "down_mbps": float64(100), "obfs": object{"type": "salamander", "password": "mask+secret"}, "tls": object{"enabled": true, "server_name": "override.example", "insecure": true, "alpn": []any{"h3"}, "certificate_public_key_sha256": []any{spki}}}
	if !reflect.DeepEqual(cfg.Outbounds[len(cfg.Outbounds)-1], want) {
		t.Fatal("sing-box 出站错误")
	}
	x := render("xray")
	if x.Count != 0 || len(x.Warnings) != 1 || x.Warnings[0].Reason != "Xray JSON 格式暂不导出 Hysteria2 节点，请使用 Clash/Mihomo、sing-box 或分享链接" {
		t.Fatal(x.Warnings)
	}
	checkAbsent(t, x.Body, "hysteria2", "mask+secret", "a@b:/?")
	e := NodeEntry{Protocol: "hysteria2", Port: 443}
	if m := singProxy(e); m["server_port"] != 443 || m["server_ports"] != nil {
		t.Fatal("主端口错误")
	}
	e.PortHopping = "1-2,8443"
	if !reflect.DeepEqual(singProxy(e)["server_ports"], []string{"1:2", "8443:8443"}) {
		t.Fatal("跳跃端口错误")
	}
}
