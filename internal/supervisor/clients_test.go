package supervisor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"xraynexus/internal/meter"
)

// clientsConfig covers every supported protocol, a JSONC comment, untagged
// inbounds, an unusable tag, and vless clients with and without email.
const clientsConfig = `{
 // comment to prove JSONC parsing survives extraction
 "inbounds":[
  {"tag":"vless-in","port":443,"protocol":"VLESS","settings":{"clients":[
    {"id":"5ca26f5b-1b2c-4a3d-9e1f-2c3d4e5f6071","email":"alice@example.com"},
    {"id":"0f8e7d6c-5b4a-3928-8172-6f5e4d3c2b1a"},
    {"email":"erica@example.com"}
  ]}},
  {"tag":"vmess-in","port":8443,"protocol":"vmess","settings":{"clients":[
    {"id":"b831381d-6324-4d53-ad4f-8cda48b30811","email":"bob@example.com"}
  ]}},
  {"tag":"trojan-in","port":9443,"protocol":"Trojan","settings":{"clients":[
    {"password":"trojan-pass-never-leak","email":"carol@example.com"},
    {"password":"trojan-pass2-never-leak","email":"bad\tmail"}
  ]}},
  {"port":10443,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"ss-psk-never-leak","clients":[
    {"password":"ss-user-pass-never-leak","email":"dave@example.com"}
  ]}},
  {"tag":"socks-in","port":10800,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"eve","pass":"socks-pass-never-leak"}]}},
  {"tag":"http-in","port":10801,"protocol":"http","settings":{"accounts":[{"user":"frank","pass":"http-pass-never-leak"}]}},
  {"tag":"dokodemo","port":10802,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}},
  {"port":10803,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"untagged","pass":"socks-pass2-never-leak"}]}},
  {"port":10804,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"gina","pass":"socks-pass3-never-leak"}]}},
  {"tag":"bad\ttag","port":10805,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"hank","pass":"socks-pass4-never-leak"}]}},
  {"tag":"hy-a","protocol":"hysteria","settings":{"version":2,"clients":[{"auth":"hy-secret"},{"auth":"hy-secret2","email":"ivy"}],"users":[{"auth":"ignored","email":"ignored"}]}},
  {"tag":"hy-b","protocol":"hysteria","settings":{"version":2,"users":[{"auth":"hy-secret3","email":"jay"}]}},
  {"tag":"hy-c","protocol":"hysteria","settings":{"version":2,"clients":[],"users":[{"auth":"hy-secret4","email":"bad\tmail"}]}}
 ],
 "outbounds":[{"protocol":"freedom"}]
}`

func bindingKey() []byte { return []byte(hex.EncodeToString(bytes.Repeat([]byte{0x5A}, 32))) }

// TestPseudonymMatchesMeter pins byte-for-byte parity between pseudonym and
// meter.Registry.User across key sizes and label shapes, including the
// unknown-user behaviour for short keys and empty labels.
func TestPseudonymMatchesMeter(t *testing.T) {
	labels := []string{
		"uuid/5ca26f5b-1b2c-4a3d-9e1f-2c3d4e5f6071",
		"alice@example.com",
		"eve",
		"",
		"ünïcödé@例え.jp",
		"bad\tmail",
		strings.Repeat("x", 300),
	}
	keys := [][]byte{
		[]byte(hex.EncodeToString(bytes.Repeat([]byte{0xAB}, 32))),
		bytes.Repeat([]byte{'k'}, 64),
		bytes.Repeat([]byte{'k'}, 32),
		bytes.Repeat([]byte{'k'}, 31),
		nil,
	}
	for _, key := range keys {
		reg := meter.New(key, 1)
		for _, label := range labels {
			if got, want := pseudonym(key, label), reg.User(label); got != want {
				t.Fatalf("key %d bytes, label %q: pseudonym %q != meter %q", len(key), label, got, want)
			}
		}
	}
}

func TestExtractClientBindings(t *testing.T) {
	key := bindingKey()
	got := extractClientBindings(clientsConfig, key)
	reg := meter.New(key, 1)
	type expect struct {
		tag, protocol, label, raw string
		index                     int
	}
	// raw is the exact label the core's dispatcher would hash for that client.
	wants := []expect{
		{"vless-in", "vless", "alice@example.com", "uuid/5ca26f5b-1b2c-4a3d-9e1f-2c3d4e5f6071", 0},
		{"vless-in", "vless", "", "uuid/0f8e7d6c-5b4a-3928-8172-6f5e4d3c2b1a", 1},
		{"vless-in", "vless", "erica@example.com", "erica@example.com", 2},
		{"vmess-in", "vmess", "bob@example.com", "uuid/b831381d-6324-4d53-ad4f-8cda48b30811", 0},
		{"trojan-in", "trojan", "carol@example.com", "carol@example.com", 0},
		{"trojan-in", "trojan", "", "bad\tmail", 1},
		{"shadowsocks#3", "shadowsocks", "dave@example.com", "dave@example.com", 0},
		{"socks-in", "socks", "eve", "eve", 0},
		{"http-in", "http", "frank", "frank", 0},
		{"socks#7", "socks", "untagged", "untagged", 0},
		{"socks#8", "socks", "gina", "gina", 0},
		{"socks#9", "socks", "hank", "hank", 0},
		{"hy-a", "hysteria", "ivy", "ivy", 1},
		{"hy-b", "hysteria", "jay", "jay", 0},
		{"hy-c", "hysteria", "", "bad\tmail", 0},
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d bindings, want %d: %+v", len(got), len(wants), got)
	}
	for i, w := range wants {
		b := got[i]
		if b.InboundTag != w.tag || b.Protocol != w.protocol || b.ClientIndex != w.index || b.Label != w.label {
			t.Fatalf("binding %d: %+v, want %+v", i, b, w)
		}
		if b.UserID != reg.User(w.raw) {
			t.Fatalf("binding %d: UserID %q does not match meter pseudonym for %q", i, b.UserID, w.raw)
		}
		if len(b.UserID) != 32 {
			t.Fatalf("binding %d: unusable pseudonym %q", i, b.UserID)
		}
	}
	if bad := extractClientBindings("{oops", key); bad != nil {
		t.Fatalf("malformed config produced %+v", bad)
	}
	if bad := extractClientBindings(clientsConfig, key[:31]); bad != nil {
		t.Fatalf("short key produced %+v", bad)
	}
	if bad := extractClientBindings("", key); bad != nil {
		t.Fatal("empty config produced bindings")
	}
}

func TestExtractClientBindingsCap(t *testing.T) {
	key := bindingKey()
	var b strings.Builder
	b.WriteString(`{"inbounds":[{"tag":"bulk","protocol":"socks","settings":{"accounts":[{"user":"u0","pass":"p"}`)
	for i := 1; i < 5000; i++ {
		fmt.Fprintf(&b, `,{"user":"u%d","pass":"p"}`, i)
	}
	b.WriteString(`]}}],"outbounds":[{"protocol":"freedom"}]}`)
	got := extractClientBindings(b.String(), key)
	if len(got) != maxClientBindings {
		t.Fatalf("capped at %d bindings, want %d", len(got), maxClientBindings)
	}
	for i, c := range got {
		if c.ClientIndex != i || c.UserID == "" || c.InboundTag != "bulk" {
			t.Fatalf("binding %d: %+v", i, c)
		}
	}
}

// TestReportMarshalHasNoSecrets proves the wire format never carries a UUID,
// password, PSK, account secret or the pseudonym key itself.
func TestReportMarshalHasNoSecrets(t *testing.T) {
	key := bindingKey()
	r := Report{
		ID:          7,
		Result:      "confirmed",
		State:       "running",
		Version:     "26.11.9",
		Fingerprint: fingerprint(clientsConfig),
		Uptime:      90,
		Clients:     extractClientBindings(clientsConfig, key),
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, secret := range []string{
		"5ca26f5b-1b2c-4a3d-9e1f-2c3d4e5f6071",
		"0f8e7d6c-5b4a-3928-8172-6f5e4d3c2b1a",
		"b831381d-6324-4d53-ad4f-8cda48b30811",
		"uuid/",
		"trojan-pass-never-leak", "trojan-pass2-never-leak",
		"ss-psk-never-leak", "ss-user-pass-never-leak",
		"socks-pass-never-leak", "socks-pass2-never-leak",
		"socks-pass3-never-leak", "socks-pass4-never-leak",
		"http-pass-never-leak", "hy-secret",
		string(key),
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("report leaks %q: %s", secret, s)
		}
	}
	if !r.Valid() {
		t.Fatal("extracted bindings failed validation")
	}
	var back Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Clients) != 15 {
		t.Fatalf("round-trip lost bindings: %d", len(back.Clients))
	}
}

func TestReportValid(t *testing.T) {
	key := bindingKey()
	userID := pseudonym(key, "eve")
	base := Report{ID: 3, Result: "confirmed", State: "running", Version: "26.11.9", Fingerprint: strings.Repeat("ab", 32), Uptime: 9}
	if !base.Valid() {
		t.Fatal("legacy report without clients rejected")
	}
	good := ClientBinding{InboundTag: "socks-in", Protocol: "socks", ClientIndex: 0, Label: "eve", UserID: userID}
	withClients := base
	withClients.Clients = []ClientBinding{good}
	if !withClients.Valid() {
		t.Fatal("valid binding rejected")
	}
	// Client bounds must hold even on the fresh-node path that returns early.
	stopped := Report{State: "stopped", Clients: []ClientBinding{good}}
	if !stopped.Valid() {
		t.Fatal("stopped report with valid clients rejected")
	}
	stopped.Clients[0].UserID = ""
	if stopped.Valid() {
		t.Fatal("invalid client accepted on stopped report")
	}
	reject := func(name string, mutate func(*ClientBinding)) {
		t.Helper()
		c := good
		mutate(&c)
		r := base
		r.Clients = []ClientBinding{c}
		if r.Valid() {
			t.Fatalf("accepted invalid binding %s: %+v", name, c)
		}
	}
	reject("empty userid", func(c *ClientBinding) { c.UserID = "" })
	reject("short userid", func(c *ClientBinding) { c.UserID = userID[:31] })
	reject("long userid", func(c *ClientBinding) { c.UserID = userID + "ab" })
	reject("uppercase userid", func(c *ClientBinding) { c.UserID = strings.ToUpper(userID) })
	reject("non-hex userid", func(c *ClientBinding) { c.UserID = "z" + userID[1:] })
	reject("negative index", func(c *ClientBinding) { c.ClientIndex = -1 })
	reject("empty tag", func(c *ClientBinding) { c.InboundTag = "" })
	reject("long tag", func(c *ClientBinding) { c.InboundTag = strings.Repeat("t", 129) })
	reject("control char tag", func(c *ClientBinding) { c.InboundTag = "bad\ttag" })
	reject("empty protocol", func(c *ClientBinding) { c.Protocol = "" })
	reject("uppercase protocol", func(c *ClientBinding) { c.Protocol = "SOCKS" })
	reject("punctuated protocol", func(c *ClientBinding) { c.Protocol = "socks;drop" })
	reject("long protocol", func(c *ClientBinding) { c.Protocol = strings.Repeat("s", 33) })
	reject("long label", func(c *ClientBinding) { c.Label = strings.Repeat("l", 129) })
	reject("control char label", func(c *ClientBinding) { c.Label = "bad\nlabel" })
	flood := base
	for i := 0; i <= maxClientBindings; i++ {
		flood.Clients = append(flood.Clients, ClientBinding{InboundTag: "in", Protocol: "socks", ClientIndex: i, UserID: userID})
	}
	if flood.Valid() {
		t.Fatal("accepted more than maxClientBindings entries")
	}
}

func TestClientBindingsCache(t *testing.T) {
	key := bindingKey()
	m := &Manager{db: &stateStore{userKey: key}, saved: checkpoint{Active: snapshot{Text: clientsConfig}}}
	first := m.clientBindings()
	second := m.clientBindings()
	if len(first) != 15 || &first[0] != &second[0] {
		t.Fatal("bindings were not cached by fingerprint")
	}
	if r := m.Report(); len(r.Clients) != len(first) {
		t.Fatalf("Report lost client bindings: %d", len(r.Clients))
	}
	m.saved.Active.Text = strings.Replace(clientsConfig, `"tag":"vless-in"`, `"tag":"renamed"`, 1)
	third := m.clientBindings()
	if &first[0] == &third[0] {
		t.Fatal("changed config reused stale bindings")
	}
	if third[0].InboundTag != "renamed" {
		t.Fatalf("re-extraction missing: %+v", third[0])
	}
	// An empty active configuration must not churn the cache or produce bindings.
	m.saved.Active.Text = ""
	for i := 0; i < 2; i++ {
		if got := m.clientBindings(); got != nil {
			t.Fatalf("empty config produced bindings: %+v", got)
		}
	}
}

func TestRequiresRestartHandover(t *testing.T) {
	for _, tc := range []struct {
		inbounds string
		want     bool
	}{
		{`{"protocol":"vless","listen":"0.0.0.0"}`, false},
		{`{"protocol":"vless","listen":"/tmp/xray.sock"}`, true},
		{`{"protocol":"vless","listen":"@xray"}`, true},
		{`{"protocol":"vless"},{"protocol":"hysteria","settings":{"version":2}}`, true},
		{`{"protocol":"hysteria","streamSettings":{"finalmask":{"udp":[{}]}}}`, true},
	} {
		if got := requiresRestartHandover(`{"inbounds":[` + tc.inbounds + `]}`); got != tc.want {
			t.Errorf("%s 重启判断为 %v，期望 %v", tc.inbounds, got, tc.want)
		}
	}
}
