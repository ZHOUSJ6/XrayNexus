package xconfig

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLossless(t *testing.T) {
	raw := `{
 # 临时测试
 "inbounds": [
    { "tag": "first", "port" /* note */ : 443, "settings":{"clients":[{"id":"u","unknown":435643298345634756736}]} },
    // other
    {"tag": "next", "value":"https://test/#///*\u2728"}
 ],
 "unknown": -0.0012300e10,
 "privateKey" : "SENSITIVE",
 "empty": [ /* keep */ ]
}`
	d, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	next, err := d.Edit(Edit{"set", []string{"inbounds", "0", "port"}, json.RawMessage("8443")})
	if err != nil || next.Text != strings.Replace(raw, "443", "8443", 1) {
		t.Fatal("rewrite outside selected span", err)
	}
	for _, tc := range []struct {
		e        Edit
		expected string
	}{
		{Edit{"set", []string{"inbounds", "1", "tag"}, json.RawMessage(`"updated"`)}, strings.Replace(raw, `"next"`, `"updated"`, 1)},
		{Edit{"add", []string{"empty", "-"}, json.RawMessage("true")}, strings.Replace(raw, "keep */ ]", "keep */ true]", 1)},
		{Edit{"add", []string{"inbounds", "1"}, json.RawMessage(`{"a":0}`)}, strings.Replace(raw, `{"tag": "next"`, `{"a":0},{"tag": "next"`, 1)},
	} {
		got, err := d.Edit(tc.e)
		if err != nil || got.Text != tc.expected {
			t.Fatalf("unrelated fields changed for %v: %v", tc.e.Path, err)
		}
	}
	for _, key := range []string{"0", "1"} {
		next, err := d.Edit(Edit{"remove", []string{"inbounds", key}, nil})
		if err != nil || !strings.Contains(next.Text, "// other") {
			t.Fatal("comment lost", err)
		}
	}
}
func TestAmbiguous(t *testing.T) {
	for _, str := range []string{`{"x":0,"\u0078":1}`, `{"x": /*SENSITIVE}`, `{} {}`, `{"x":true,}`, `{"a":{"b":0,"b":1}}`, `{} /*`, `[]`} {
		if _, err := Parse(str); err == nil || strings.Contains(err.Error(), "SENSITIVE") {
			t.Fatal("ambiguous document or secret in error")
		}
	}
	d, _ := Parse(`{"items":[ 1 , /* x */ 2 , 3 ]}`)
	for _, index := range []string{"1", "0", "0"} {
		var err error
		d, err = d.Edit(Edit{"remove", []string{"items", index}, nil})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(d.Text, "/* x */") {
		t.Fatal("comment was deleted")
	}
}
func FuzzDocument(f *testing.F) {
	f.Add(`{"key": [0,true,{}]}`)
	f.Add(`{/* example */ "x":1}`)
	f.Fuzz(func(t *testing.T, text string) {
		d, err := Parse(text)
		if err != nil {
			return
		}
		if !json.Valid(d.JSON) || d.Text != text {
			t.Fatal("invalid document")
		}
		for _, m := range d.root.members {
			if _, err := d.Edit(Edit{"set", []string{m.key}, json.RawMessage("true")}); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Edit(Edit{"remove", []string{m.key}, nil}); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestStaticReferences(t *testing.T) {
	for _, raw := range []string{
		`{"inbounds":[{"protocol":"socks","port":65536}]}`,
		`{"inbounds":[{"protocol":"socks","port":"5000-4500"}]}`,
		`{"outbounds":[{"protocol":"freedom","tag":"a"},{"protocol":"freedom","tag":"a"}]}`,
		`{"routing":{"rules":[{"outboundTag":"missing"}]}}`,
		`{"routing":{"rules":[{"inboundTag":["missing"]}]}}`,
		`{"outbounds":[{"protocol":"freedom","tag":"x","streamSettings":{"sockopt":{"dialerProxy":"y"}}},{"protocol":"freedom","tag":"y","proxySettings":{"tag":"x"}}]}`,
	} {
		d, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = d.Check(); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	d, err := Parse(`{"inbounds":[{"tag":"p","protocol":"vless","port":443,"settings":{"clients":[{"id":"123"}]}}],"outbounds":[{"tag":"d","protocol":"freedom"}],"routing":{"rules":[{"outboundTag":"d","inboundTag":["p"]}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := d.Check(); err != nil || m.Clients != 1 || m.Rules != 1 {
		t.Fatal(m, err)
	}
}

func TestHysteriaClientCount(t *testing.T) {
	for _, tc := range []struct {
		settings string
		want     int
	}{
		{`"clients":[{"auth":"a"}]`, 1},
		{`"users":[{"auth":"b"},{"auth":"c"}]`, 2},
		{`"clients":[],"users":[{"auth":"b"}]`, 1},
		{`"clients":[{"auth":"a"}],"users":[{"auth":"b"},{"auth":"c"}]`, 1},
	} {
		doc, err := Parse(`{"inbounds":[{"protocol":"hysteria","settings":{"version":2,` + tc.settings + `}}]}`)
		if err != nil {
			t.Fatal(err)
		}
		summary, err := doc.Check()
		if err != nil {
			t.Fatal(err)
		}
		if summary.Clients != tc.want {
			t.Errorf("%s 统计为 %d，期望 %d", tc.settings, summary.Clients, tc.want)
		}
	}
}
