package classify

import (
	"google.golang.org/protobuf/encoding/protowire"
	"testing"
)

func part(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), b)
}
func group() []byte {
	site := part(1, []byte("Media"))
	for i, match := range []string{"-video-", `^media[0-9]+\.test$`, "example.test", "one.test"} {
		domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(i))
		site = append(site, part(2, append(domain, part(2, []byte(match))...))...)
	}
	return part(1, site)
}

func TestRules(t *testing.T) {
	geo := []byte("cidr,country,region,isp,asn\n192.0.2.0/24,US,,ISP,64500\n192.0.2.128/25,US,Example,Other,64501\n2001:db8::/32,AU,,Demo,AS64502\n")
	rules := []Rule{
		{"broad", "suffix", "example.test", 4, "a", "b"},
		{"specific", "full", "media.example.test", 4, "c", "d"},
		{"site", "geosite", "media", 3, "e", "f"},
		{"override", "regex", `^ads[0-9]+\.example\.test$`, 6, "r", "s"},
		{"network", "cidr", "192.0.2.0/24", 1, "g", "h"},
		{"host", "cidr", "192.0.2.1", 1, "g", "h"},
		{"idna", "suffix", "例子.测试", 1, "g", "h"},
	}
	s, err := Compile(rules, group(), geo)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"media.example.test": "specific", "OTHER.Example.test.": "broad", "ads21.example.test": "override",
		"xmedia5.test": "", "media5.test": "site", "one.test": "site", "some.one.test": "", "notexample.test": "",
		"a-video-test": "site", "xn--fsqu00a.xn--0zwm56d": "idna", "": ""} {
		if got := s.Match(Domain(name), ""); got.ID != want {
			t.Fatal(name, got.ID, want)
		}
	}
	if s.Match("", "192.0.2.1").ID != "host" || s.Match("", "192.0.2.2").ID != "network" {
		t.Fatal("cidr")
	}
	if s.Locate("2001:db8::1234").ASN != "AS64502" || s.Locate("192.0.2.201").ISP != "Other" || s.Locate("192.0.2.1").ISP != "ISP" || s.Locate("127.0.0.1") != (Location{}) {
		t.Fatal("offline lookup")
	}
	if _, e := Compile(rules, []byte{0xfe}, geo); e == nil {
		t.Fatal("invalid data")
	}
	if _, e := Compile(append(rules, rules[0]), group(), geo); e == nil {
		t.Fatal("duplicate id")
	}
	rules[0].Priority = 100
	next, e := Compile(rules, group(), geo)
	if e != nil || s.Version == next.Version || next.Match("media.example.test", "").ID != "broad" {
		t.Fatal("priority or version")
	}
}
