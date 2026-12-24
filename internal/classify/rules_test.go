package classify

import (
	"net/netip"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func part(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), b)
}

type siteDomain struct {
	kind  uint64
	value string
}

// siteGroup encodes one GeoSite message; kind follows Xray's Domain enum:
// 0 plain/contains, 1 regex, 2 suffix, 3 full.
func siteGroup(code string, domains ...siteDomain) []byte {
	site := part(1, []byte(code))
	for _, d := range domains {
		kind := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), d.kind)
		site = append(site, part(2, append(kind, part(2, []byte(d.value))...))...)
	}
	return part(1, site)
}
func siteList(groups ...[]byte) []byte {
	var b []byte
	for _, g := range groups {
		b = append(b, g...)
	}
	return b
}

func group() []byte {
	return siteGroup("Media",
		siteDomain{0, "-video-"}, siteDomain{1, `^media[0-9]+\.test$`},
		siteDomain{2, "example.test"}, siteDomain{3, "one.test"},
	)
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

func fieldVarint(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), v)
}
func geoCIDR(ip []byte, prefix uint32) []byte {
	return append(part(1, ip), fieldVarint(2, uint64(prefix))...)
}
func geoEntry(code string, cidrs ...[]byte) []byte {
	b := part(1, []byte(code))
	for _, c := range cidrs {
		b = append(b, part(2, c)...)
	}
	return b
}
func geoList(entries ...[]byte) []byte {
	var b []byte
	for _, e := range entries {
		b = append(b, part(1, e)...)
	}
	return b
}
func ip4(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }
func ip6(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }

func TestGeoIPLookup(t *testing.T) {
	dat := geoList(
		geoEntry("AA", geoCIDR(ip4("8.8.0.0"), 16)),
		geoEntry("BB", geoCIDR(ip4("8.8.8.0"), 24)),
		geoEntry("GOOGLE", geoCIDR(ip4("8.8.8.8"), 32)),
		geoEntry("TELEGRAM", geoCIDR(ip4("91.108.4.0"), 22)),
		geoEntry("PRIVATE", geoCIDR(ip4("10.0.0.0"), 8), geoCIDR(ip6("fc00::"), 7)),
		geoEntry("AA", geoCIDR(ip6("2001:db8::"), 32)),
		geoEntry("BB", geoCIDR(ip6("2001:db8:1::"), 48)),
		geoEntry("CC", geoCIDR(ip6("2001:db8:1::1"), 128)),
		geoEntry("CN-WITHOUT-BGP", geoCIDR(ip4("9.9.9.0"), 24)),
	)
	s, err := Compile(nil, nil, dat)
	if err != nil {
		t.Fatal(err)
	}
	if s.LocationFormat() != "geoip.dat" || s.LocationCount() != 9 {
		t.Fatal("meta", s.LocationFormat(), s.LocationCount())
	}
	for ip, want := range map[string]Location{
		"8.8.8.8":          {Country: "BB", ISP: "GOOGLE"},
		"::ffff:8.8.8.8":   {Country: "BB", ISP: "GOOGLE"},
		"8.8.4.4":          {Country: "AA"},
		"10.1.2.3":         {Country: "PRIVATE"},
		"fc00::1234":       {Country: "PRIVATE"},
		"2001:db8:1::5":    {Country: "BB"},
		"2001:db8:2::5":    {Country: "AA"},
		"2001:db8:1::1":    {Country: "CC"},
		"91.108.4.5":       {ISP: "TELEGRAM"},
		"9.9.9.9":          {},
		"203.0.113.5":      {},
		"nope":             {},
		"2001:db8:ffff::1": {Country: "AA"},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
}

func TestGeoIPBoundaries(t *testing.T) {
	s, err := Compile(nil, nil, geoList(
		geoEntry("ZZ", geoCIDR(ip4("0.0.0.0"), 0)),
		geoEntry("ZX", geoCIDR(ip6("::"), 0)),
		geoEntry("EE", geoCIDR(ip4("1.2.3.4"), 32)),
		geoEntry("FF", geoCIDR(ip6("2001:db8::"), 64)),
		geoEntry("GG", geoCIDR(ip6("2001:db8::1"), 128)),
	))
	if err != nil {
		t.Fatal(err)
	}
	if s.LocationCount() != 5 {
		t.Fatal("count", s.LocationCount())
	}
	for ip, want := range map[string]string{
		"1.2.3.5": "ZZ", "1.2.3.4": "EE", "255.255.255.255": "ZZ",
		"::1": "ZX", "2001:db8::2": "FF", "2001:db8::1": "GG", "::ffff:1.2.3.4": "EE",
	} {
		if got := s.Locate(ip).Country; got != want {
			t.Fatal(ip, got, want)
		}
	}
}

func TestGeoIPDedup(t *testing.T) {
	s, err := Compile(nil, nil, geoList(
		geoEntry("US", geoCIDR(ip4("8.8.8.0"), 24), geoCIDR(ip4("8.8.8.0"), 24)),
		geoEntry("CN", geoCIDR(ip6("2001:db8::1"), 128), geoCIDR(ip6("2001:db8::1"), 128)),
	))
	if err != nil || s.LocationCount() != 2 {
		t.Fatal("dedup", err, s.LocationCount())
	}
	if s.Locate("8.8.8.1").Country != "US" || s.Locate("2001:db8::1").Country != "CN" {
		t.Fatal("dedup lookup")
	}
}

func TestGeoIPInvalid(t *testing.T) {
	for name, bad := range map[string][]byte{
		"garbage":      {0xff},
		"truncated":    {0x0a, 0x05, 0x01},
		"short-ip":     geoList(geoEntry("US", geoCIDR([]byte{1, 2, 3}, 24))),
		"long-ip":      geoList(geoEntry("US", geoCIDR(make([]byte, 20), 24))),
		"no-ip":        geoList(geoEntry("US", fieldVarint(2, 24))),
		"v4-overflow":  geoList(geoEntry("US", geoCIDR(ip4("1.2.3.0"), 33))),
		"v6-overflow":  geoList(geoEntry("US", geoCIDR(ip6("2001:db8::"), 129))),
		"no-cidr":      geoList(geoEntry("US")),
		"skipped-only": geoList(geoEntry("CN-WITHOUT-BGP", geoCIDR(ip4("9.9.9.0"), 24))),
		"blank-code":   geoList(geoEntry("  ")),
		"control-code": geoList(geoEntry("US\x00")),
	} {
		if _, e := Compile(nil, nil, bad); e == nil {
			t.Fatal(name)
		}
	}
}

func TestLocationMeta(t *testing.T) {
	var none *Set
	if none.LocationFormat() != "" || none.LocationCount() != 0 {
		t.Fatal("nil set")
	}
	empty, err := Compile(nil, nil, nil)
	if err != nil || empty.LocationFormat() != "" || empty.LocationCount() != 0 {
		t.Fatal("empty geo", err, empty.LocationFormat(), empty.LocationCount())
	}
	csv := []byte("cidr,country,region,isp,asn\r\n192.0.2.0/24,US,,ISP,64500\n2001:db8::/32,AU,,Demo,AS64502\n")
	s, err := Compile(nil, nil, csv)
	if err != nil || s.LocationFormat() != "csv" || s.LocationCount() != 2 {
		t.Fatal("csv meta", err, s.LocationFormat(), s.LocationCount())
	}
	if s.Locate("192.0.2.5").ISP != "ISP" || s.Locate("2001:db8::1").ASN != "AS64502" || s.Locate("8.8.8.8") != (Location{}) {
		t.Fatal("csv lookup")
	}
}

func TestDefaults(t *testing.T) {
	s, err := Compile(Defaults(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]Rule{
		"api.openai.com":                      {"", "", "", 0, "AI 服务", "OpenAI"},
		"gemini.google.com":                   {"", "", "", 0, "AI 服务", "Google Gemini"},
		"a.generativelanguage.googleapis.com": {"", "", "", 0, "AI 服务", "Google Gemini"},
		"copilot.github.com":                  {"", "", "", 0, "AI 服务", "GitHub Copilot"},
		"github.com":                          {"", "", "", 0, "开发与云", "GitHub"},
		"www.google.com":                      {"", "", "", 0, "综合与办公", "Google"},
		"x.com":                               {"", "", "", 0, "社交媒体", "X"},
		"chat.t.me":                           {"", "", "", 0, "社交媒体", "Telegram"},
	} {
		if got := s.Match(domain, ""); got.Category != want.Category || got.Service != want.Service {
			t.Fatal(domain, got.Category, got.Service, want.Category, want.Service)
		}
	}
}

func TestGeoSiteAdDomains(t *testing.T) {
	var empty *Set
	if suffix, full := empty.AdDomains(); len(suffix)+len(full) != 0 {
		t.Fatal("unexpected domains without a snapshot")
	}
	ads := []siteDomain{
		{2, "DoubleClick.NET"}, {2, "ad.qq.com"}, {2, "ad.qq.com."}, {3, "one.example.org"},
		{0, "ads"}, {1, "^ad[0-9]+"}, {2, "cn"}, {2, "com.cn"}, {2, "127.0.0.1"}, {2, "bad,rule.test"},
	}
	data := siteList(siteGroup("category-ads-all", ads...), siteGroup("CATEGORY-ADS", siteDomain{2, "other.test"}))
	for _, explicit := range []bool{false, true} {
		var rules []Rule
		if explicit {
			rules = []Rule{{"custom", "geosite", "category-ads-all", 5, "c", "s"}}
		}
		s, err := Compile(rules, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		suffix, full := s.AdDomains()
		// CATEGORY-ADS is already used for traffic labels, not for subscriptions.
		if s.SiteCount() != len(ads)+1 || !slices.Equal(suffix, []string{"ad.qq.com", "doubleclick.net"}) ||
			!slices.Equal(full, []string{"one.example.org"}) {
			t.Fatal(s.SiteCount(), suffix, full)
		}
		want := ""
		if explicit {
			want = "custom"
		}
		if got := s.Match("ad.qq.com", ""); got.ID != want {
			t.Fatal("unexpected traffic classification", got)
		}
	}
}

func TestGeoSiteFallback(t *testing.T) {
	var none *Set
	if none.SiteCount() != 0 {
		t.Fatal("nil set")
	}
	sites := siteList(
		siteGroup("Media", siteDomain{2, "media.test"}),
		siteGroup("BILIBILI", siteDomain{2, "bilibili.com"}, siteDomain{2, "hdslb.com"}, siteDomain{2, "overlap.test"}),
		siteGroup("CATEGORY-DEV", siteDomain{2, "golang.org"}, siteDomain{2, "overlap.test"}, siteDomain{2, "region.test"}),
		siteGroup("GEOLOCATION-!CN", siteDomain{2, "somewhere.net"}, siteDomain{2, "overlap.test"}, siteDomain{2, "region.test"}),
	)
	rules := []Rule{
		{"explicit", "suffix", "media.test", 5, "c", "s"},
		{"site", "geosite", "media", 4, "e", "f"}, // required category, counted once
	}
	s, err := Compile(rules, sites, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.SiteCount() != 10 {
		t.Fatal("site count", s.SiteCount())
	}
	for domain, want := range map[string]Rule{
		"www.media.test":    {"explicit", "suffix", "media.test", 5, "c", "s"},
		"api.bilibili.com":  {"geosite:bilibili", "geosite", "bilibili", 0, "视频媒体", "Bilibili"},
		"www.hdslb.com":     {"geosite:bilibili", "geosite", "bilibili", 0, "视频媒体", "Bilibili"},
		"overlap.test":      {"geosite:bilibili", "geosite", "bilibili", 0, "视频媒体", "Bilibili"},
		"golang.org":        {"geosite:category-dev", "geosite", "category-dev", 0, "开发与云", "开发工具"},
		"region.test":       {"geosite:category-dev", "geosite", "category-dev", 0, "开发与云", "开发工具"},
		"www.somewhere.net": {"geosite:geolocation-!cn", "geosite", "geolocation-!cn", 0, "海外服务", "其他海外"},
		"unknown.test":      {},
	} {
		if got := s.Match(Domain(domain), ""); got != want {
			t.Fatal(domain, got, want)
		}
	}
	if _, err := Compile(rules, siteGroup("OTHER", siteDomain{2, "x.test"}), nil); err == nil || err.Error() != "GeoSite 中没有所选分类" {
		t.Fatal("missing required category", err)
	}
	trimmed, err := Compile(Defaults(), siteGroup("SOMETHING-ELSE", siteDomain{2, "x.test"}), nil)
	if err != nil || trimmed.SiteCount() != 0 || len(trimmed.geoSiteFallbacks) != 0 {
		t.Fatal("trimmed file", err, trimmed.SiteCount(), len(trimmed.geoSiteFallbacks))
	}
}

func TestGeoSiteDataValidation(t *testing.T) {
	for name, bad := range map[string][]byte{
		"garbage":   {0xfe},
		"no-groups": {0x08, 0x01}, // valid protobuf varint field, but no GeoSite entry
	} {
		if _, err := Compile(Defaults(), bad, nil); err == nil {
			t.Fatal(name)
		}
	}
}

func TestGeoIPFallback(t *testing.T) {
	dat := geoList(
		geoEntry("TELEGRAM", geoCIDR(ip4("91.108.4.0"), 22)),
		geoEntry("CLOUDFLARE", geoCIDR(ip4("104.16.0.0"), 12)),
		geoEntry("PRIVATE", geoCIDR(ip4("10.0.0.0"), 8)),
		geoEntry("US", geoCIDR(ip4("203.0.113.0"), 24)),
	)
	s, err := Compile(nil, nil, dat)
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]Rule{
		"91.108.4.5":  {"geoip:telegram", "cidr", "", 0, "社交媒体", "Telegram"},
		"104.16.1.2":  {"geoip:cloudflare", "cidr", "", 0, "开发与云", "Cloudflare"},
		"10.1.2.3":    {"geoip:private", "cidr", "", 0, "内网直连", "Private"},
		"203.0.113.7": {"geoip:direct", "cidr", "", 0, "IP 直连", "US"},
		"8.8.8.8":     {},
	} {
		if got := s.Match("", target); got != want {
			t.Fatal(target, got, want)
		}
	}
	rules := []Rule{{"mine", "cidr", "91.108.4.0/22", 0, "自建", "自建网段"}}
	s2, err := Compile(rules, nil, dat)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Match("", "91.108.4.5"); got.ID != "mine" {
		t.Fatal("explicit cidr first", got)
	}
}

func TestSubscriptionMainlandRoutes(t *testing.T) {
	geo := geoList(
		geoEntry("CN", geoCIDR(ip4("203.0.113.17"), 24), geoCIDR(ip4("203.0.113.0"), 24), geoCIDR(ip6("2001:db8::"), 32)),
		geoEntry("CN", geoCIDR(ip4("0.0.0.0"), 0), geoCIDR(ip6("::"), 0)),
		geoEntry("OTHER", geoCIDR(ip4("192.0.2.0"), 24)),
	)
	sites := siteList(
		siteGroup("GEOLOCATION-CN", siteDomain{2, "jd.com"}, siteDomain{3, "www.example.org"}, siteDomain{0, "ignore"}),
		siteGroup("GEOLOCATION-!CN", siteDomain{2, "other.example"}),
	)
	set, err := Compile(nil, sites, geo)
	if err != nil {
		t.Fatal(err)
	}
	suffix, full, networks := set.MainlandRoutes()
	if !slices.Equal(suffix, []string{"jd.com"}) || !slices.Equal(full, []string{"www.example.org"}) ||
		!slices.Equal(networks, []string{"2001:db8::/32", "203.0.113.0/24"}) {
		t.Fatal(suffix, full, networks)
	}
	set, err = Compile(nil, nil, []byte("cidr,country,region,isp,asn\n203.0.113.0/24,CN,,,\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, networks := set.MainlandRoutes(); len(networks) != 0 {
		t.Fatal("custom labels influenced routing")
	}
}
