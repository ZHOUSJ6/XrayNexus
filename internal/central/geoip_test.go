package central

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"xraynexus/internal/classify"
)

// buildGeoIPDat encodes country→CIDR entries as an Xray geoip.dat protobuf
// (GeoIPList: repeated GeoIP entry=1 {country_code=1, repeated CIDR cidr=2
// {ip=1, prefix=2}}), the layout Loyalsoldier/geoip publishes.
func buildGeoIPDat(t *testing.T, entries map[string][]string) []byte {
	t.Helper()
	var list []byte
	for _, country := range slices.Sorted(maps.Keys(entries)) {
		var geo []byte
		geo = protowire.AppendTag(geo, 1, protowire.BytesType)
		geo = protowire.AppendString(geo, country)
		for _, cidr := range entries[country] {
			addr := netip.MustParsePrefix(cidr).Addr()
			var raw []byte
			if addr.Is4() {
				b := addr.As4()
				raw = b[:]
			} else {
				b := addr.As16()
				raw = b[:]
			}
			var row []byte
			row = protowire.AppendTag(row, 1, protowire.BytesType)
			row = protowire.AppendBytes(row, raw)
			row = protowire.AppendTag(row, 2, protowire.VarintType)
			row = protowire.AppendVarint(row, uint64(netip.MustParsePrefix(cidr).Bits()))
			geo = protowire.AppendTag(geo, 2, protowire.BytesType)
			geo = protowire.AppendBytes(geo, row)
		}
		list = protowire.AppendTag(list, 1, protowire.BytesType)
		list = protowire.AppendBytes(list, geo)
	}
	return list
}

// geoIPFixture serves a .dat payload and its checksum over a local TLS server
// and counts how many times the database itself was downloaded.
type geoIPFixture struct {
	server    *httptest.Server
	checksum  string
	downloads atomic.Int32
}

func newGeoIPFixture(t *testing.T, body []byte, checksumLine string) *geoIPFixture {
	return newDatFixture(t, "geoip.dat", body, checksumLine, true)
}

// newDatFixture serves one named library file and its checksum; withDowngrade
// adds the HTTP-downgrading redirect path only the GeoIP tests exercise.
func newDatFixture(t *testing.T, name string, body []byte, checksumLine string, withDowngrade bool) *geoIPFixture {
	t.Helper()
	f := &geoIPFixture{checksum: checksumLine}
	if f.checksum == "" {
		sum := sha256.Sum256(body)
		f.checksum = hex.EncodeToString(sum[:]) + "  " + name + "\n"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+name+".sha256sum", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(f.checksum))
	})
	mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, _ *http.Request) {
		f.downloads.Add(1)
		_, _ = w.Write(body)
	})
	if withDowngrade {
		mux.HandleFunc("GET /downgrade.dat.sha256sum", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(f.checksum))
		})
		mux.HandleFunc("GET /downgrade.dat", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:9/geoip.dat", http.StatusFound)
		})
	}
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// geoIPTestClient grafts the SSRF-guarded dialer and redirect policy onto the
// fixture's client, which already trusts the test certificate.
func geoIPTestClient(f *geoIPFixture) (*http.Client, error) {
	tr, ok := f.server.Client().Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected test transport")
	}
	tr = tr.Clone()
	tr.DialContext = geoIPDialContext(true)
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	return &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: geoIPCheckRedirect}, nil
}

func TestValidateGeoIPURL(t *testing.T) {
	for _, raw := range []string{DefaultGeoIPURL, "https://mirror.example.com/files/geoip.dat"} {
		got, err := validateGeoIPURL(raw, false)
		if err != nil || got != raw {
			t.Errorf("validateGeoIPURL(%q) = %q, %v; want accepted unchanged", raw, got, err)
		}
	}
	for _, raw := range []string{
		"",
		"http://example.com/geoip.dat",
		"https://user:pass@example.com/geoip.dat",
		"https://user@example.com/geoip.dat",
		"https://example.com/geoip.dat?x=1",
		"https://example.com/geoip.dat#frag",
		"https://example.com/geoip.csv",
		"https://example.com/",
		"https:///geoip.dat",
		"https://" + strings.Repeat("host", 130) + "/geoip.dat",
		"https://10.0.0.5/geoip.dat",
		"https://172.16.0.9/geoip.dat",
		"https://192.168.1.2/geoip.dat",
		"https://100.100.1.5/geoip.dat",
		"https://169.254.3.4/geoip.dat",
		"https://0.0.0.0/geoip.dat",
		"https://224.0.0.1/geoip.dat",
		"https://[fe80::1]/geoip.dat",
		"https://[fd00::1]/geoip.dat",
		"https://[::ffff:10.0.0.5]/geoip.dat",
	} {
		if _, err := validateGeoIPURL(raw, false); err == nil {
			t.Errorf("validateGeoIPURL(%q) accepted", raw)
		}
	}
	if _, err := validateGeoIPURL("https://127.0.0.1/geoip.dat", false); err == nil {
		t.Error("loopback accepted without the test flag")
	}
	if _, err := validateGeoIPURL("https://127.0.0.1:8443/geoip.dat", true); err != nil {
		t.Errorf("loopback rejected with the test flag: %v", err)
	}
	if _, err := validateGeoIPURL("https://[::ffff:10.0.0.5]/geoip.dat", true); err == nil {
		t.Error("IPv4-mapped private address accepted with the test flag")
	}
}

func TestValidateRegionURL(t *testing.T) {
	for _, raw := range []string{DefaultRegionURL, "https://mirror.example.com/files/ip2region_v4.xdb"} {
		got, err := validateRegionURL(raw, false)
		if err != nil || got != raw {
			t.Errorf("validateRegionURL(%q) = %q, %v; want accepted unchanged", raw, got, err)
		}
	}
	for _, raw := range []string{
		"",
		"http://example.com/ip2region_v4.xdb",
		"https://user:pass@example.com/ip2region_v4.xdb",
		"https://user@example.com/ip2region_v4.xdb",
		"https://example.com/ip2region_v4.xdb?x=1",
		"https://example.com/ip2region_v4.xdb#frag",
		"https://example.com/ip2region_v4.dat",
		"https://example.com/ip2region_v4.xdb.gz",
		"https://example.com/",
		"https:///ip2region_v4.xdb",
		"https://" + strings.Repeat("host", 130) + "/ip2region_v4.xdb",
		"https://10.0.0.5/ip2region_v4.xdb",
		"https://172.16.0.9/ip2region_v4.xdb",
		"https://192.168.1.2/ip2region_v4.xdb",
		"https://100.100.1.5/ip2region_v4.xdb",
		"https://169.254.3.4/ip2region_v4.xdb",
		"https://0.0.0.0/ip2region_v4.xdb",
		"https://224.0.0.1/ip2region_v4.xdb",
		"https://[fe80::1]/ip2region_v4.xdb",
		"https://[fd00::1]/ip2region_v4.xdb",
		"https://[::ffff:10.0.0.5]/ip2region_v4.xdb",
	} {
		if _, err := validateRegionURL(raw, false); err == nil {
			t.Errorf("validateRegionURL(%q) accepted", raw)
		}
	}
	if _, err := validateRegionURL("https://127.0.0.1/ip2region_v4.xdb", false); err == nil {
		t.Error("loopback accepted without the test flag")
	}
	if _, err := validateRegionURL("https://127.0.0.1:8443/ip2region_v4.xdb", true); err != nil {
		t.Errorf("loopback rejected with the test flag: %v", err)
	}
	if _, err := validateRegionURL("https://[::ffff:10.0.0.5]/ip2region_v4.xdb", true); err == nil {
		t.Error("IPv4-mapped private address accepted with the test flag")
	}
}

// TestFetchVerifiedXDB exercises the ip2region fetch pipeline over a local
// TLS server that publishes an ETag and honors If-None-Match: the first
// fetch downloads the payload, a matching ETag turns the next one into a
// 304 answer with no body read at all, a matching checksum with no stored
// ETag still skips republishing the same bytes, and an HTTP-downgrading
// redirect is refused by the redirect policy before any request is made.
func TestFetchVerifiedXDB(t *testing.T) {
	xdb := []byte("synthetic ip2region v4 database payload — fetch never parses it")
	sum := sha256.Sum256(xdb)
	want := hex.EncodeToString(sum[:])
	var downloads atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ip2region_v4.xdb", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v4-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		downloads.Add(1)
		w.Header().Set("ETag", `"v4-1"`)
		_, _ = w.Write(xdb)
	})
	mux.HandleFunc("GET /downgrade.xdb", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9/ip2region_v4.xdb", http.StatusFound)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	tr, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected test transport")
	}
	tr = tr.Clone()
	tr.DialContext = geoIPDialContext(true)
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: geoIPCheckRedirect}
	source := server.URL + "/ip2region_v4.xdb"

	data, sha, etag, unchanged, err := fetchVerifiedXDB(context.Background(), client, source, "", "", false, true)
	if err != nil || unchanged {
		t.Fatalf("first fetch: unchanged=%v err=%v", unchanged, err)
	}
	if !bytes.Equal(data, xdb) || sha != want || etag != `"v4-1"` {
		t.Fatalf("first fetch returned sha=%q etag=%q len=%d", sha, etag, len(data))
	}
	if downloads.Load() != 1 {
		t.Fatalf("database downloaded %d times, want 1", downloads.Load())
	}

	// A matching stored ETag sends If-None-Match and the 304 answer skips
	// the body entirely — zero extra downloads.
	data, sha, etag, unchanged, err = fetchVerifiedXDB(context.Background(), client, source, want, `"v4-1"`, true, true)
	if err != nil || !unchanged || data != nil || sha != want || etag != `"v4-1"` {
		t.Fatalf("etag fetch: unchanged=%v sha=%q etag=%q err=%v", unchanged, sha, etag, err)
	}
	if downloads.Load() != 1 {
		t.Fatalf("etag fetch re-downloaded the database (%d times)", downloads.Load())
	}

	// Without a stored ETag the payload itself decides: a matching SHA-256
	// counts as unchanged even after a full download.
	data, sha, etag, unchanged, err = fetchVerifiedXDB(context.Background(), client, source, want, "", true, true)
	if err != nil || !unchanged || data != nil || sha != want || etag != `"v4-1"` {
		t.Fatalf("same-sha fetch: unchanged=%v sha=%q etag=%q err=%v", unchanged, sha, etag, err)
	}
	if downloads.Load() != 2 {
		t.Fatalf("same-sha fallback downloaded %d times, want 2", downloads.Load())
	}

	// A redirect that downgrades to plain HTTP is refused by the redirect
	// policy before any request is made.
	if _, _, _, _, err = fetchVerifiedXDB(context.Background(), client, server.URL+"/downgrade.xdb", "", "", false, true); err == nil {
		t.Fatal("downgrading redirect accepted")
	}
	if downloads.Load() != 2 {
		t.Fatalf("downgrade path downloaded %d times, want 2", downloads.Load())
	}
}

func TestParseSHA256Sum(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		in   string
		want string
	}{
		{sum + "  geoip.dat\n", sum},
		{sum + "\tgeoip.dat", sum},
		{sum, sum},
		{"  " + sum + "\n", sum},
		{strings.ToUpper(sum) + "  geoip.dat\n", sum},
	} {
		got, err := parseSHA256Sum([]byte(tc.in))
		if err != nil || got != tc.want {
			t.Errorf("parseSHA256Sum(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"",
		"\n",
		"   \n",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("g", 64),
		sum[:32] + strings.Repeat("G", 32),
	} {
		if got, err := parseSHA256Sum([]byte(bad)); err == nil {
			t.Errorf("parseSHA256Sum(%q) = %q; want rejected", bad, got)
		}
	}
}

func TestFetchAndCompileGeoIP(t *testing.T) {
	dat := buildGeoIPDat(t, map[string][]string{
		"CN": {"1.0.1.0/24"},
		"US": {"8.8.8.0/24"},
	})
	sum := sha256.Sum256(dat)
	want := hex.EncodeToString(sum[:])
	rules := classify.Defaults()

	f := newGeoIPFixture(t, dat, "")
	client, err := geoIPTestClient(f)
	if err != nil {
		t.Fatal(err)
	}
	source := f.server.URL + "/geoip.dat"

	data, sha, set, unchanged, err := fetchAndCompileGeoIP(context.Background(), client, source, "", false, true, rules, nil)
	if err != nil || unchanged {
		t.Fatalf("first fetch: unchanged=%v err=%v", unchanged, err)
	}
	if !bytes.Equal(data, dat) || sha != want || set == nil {
		t.Fatalf("first fetch returned the wrong payload: sha=%q len=%d", sha, len(data))
	}
	if set.LocationCount() < 2 || set.LocationFormat() != "geoip.dat" {
		t.Fatalf("compiled set: entries=%d format=%q", set.LocationCount(), set.LocationFormat())
	}
	if loc := set.Locate("1.0.1.55"); loc.Country != "CN" {
		t.Fatalf("Locate(1.0.1.55) = %+v, want CN", loc)
	}
	if loc := set.Locate("8.8.8.8"); loc.Country != "US" {
		t.Fatalf("Locate(8.8.8.8) = %+v, want US", loc)
	}
	if f.downloads.Load() != 1 {
		t.Fatalf("database downloaded %d times, want 1", f.downloads.Load())
	}

	// A matching checksum with the copy already loaded skips the download.
	_, _, set, unchanged, err = fetchAndCompileGeoIP(context.Background(), client, source, want, true, true, rules, nil)
	if err != nil || !unchanged || set != nil {
		t.Fatalf("cached fetch: unchanged=%v set=%v err=%v", unchanged, set, err)
	}
	if f.downloads.Load() != 1 {
		t.Fatalf("cached fetch re-downloaded the database (%d times)", f.downloads.Load())
	}

	// Without a loaded copy even a matching checksum downloads and compiles.
	data, sha, set, unchanged, err = fetchAndCompileGeoIP(context.Background(), client, source, want, false, true, rules, nil)
	if err != nil || unchanged || !bytes.Equal(data, dat) || sha != want || set == nil {
		t.Fatalf("cold fetch: unchanged=%v err=%v", unchanged, err)
	}
	if f.downloads.Load() != 2 {
		t.Fatalf("cold fetch downloaded %d times, want 2", f.downloads.Load())
	}

	// A checksum that does not match the payload is rejected.
	f.checksum = strings.Repeat("a", 64) + "  geoip.dat\n"
	if _, _, _, _, err = fetchAndCompileGeoIP(context.Background(), client, source, "", false, true, rules, nil); err == nil {
		t.Fatal("checksum mismatch accepted")
	}

	// A corrupted payload with a self-consistent checksum cannot compile.
	corrupt := newGeoIPFixture(t, []byte("this is not a geoip database\n"), "")
	corruptClient, err := geoIPTestClient(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err = fetchAndCompileGeoIP(context.Background(), corruptClient, corrupt.server.URL+"/geoip.dat", "", false, true, rules, nil); err == nil {
		t.Fatal("corrupted database accepted")
	}

	// A redirect that downgrades to plain HTTP is refused by the redirect
	// policy before any request is made.
	downgrade := newGeoIPFixture(t, dat, "")
	downgradeClient, err := geoIPTestClient(downgrade)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err = fetchAndCompileGeoIP(context.Background(), downgradeClient, downgrade.server.URL+"/downgrade.dat", "", false, true, rules, nil); err == nil {
		t.Fatal("downgrading redirect accepted")
	}
}

// siteDomain is one geosite.dat Domain record: type 0 plain, 1 regex,
// 2 domain (suffix), 3 full.
type siteDomain struct {
	kind  uint64
	value string
}

// buildGeoSiteDat encodes category domains as an Xray geosite.dat protobuf
// (GeoSiteList: repeated GeoSite entry=1 {country_code=1, repeated Domain
// domain=2 {type=1, value=2}}), the layout Loyalsoldier/v2ray-rules-dat
// publishes.
func buildGeoSiteDat(entries map[string][]siteDomain) []byte {
	var list []byte
	for _, code := range slices.Sorted(maps.Keys(entries)) {
		var site []byte
		site = protowire.AppendTag(site, 1, protowire.BytesType)
		site = protowire.AppendString(site, code)
		for _, d := range entries[code] {
			var row []byte
			row = protowire.AppendTag(row, 1, protowire.VarintType)
			row = protowire.AppendVarint(row, d.kind)
			row = protowire.AppendTag(row, 2, protowire.BytesType)
			row = protowire.AppendString(row, d.value)
			site = protowire.AppendTag(site, 2, protowire.BytesType)
			site = protowire.AppendBytes(site, row)
		}
		list = protowire.AppendTag(list, 1, protowire.BytesType)
		list = protowire.AppendBytes(list, site)
	}
	return list
}

func TestFetchVerifiedDatGeosite(t *testing.T) {
	dat := buildGeoSiteDat(map[string][]siteDomain{
		"GOOGLE":  {{kind: 2, value: "google.com"}, {kind: 3, value: "www.google.cn"}},
		"PRIVATE": {{kind: 0, value: "internal"}},
	})
	sum := sha256.Sum256(dat)
	want := hex.EncodeToString(sum[:])

	f := newDatFixture(t, "geosite.dat", dat, "", false)
	client, err := geoIPTestClient(f)
	if err != nil {
		t.Fatal(err)
	}
	source := f.server.URL + "/geosite.dat"

	// The first fetch verifies the payload against its published checksum.
	data, sha, unchanged, err := fetchVerifiedDat(context.Background(), client, source, "", false, true, "站点库")
	if err != nil || unchanged || !bytes.Equal(data, dat) || sha != want {
		t.Fatalf("first fetch: unchanged=%v sha=%q err=%v", unchanged, sha, err)
	}
	if f.downloads.Load() != 1 {
		t.Fatalf("geosite downloaded %d times, want 1", f.downloads.Load())
	}

	// A matching checksum with the copy already loaded skips the download.
	if _, _, unchanged, err = fetchVerifiedDat(context.Background(), client, source, want, true, true, "站点库"); err != nil || !unchanged {
		t.Fatalf("cached fetch: unchanged=%v err=%v", unchanged, err)
	}
	if f.downloads.Load() != 1 {
		t.Fatalf("cached fetch re-downloaded the geosite (%d times)", f.downloads.Load())
	}

	// Without a loaded copy even a matching checksum downloads.
	if _, _, unchanged, err = fetchVerifiedDat(context.Background(), client, source, want, false, true, "站点库"); err != nil || unchanged {
		t.Fatalf("cold fetch: unchanged=%v err=%v", unchanged, err)
	}
	if f.downloads.Load() != 2 {
		t.Fatalf("cold fetch downloaded %d times, want 2", f.downloads.Load())
	}

	// A published checksum that disagrees with the payload — the tampered
	// case — is rejected before the bytes are used.
	f.checksum = strings.Repeat("c", 64) + "  geosite.dat\n"
	if _, _, _, err = fetchVerifiedDat(context.Background(), client, source, "", false, true, "站点库"); err == nil {
		t.Fatal("tampered geosite accepted")
	}
}

func TestEnrichAnalysisGeo(t *testing.T) {
	dat := buildGeoIPDat(t, map[string][]string{
		"CN": {"1.0.1.0/24"},
		"US": {"8.8.8.0/24"},
	})
	set, err := classify.Compile(classify.Defaults(), nil, dat)
	if err != nil {
		t.Fatal(err)
	}
	r := &Rules{}
	r.current.Store(set)

	f := filter{Group: []string{"source_ip", "target_ip"}, Values: map[string]string{"source_ip": "8.8.8.8"}}
	result := analysisResult{filter: f, Rows: []resultRow{
		{Keys: []string{"1.0.1.55", "9.9.9.9"}},
		{Keys: []string{"", "8.8.8.8"}},
		{}, // folded rows carry no keys
	}}
	enrichAnalysisGeo(&result, r)
	if len(result.Geo) != 2 {
		t.Fatalf("geo map has %d entries, want 2: %+v", len(result.Geo), result.Geo)
	}
	if got := result.Geo["1.0.1.55"]; got.Country != "CN" {
		t.Errorf("Geo[1.0.1.55] = %+v, want CN", got)
	}
	if got := result.Geo["8.8.8.8"]; got.Country != "US" {
		t.Errorf("Geo[8.8.8.8] = %+v, want US", got)
	}
	if _, ok := result.Geo["9.9.9.9"]; ok {
		t.Error("unknown IP was annotated")
	}

	// A filter value lights up even when no row carries the key.
	solo := analysisResult{filter: filter{Group: []string{"day"}, Values: map[string]string{"target_ip": "1.0.1.7"}}, Rows: []resultRow{{Keys: []string{"2026-12-15"}}}}
	enrichAnalysisGeo(&solo, r)
	if got := solo.Geo["1.0.1.7"]; got.Country != "CN" {
		t.Errorf("filter value Geo[1.0.1.7] = %+v, want CN", got)
	}

	// Without a loaded location index the response stays untouched.
	none := analysisResult{filter: f}
	enrichAnalysisGeo(&none, nil)
	if none.Geo != nil {
		t.Errorf("nil rules annotated: %+v", none.Geo)
	}
	empty := &Rules{}
	empty.current.Store(new(classify.Set))
	enrichAnalysisGeo(&none, empty)
	if none.Geo != nil {
		t.Errorf("empty index annotated: %+v", none.Geo)
	}

	// Redacted exports must not leak the raw-IP location map or the
	// administrator notes, which name raw IPs, either.
	result.IPNotes = map[string]string{"8.8.8.8": "dns", "1.0.1.55": "gateway"}
	maskAnalysis(&result)
	if result.Geo != nil {
		t.Errorf("maskAnalysis kept the geo map: %+v", result.Geo)
	}
	if result.IPNotes != nil {
		t.Errorf("maskAnalysis kept the IP notes: %+v", result.IPNotes)
	}
}
