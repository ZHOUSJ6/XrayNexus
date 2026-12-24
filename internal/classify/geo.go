package classify

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

type Location struct {
	Country string `json:"country"`
	Region  string `json:"region"`
	ISP     string `json:"isp"`
	ASN     string `json:"asn"`
}

// v4Prefix/v6Prefix are pure value records: sorting and dedup never leave
// GC pointers behind, and ~1M Loyalsoldier CIDRs stay a few dozen MB.
type v4Prefix struct {
	addr uint32
	loc  uint32
}
type v6Prefix struct {
	hi  uint64
	lo  uint64
	loc uint32
}

// prefixTable groups CIDRs by prefix length; each bucket is sorted by network
// address so lookup binary-searches. The masks mark which lengths exist so a
// query only visits buckets that can actually match.
type prefixTable struct {
	v4     [33][]v4Prefix
	v6     [129][]v6Prefix
	v4Mask uint64
	v6Mask [3]uint64
	count  int
}

func mask4(a uint32, bits int) uint32 {
	if bits == 0 {
		return 0
	}
	if bits == 32 {
		return a
	}
	return a & (^uint32(0) << uint(32-bits))
}
func mask6(hi, lo uint64, bits int) (uint64, uint64) {
	switch {
	case bits == 0:
		return 0, 0
	case bits == 128:
		return hi, lo
	case bits == 64:
		return hi, 0
	case bits < 64:
		return hi & (^uint64(0) << uint(64-bits)), 0
	default:
		return hi, lo & (^uint64(0) << uint(128-bits))
	}
}
func (t *prefixTable) add4(a uint32, bits int, loc uint32) {
	t.v4[bits] = append(t.v4[bits], v4Prefix{mask4(a, bits), loc})
	t.v4Mask |= uint64(1) << uint(bits)
}
func (t *prefixTable) add6(hi, lo uint64, bits int, loc uint32) {
	hi, lo = mask6(hi, lo, bits)
	t.v6[bits] = append(t.v6[bits], v6Prefix{hi, lo, loc})
	t.v6Mask[bits/64] |= uint64(1) << uint(bits%64)
}

// finalize sorts every bucket and drops repeated networks keeping the first
// record (CSV rejects duplicates earlier; geoip.dat entries may repeat).
func (t *prefixTable) finalize() {
	t.count = 0
	for bits := range t.v4 {
		arr := t.v4[bits]
		if len(arr) == 0 {
			continue
		}
		sort.SliceStable(arr, func(i, j int) bool { return arr[i].addr < arr[j].addr })
		w := 0
		for _, p := range arr {
			if w > 0 && arr[w-1].addr == p.addr {
				continue
			}
			arr[w] = p
			w++
		}
		t.v4[bits] = arr[:w]
		t.count += w
	}
	for bits := range t.v6 {
		arr := t.v6[bits]
		if len(arr) == 0 {
			continue
		}
		sort.SliceStable(arr, func(i, j int) bool {
			if arr[i].hi != arr[j].hi {
				return arr[i].hi < arr[j].hi
			}
			return arr[i].lo < arr[j].lo
		})
		w := 0
		for _, p := range arr {
			if w > 0 && arr[w-1].hi == p.hi && arr[w-1].lo == p.lo {
				continue
			}
			arr[w] = p
			w++
		}
		t.v6[bits] = arr[:w]
		t.count += w
	}
}

// lookup walks prefix lengths from longest to shortest and returns the palette
// slot of the first matching network; slot 0 is the reserved zero Location.
func (t *prefixTable) lookup(addr netip.Addr) uint32 {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		a := binary.BigEndian.Uint32(b[:])
		for bits := 32; bits >= 0; bits-- {
			if t.v4Mask&(uint64(1)<<uint(bits)) == 0 {
				continue
			}
			net := mask4(a, bits)
			arr := t.v4[bits]
			if i := sort.Search(len(arr), func(j int) bool { return arr[j].addr >= net }); i < len(arr) && arr[i].addr == net {
				return arr[i].loc
			}
		}
		return 0
	}
	if !addr.Is6() {
		return 0
	}
	b := addr.As16()
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	for bits := 128; bits >= 0; bits-- {
		if t.v6Mask[bits/64]&(uint64(1)<<uint(bits%64)) == 0 {
			continue
		}
		nh, nl := mask6(hi, lo, bits)
		arr := t.v6[bits]
		i := sort.Search(len(arr), func(j int) bool {
			if arr[j].hi != nh {
				return arr[j].hi > nh
			}
			return arr[j].lo >= nl
		})
		if i < len(arr) && arr[i].hi == nh && arr[i].lo == nl {
			return arr[i].loc
		}
	}
	return 0
}

// paletteBuilder assigns one uint32 slot per distinct Location, slot 0 reserved.
type paletteBuilder struct {
	locs  []Location
	index map[Location]uint32
}

func newPalette() paletteBuilder {
	return paletteBuilder{locs: []Location{{}}}
}
func (p *paletteBuilder) put(loc Location) uint32 {
	if i, ok := p.index[loc]; ok {
		return i
	}
	if p.index == nil {
		p.index = make(map[Location]uint32)
	}
	i := uint32(len(p.locs))
	p.locs = append(p.locs, loc)
	p.index[loc] = i
	return i
}

// locationIndex keeps CSV rows in primary; geoip.dat is split so that real
// two-letter country codes (primary) never lose to PRIVATE (fallback) and
// organization entries (org) only ever fill ISP.
type locationIndex struct {
	format   string
	palette  []Location
	primary  prefixTable
	fallback prefixTable
	org      prefixTable
	total    int
	mainland []string // Validated CN prefixes from geoip.dat, never custom CSV labels.
}

const csvHeader = "cidr,country,region,isp,asn"

var (
	csvHeaderTail   = []byte(csvHeader)
	csvHeaderLF     = []byte(csvHeader + "\n")
	csvHeaderCRLF   = []byte(csvHeader + "\r\n")
	badGeoIP        = errors.New("geoip.dat 数据无效")
	maxCSVLocations = 2000000
	maxGeoIPCidrs   = 2500000
	geoIPMaxCode    = 64
)

func parseLocations(src []byte) (locationIndex, error) {
	if len(src) == 0 {
		return locationIndex{}, nil
	}
	if bytes.Equal(src, csvHeaderTail) || bytes.HasPrefix(src, csvHeaderLF) || bytes.HasPrefix(src, csvHeaderCRLF) {
		return parseCSVLocations(src)
	}
	return parseGeoIPLocations(src)
}

func parseCSVLocations(src []byte) (locationIndex, error) {
	idx := locationIndex{format: "csv"}
	pb := newPalette()
	r := csv.NewReader(bytes.NewReader(src))
	r.FieldsPerRecord = 5
	header, err := r.Read()
	if err != nil || strings.Join(header, ",") != csvHeader {
		return locationIndex{}, errors.New("归属地文件列名不匹配")
	}
	seen := map[netip.Prefix]bool{}
	rows := 0
	for row := 2; ; row++ {
		v, e := r.Read()
		if e == io.EOF {
			idx.palette = pb.locs
			idx.primary.finalize()
			idx.total = idx.primary.count
			return idx, nil
		}
		bad := fmt.Errorf("归属地文件第 %d 行无效或网段重复", row)
		if e != nil || rows >= maxCSVLocations {
			return locationIndex{}, bad
		}
		prefix, e := netip.ParsePrefix(v[0])
		if e != nil || prefix != prefix.Masked() {
			return locationIndex{}, bad
		}
		addr := prefix.Addr().Unmap()
		bits := prefix.Bits()
		if addr.BitLen() < bits {
			return locationIndex{}, bad
		}
		if seen[prefix] {
			return locationIndex{}, bad
		}
		seen[prefix] = true
		for _, field := range v {
			if len(field) > 120 || !utf8.ValidString(field) || strings.IndexFunc(field, unicode.IsControl) >= 0 {
				return locationIndex{}, bad
			}
		}
		asn := strings.TrimPrefix(v[4], "AS")
		if asn != "" {
			n, err := strconv.ParseUint(asn, 10, 32)
			if err != nil || n == 0 {
				return locationIndex{}, bad
			}
			asn = fmt.Sprintf("AS%d", n)
		}
		slot := pb.put(Location{v[1], v[2], v[3], asn})
		if addr.Is4() {
			b := addr.As4()
			idx.primary.add4(binary.BigEndian.Uint32(b[:]), bits, slot)
		} else {
			b := addr.As16()
			idx.primary.add6(binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:]), bits, slot)
		}
		rows++
	}
}

// parseGeoIPLocations reads an Xray GeoIPList offline: GeoIPList{entry=1},
// GeoIP{country_code=1, cidr=2, inverse_match=3}, CIDR{ip=1, prefix=2}.
func parseGeoIPLocations(src []byte) (locationIndex, error) {
	idx := locationIndex{format: "geoip.dat"}
	pb := newPalette()
	cidrs := 0
	if err := fields(src, func(n protowire.Number, _ protowire.Type, b []byte, _ uint64) error {
		if n != 1 {
			return nil
		}
		return readGeoIPEntry(b, &pb, &idx, &cidrs)
	}); err != nil {
		return locationIndex{}, err
	}
	if cidrs == 0 {
		return locationIndex{}, badGeoIP
	}
	idx.palette = pb.locs
	idx.primary.finalize()
	idx.fallback.finalize()
	idx.org.finalize()
	slices.Sort(idx.mainland)
	idx.mainland = slices.Compact(idx.mainland)
	idx.total = idx.primary.count + idx.fallback.count + idx.org.count
	return idx, nil
}

func readGeoIPEntry(b []byte, pb *paletteBuilder, idx *locationIndex, cidrs *int) error {
	var raw string
	if err := fields(b, func(k protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
		if k == 1 {
			raw = string(v)
		}
		return nil
	}); err != nil {
		return err
	}
	code := strings.ToUpper(strings.TrimSpace(raw))
	if code == "" || len(code) > geoIPMaxCode || !utf8.ValidString(code) || strings.IndexFunc(code, unicode.IsControl) >= 0 {
		return badGeoIP
	}
	var t *prefixTable
	var loc Location
	switch {
	case code == "CN-WITHOUT-BGP":
		return nil
	case len(code) == 2 && 'A' <= code[0] && code[0] <= 'Z' && 'A' <= code[1] && code[1] <= 'Z':
		t, loc = &idx.primary, Location{Country: code}
	case code == "PRIVATE":
		t, loc = &idx.fallback, Location{Country: "PRIVATE"}
	default:
		t, loc = &idx.org, Location{ISP: code}
	}
	slot := pb.put(loc)
	return fields(b, func(k protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
		if k != 2 {
			return nil
		}
		var ip []byte
		var prefix uint64
		if err := fields(v, func(i protowire.Number, _ protowire.Type, data []byte, num uint64) error {
			switch i {
			case 1:
				ip = data
			case 2:
				prefix = num
			}
			return nil
		}); err != nil {
			return err
		}
		if *cidrs >= maxGeoIPCidrs {
			return badGeoIP
		}
		switch len(ip) {
		case 4:
			if prefix > 32 {
				return badGeoIP
			}
			t.add4(binary.BigEndian.Uint32(ip), int(prefix), slot)
		case 16:
			if prefix > 128 {
				return badGeoIP
			}
			t.add6(binary.BigEndian.Uint64(ip[:8]), binary.BigEndian.Uint64(ip[8:]), int(prefix), slot)
		default:
			return badGeoIP
		}
		if code == "CN" && prefix != 0 {
			addr, _ := netip.AddrFromSlice(ip)
			idx.mainland = append(idx.mainland, netip.PrefixFrom(addr, int(prefix)).Masked().String())
		}
		*cidrs++
		return nil
	})
}

// Locate resolves an IP offline. CSV rows are authoritative; with geoip.dat
// the two-letter country table wins over the PRIVATE fallback, and the
// ip2region .xdb fills in region and ISP while never overriding a real
// country code already known from GeoIP.
func (s *Set) Locate(ip string) Location {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !s.HasLocations() {
		return Location{}
	}
	if s.locations.format == "csv" {
		if i := s.locations.primary.lookup(addr); i != 0 {
			return s.locations.palette[i]
		}
		if s.region.segments > 0 {
			return s.region.lookup(addr)
		}
		return Location{}
	}
	var geo, reg Location
	if s.locations.format != "" {
		if i := s.locations.primary.lookup(addr); i != 0 {
			geo.Country = s.locations.palette[i].Country
		} else if i := s.locations.fallback.lookup(addr); i != 0 {
			geo.Country = s.locations.palette[i].Country
		}
		if i := s.locations.org.lookup(addr); i != 0 {
			geo.ISP = s.locations.palette[i].ISP
		}
	}
	if s.region.segments > 0 {
		reg = s.region.lookup(addr)
	}
	var loc Location
	if geo.Country != "" {
		loc.Country = geo.Country
	} else {
		loc.Country = reg.Country
	}
	if loc.Country == "PRIVATE" {
		return Location{Country: "PRIVATE"}
	}
	loc.Region = reg.Region
	if reg.ISP != "" {
		loc.ISP = reg.ISP
	} else {
		loc.ISP = geo.ISP
	}
	return loc
}

type site struct {
	full, suffix map[string]bool
	contains     []string
	regex        []*regexp.Regexp
}

func (s *site) match(domain string) bool {
	if s.full[domain] {
		return true
	}
	for label := domain; label != ""; {
		if s.suffix[label] {
			return true
		}
		_, label, _ = strings.Cut(label, ".")
	}
	for _, p := range s.contains {
		if strings.Contains(domain, p) {
			return true
		}
	}
	for _, p := range s.regex {
		if p.MatchString(domain) {
			return true
		}
	}
	return false
}

// empty reports whether no domain entry was ever loaded into the site.
func (s *site) empty() bool {
	return len(s.full) == 0 && len(s.suffix) == 0 && len(s.contains) == 0 && len(s.regex) == 0
}

var badSite = errors.New("GeoSite 数据无效或超出限制")

// Read only the wire fields used by Xray's GeoSiteList, GeoSite and Domain.
// Attributes and unrelated lists are not needed for a whole-category rule.
func fields(b []byte, visit func(protowire.Number, protowire.Type, []byte, uint64) error) error {
	for len(b) > 0 {
		tag, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return badSite
		}
		b = b[n:]
		var data []byte
		var number uint64
		switch typ {
		case protowire.BytesType:
			data, n = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			number, n = protowire.ConsumeVarint(b)
		default:
			n = protowire.ConsumeFieldValue(tag, typ, b)
		}
		if n < 0 {
			return badSite
		}
		if err := visit(tag, typ, data, number); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// readGeoSite validates src as an Xray GeoSiteList and loads the groups named
// by required (every one must exist in the file) and optional (groups missing
// from a trimmed file are fine). A code present in both maps should point at
// the same *site: each matching group is then parsed once and its entries
// counted once. The returned count is the number of domain entries loaded.
// A non-empty src that contains no GeoSite entry at all is rejected.
func readGeoSite(src []byte, required, optional map[string]*site) (int, error) {
	found := map[string]bool{}
	groups := 0
	entries := 0
	err := fields(src, func(n protowire.Number, typ protowire.Type, b []byte, _ uint64) error {
		if n != 1 || typ != protowire.BytesType {
			return nil
		}
		groups++
		var code string
		if err := fields(b, func(k protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
			if k == 1 {
				code = strings.ToUpper(string(v))
			}
			return nil
		}); err != nil {
			return err
		}
		var targets []*site
		if m := required[code]; m != nil {
			targets = append(targets, m)
		}
		if m := optional[code]; m != nil && m != required[code] {
			targets = append(targets, m)
		}
		if len(targets) == 0 {
			return nil
		}
		return fields(b, func(k protowire.Number, _ protowire.Type, v []byte, _ uint64) error {
			if k != 2 {
				return nil
			}
			var kind uint64
			var value string
			if err := fields(v, func(i protowire.Number, _ protowire.Type, text []byte, t uint64) error {
				if i == 1 {
					kind = t
				}
				if i == 2 {
					value = string(text)
				}
				return nil
			}); err != nil {
				return err
			}
			entries++
			if entries > 1000000 || value == "" || len(value) > 4096 || !utf8.ValidString(value) {
				return badSite
			}
			switch kind {
			case 0:
				for _, m := range targets {
					m.contains = append(m.contains, strings.ToLower(value))
				}
			case 1:
				rx, err := regexp.Compile(value)
				if err != nil {
					return badSite
				}
				for _, m := range targets {
					m.regex = append(m.regex, rx)
				}
			case 2:
				for _, m := range targets {
					m.suffix[strings.ToLower(value)] = true
				}
			case 3:
				for _, m := range targets {
					m.full[strings.ToLower(value)] = true
				}
			default:
				return badSite
			}
			found[code] = true
			return nil
		})
	})
	if err != nil {
		return 0, err
	}
	if len(src) > 0 && groups == 0 {
		return 0, badSite
	}
	for code := range required {
		if !found[code] {
			return 0, errors.New("GeoSite 中没有所选分类")
		}
	}
	return entries, nil
}
