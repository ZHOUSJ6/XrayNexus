package classify

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"testing"
)

type xdbSeg struct {
	start, end netip.Addr
	region     string
}

// buildXDB assembles a minimal but structurally valid .xdb image: 256-byte
// header, full 64 Ki-entry vector index, index segments from xdbMinBytes on
// and region text behind them. Segments are sorted by start address so the
// binary search sees ascending records, and each vector bucket spans its
// segments' pointer range.
func buildXDB(version, ipVer int, segs []xdbSeg) []byte {
	ipLen, segSize := 4, xdbV4SegSize
	if ipVer == 6 {
		ipLen, segSize = 16, xdbV6SegSize
	}
	sorted := append([]xdbSeg{}, segs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].start.Less(sorted[j].start) })
	addrBytes := func(a netip.Addr) []byte {
		if ipLen == 4 {
			b := a.As4()
			return b[:]
		}
		b := a.As16()
		return b[:]
	}
	startPtr := xdbMinBytes
	type row struct {
		seg   xdbSeg
		start []byte
		dPtr  int
	}
	rows := make([]row, len(sorted))
	off := startPtr + len(sorted)*segSize
	for i, sg := range sorted {
		rows[i] = row{seg: sg, start: addrBytes(sg.start), dPtr: off}
		off += len(sg.region)
	}
	buf := make([]byte, off)
	binary.LittleEndian.PutUint16(buf[0:], uint16(version))
	binary.LittleEndian.PutUint16(buf[2:], 1) // VectorIndex policy
	if len(sorted) > 0 {
		binary.LittleEndian.PutUint32(buf[8:], uint32(startPtr))
		binary.LittleEndian.PutUint32(buf[12:], uint32(startPtr+(len(sorted)-1)*segSize))
		if version == xdbStructure30 {
			binary.LittleEndian.PutUint16(buf[16:], uint16(ipVer))
		}
	}
	for i, r := range rows {
		p := startPtr + i*segSize
		endBytes := addrBytes(r.seg.end)
		if ipLen == 4 {
			// ip2region stores IPv4 segment bounds as little-endian uint32.
			binary.LittleEndian.PutUint32(buf[p:], binary.BigEndian.Uint32(r.start))
			binary.LittleEndian.PutUint32(buf[p+4:], binary.BigEndian.Uint32(endBytes))
		} else {
			copy(buf[p:], r.start)
			copy(buf[p+ipLen:], endBytes)
		}
		binary.LittleEndian.PutUint16(buf[p+2*ipLen:], uint16(len(r.seg.region)))
		binary.LittleEndian.PutUint32(buf[p+2*ipLen+2:], uint32(r.dPtr))
		startKey := int(r.start[0])*xdbVectorCols + int(r.start[1])
		endKey := int(endBytes[0])*xdbVectorCols + int(endBytes[1])
		for k := startKey; k <= endKey; k++ {
			vo := xdbHeaderLen + k*xdbVectorSize
			if binary.LittleEndian.Uint32(buf[vo:]) == 0 {
				binary.LittleEndian.PutUint32(buf[vo:], uint32(p))
			}
			binary.LittleEndian.PutUint32(buf[vo+4:], uint32(p))
		}
	}
	for _, r := range rows {
		copy(buf[r.dPtr:], r.seg.region)
	}
	return buf
}

func xdbAddr(s string) netip.Addr { return netip.MustParseAddr(s).Unmap() }

func mutate(b []byte, set func([]byte)) []byte {
	c := append([]byte{}, b...)
	set(c)
	return c
}

func TestXDBParseRegion(t *testing.T) {
	for raw, want := range map[string]Location{
		"中国|上海市|上海市|电信|CN":                                     {Country: "CN", Region: "上海", ISP: "电信"},
		"中国|江苏省|南京市|电信|CN":                                     {Country: "CN", Region: "江苏 南京", ISP: "电信"},
		"中国|广东省|深圳市|中国电信|CN":                                   {Country: "CN", Region: "广东 深圳", ISP: "电信"},
		"中国|北京市|0|中国教育网|CN":                                    {Country: "CN", Region: "北京", ISP: "教育网"},
		"中国|0|0|中国移动|CN":                                       {Country: "CN", ISP: "移动"},
		"中国|香港特别行政区|香港|电讯盈科|HK":                                {Country: "HK", ISP: "电讯盈科"},
		"中国|澳门特别行政区|0|0|MO":                                    {Country: "MO"},
		"中国|台湾省|0|中华电信|TW":                                     {Country: "TW", ISP: "中华电信"},
		"United States|California|Los Angeles|0|US":            {Country: "US", Region: "Los Angeles"},
		"United States|California|Mountain View|Google LLC|US": {Country: "US", Region: "Mountain View", ISP: "Google LLC"},
		"Netherlands|North Holland|Amsterdam|0|NL":             {Country: "NL", Region: "Amsterdam"},
		"Singapore|Singapore|0|0|SG":                           {Country: "SG"},
		"Japan|Tokyo|Tokyo|WIDE Project|JP":                    {Country: "JP", Region: "Tokyo", ISP: "WIDE Project"},
		"Reserved|Reserved|Reserved|0|0":                       {Country: "PRIVATE"},
		"0|0|0|内网IP|0":                                         {Country: "PRIVATE"},
		"too|few|fields":                                       {},
		"":                                                     {},
	} {
		if got := parseXDBRegion(raw); got != want {
			t.Fatal(raw, got, want)
		}
	}
}

func TestXDBLookupV3(t *testing.T) {
	xdb := buildXDB(xdbStructure30, 4, []xdbSeg{
		{xdbAddr("1.0.1.0"), xdbAddr("1.0.1.255"), "中国|福建省|福州市|电信|CN"},
		{xdbAddr("1.0.2.0"), xdbAddr("1.0.2.255"), "中国|江苏省|南京市|电信|CN"},
		{xdbAddr("8.8.8.0"), xdbAddr("8.8.8.255"), "United States|California|Los Angeles|0|US"},
		{xdbAddr("36.0.0.0"), xdbAddr("36.0.8.255"), "中国|上海市|上海市|中国电信|CN"},
		{xdbAddr("39.64.0.0"), xdbAddr("39.64.255.255"), "中国|广东省|广州市|中国联通|CN"},
		{xdbAddr("101.32.0.0"), xdbAddr("101.32.255.255"), "中国|香港特别行政区|香港|电讯盈科|HK"},
		{xdbAddr("101.33.0.0"), xdbAddr("101.33.255.255"), "中国|台湾省|0|中华电信|TW"},
		{xdbAddr("101.34.0.0"), xdbAddr("101.34.255.255"), "中国|澳门特别行政区|澳门|0|MO"},
		{xdbAddr("203.0.113.0"), xdbAddr("203.0.113.255"), "Reserved|Reserved|Reserved|0|0"},
	})
	s, err := CompileWithRegion(nil, nil, nil, xdb)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasLocations() || s.RegionCount() != 9 || s.LocationFormat() != "" {
		t.Fatal("meta", s.HasLocations(), s.RegionCount(), s.LocationFormat())
	}
	for ip, want := range map[string]Location{
		"1.0.1.7":         {Country: "CN", Region: "福建 福州", ISP: "电信"},
		"1.0.2.9":         {Country: "CN", Region: "江苏 南京", ISP: "电信"},
		"8.8.8.4":         {Country: "US", Region: "Los Angeles"},
		"36.0.0.2":        {Country: "CN", Region: "上海", ISP: "电信"},
		"39.64.1.2":       {Country: "CN", Region: "广东 广州", ISP: "联通"},
		"101.32.3.4":      {Country: "HK", ISP: "电讯盈科"},
		"101.33.3.4":      {Country: "TW", ISP: "中华电信"},
		"101.34.3.4":      {Country: "MO"},
		"203.0.113.5":     {Country: "PRIVATE"},
		"::ffff:36.0.0.2": {Country: "CN", Region: "上海", ISP: "电信"},
		"36.0.9.0":        {},
		"9.9.9.9":         {},
		"nope":            {},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
	for target, want := range map[string]Rule{
		"203.0.113.5": {ID: "geoip:private", Match: "cidr", Category: "内网直连", Service: "Private"},
		"36.0.0.2":    {ID: "geoip:direct", Match: "cidr", Category: "IP 直连", Service: "CN"},
		"101.32.3.4":  {ID: "geoip:direct", Match: "cidr", Category: "IP 直连", Service: "HK"},
		"9.9.9.9":     {},
	} {
		if got := s.Match("", target); got != want {
			t.Fatal(target, got, want)
		}
	}
}

func TestXDBGeoIPMerge(t *testing.T) {
	geo := geoList(
		geoEntry("GOOGLE", geoCIDR(ip4("8.8.8.8"), 32)),
		geoEntry("TELEGRAM", geoCIDR(ip4("91.108.4.0"), 22)),
		geoEntry("PRIVATE", geoCIDR(ip4("10.0.0.0"), 8)),
	)
	xdb := buildXDB(xdbStructure30, 4, []xdbSeg{
		{xdbAddr("8.8.8.0"), xdbAddr("8.8.8.255"), "United States|California|Mountain View|Google LLC|US"},
		{xdbAddr("91.108.4.0"), xdbAddr("91.108.7.255"), "Netherlands|North Holland|Amsterdam|0|NL"},
		{xdbAddr("10.0.0.0"), xdbAddr("10.255.255.255"), "Reserved|Reserved|Reserved|0|0"},
	})
	s, err := CompileWithRegion(nil, nil, geo, xdb)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]Location{
		"8.8.8.8":    {Country: "US", Region: "Mountain View", ISP: "Google LLC"},
		"91.108.4.5": {Country: "NL", Region: "Amsterdam", ISP: "TELEGRAM"},
		"10.1.2.3":   {Country: "PRIVATE"},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
	for target, want := range map[string]Rule{
		// ip2region enriches the ISP, but the geoip organization table still
		// decides the fallback category.
		"8.8.8.8":    {ID: "geoip:google", Match: "cidr", Category: "综合与办公", Service: "Google"},
		"91.108.4.5": {ID: "geoip:telegram", Match: "cidr", Category: "社交媒体", Service: "Telegram"},
		"10.1.2.3":   {ID: "geoip:private", Match: "cidr", Category: "内网直连", Service: "Private"},
	} {
		if got := s.Match("", target); got != want {
			t.Fatal(target, got, want)
		}
	}
}

func TestXDBCsvFallback(t *testing.T) {
	csv := []byte("cidr,country,region,isp,asn\n192.0.2.0/24,US,,ISP,AS64500\n")
	xdb := buildXDB(xdbStructure30, 4, []xdbSeg{
		{xdbAddr("10.0.0.0"), xdbAddr("10.255.255.255"), "Reserved|Reserved|Reserved|0|0"},
		{xdbAddr("198.51.100.0"), xdbAddr("198.51.100.255"), "中国|江苏省|南京市|电信|CN"},
	})
	s, err := CompileWithRegion(nil, nil, csv, xdb)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]Location{
		"192.0.2.5":    {Country: "US", ISP: "ISP", ASN: "AS64500"},
		"10.1.2.3":     {Country: "PRIVATE"},
		"198.51.100.7": {Country: "CN", Region: "江苏 南京", ISP: "电信"},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
	if got := s.Match("", "198.51.100.7"); got != (Rule{ID: "geoip:direct", Match: "cidr", Category: "IP 直连", Service: "CN"}) {
		t.Fatal("match csv+xdb", got)
	}
	if s.Match("", "9.9.9.9") != (Rule{}) {
		t.Fatal("unknown match")
	}
}

func TestXDBIPv6(t *testing.T) {
	xdb := buildXDB(xdbStructure30, 6, []xdbSeg{
		{xdbAddr("2001:200::"), xdbAddr("2001:200:ff:ffff:ffff:ffff:ffff:ffff"), "Japan|Tokyo|Tokyo|WIDE Project|JP"},
		{xdbAddr("2400:3200::"), xdbAddr("2400:3200:ffff:ffff:ffff:ffff:ffff:ffff"), "中国|浙江省|杭州市|阿里云|CN"},
		{xdbAddr("fc00::"), xdbAddr("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), "Reserved|Reserved|Reserved|0|0"},
	})
	s, err := CompileWithRegion(nil, nil, nil, xdb)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]Location{
		"2001:200::1":       {Country: "JP", Region: "Tokyo", ISP: "WIDE Project"},
		"2001:200:50::abcd": {Country: "JP", Region: "Tokyo", ISP: "WIDE Project"},
		"2400:3200::42":     {Country: "CN", Region: "浙江 杭州", ISP: "阿里云"},
		"fc00::1234":        {Country: "PRIVATE"},
		"2001:db8::1":       {},
		"8.8.8.8":           {},
		"::ffff:8.8.8.8":    {},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
	if got := s.Match("", "2400:3200::42"); got != (Rule{ID: "geoip:direct", Match: "cidr", Category: "IP 直连", Service: "CN"}) {
		t.Fatal("v6 match", got)
	}
}

func TestXDBLegacyV2(t *testing.T) {
	xdb := buildXDB(xdbStructure20, 4, []xdbSeg{
		{xdbAddr("58.60.0.0"), xdbAddr("58.60.255.255"), "中国|0|广东省|深圳市|联通"},
		{xdbAddr("123.112.0.0"), xdbAddr("123.112.255.255"), "中国|0|北京市|北京市|联通"},
		{xdbAddr("220.181.0.0"), xdbAddr("220.181.255.255"), "中国|0|0|0|0"},
	})
	s, err := CompileWithRegion(nil, nil, nil, xdb)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]Location{
		"58.60.1.2":   {Country: "CN", Region: "广东 深圳", ISP: "联通"},
		"123.112.0.5": {Country: "CN", Region: "北京", ISP: "联通"},
		"220.181.9.9": {Country: "CN"},
	} {
		if got := s.Locate(ip); got != want {
			t.Fatal(ip, got, want)
		}
	}
}

func TestXDBInvalid(t *testing.T) {
	good := buildXDB(xdbStructure30, 4, []xdbSeg{{xdbAddr("1.0.1.0"), xdbAddr("1.0.1.255"), "中国|福建省|福州市|电信|CN"}})
	vector := xdbHeaderLen + 2048 // bucket (1, 0)
	if _, e := parseXDB(nil); e == nil {
		t.Fatal("empty parseXDB accepted")
	}
	for name, bad := range map[string][]byte{
		"junk":           {0xfe, 0xfd},
		"short":          good[:xdbMinBytes-1],
		"bad-version":    mutate(good, func(b []byte) { b[0] = 9 }),
		"bad-policy":     mutate(good, func(b []byte) { b[2] = 2 }),
		"bad-ipver":      mutate(good, func(b []byte) { b[16] = 5 }),
		"start-low":      mutate(good, func(b []byte) { binary.LittleEndian.PutUint32(b[8:], 0) }),
		"end-oob":        mutate(good, func(b []byte) { binary.LittleEndian.PutUint32(b[12:], uint32(len(good))+100) }),
		"misaligned":     mutate(good, func(b []byte) { binary.LittleEndian.PutUint32(b[12:], xdbMinBytes+13) }),
		"oob-vector":     mutate(good, func(b []byte) { binary.LittleEndian.PutUint32(b[vector+4:], 0xffffffff) }),
		"bad-vector-ptr": mutate(good, func(b []byte) { binary.LittleEndian.PutUint32(b[vector:], xdbMinBytes-1) }),
	} {
		if _, e := CompileWithRegion(nil, nil, nil, bad); e == nil {
			t.Fatal(name)
		}
	}
}

func TestXDBCompileVersion(t *testing.T) {
	var none *Set
	if none.RegionCount() != 0 || none.HasLocations() {
		t.Fatal("nil set")
	}
	rules := []Rule{{"r", "suffix", "example.test", 0, "c", "s"}}
	geo := []byte("cidr,country,region,isp,asn\n192.0.2.0/24,US,,ISP,AS64500\n")
	a, err := Compile(rules, nil, geo)
	if err != nil {
		t.Fatal(err)
	}
	b, err := CompileWithRegion(rules, nil, geo, nil)
	if err != nil || a.Version != b.Version || b.RegionCount() != 0 || !b.HasLocations() {
		t.Fatal("nil region", err, a.Version, b.Version, b.RegionCount(), b.HasLocations())
	}
	if got, err := Compile(nil, nil, nil); err != nil || got.HasLocations() {
		t.Fatal("empty", err, got.HasLocations())
	}
	xdb := buildXDB(xdbStructure30, 4, []xdbSeg{{xdbAddr("36.0.0.0"), xdbAddr("36.0.8.255"), "中国|上海市|上海市|电信|CN"}})
	c, err := CompileWithRegion(rules, nil, geo, xdb)
	if err != nil || c.Version == a.Version || c.RegionCount() != 1 || c.Locate("36.0.0.2").Region != "上海" {
		t.Fatal("region version", err, c.Version, a.Version, c.RegionCount())
	}
	if _, err := CompileWithRegion(nil, nil, nil, []byte{0xfe}); err == nil {
		t.Fatal("invalid region accepted")
	}
}

// TestXDBExclusiveVectorEnd mirrors the real lionsoul2014/ip2region v3 maker:
// vector index ePtr is exclusive (lastSegPtr + segSize), so the final bucket
// has ePtr == header.endPtr + segSize == len(data). Both hits and misses in
// that final bucket must succeed without panic or rejection.
func TestXDBExclusiveVectorEnd(t *testing.T) {
	xdb := buildXDB(xdbStructure30, 4, []xdbSeg{
		{xdbAddr("255.255.0.0"), xdbAddr("255.255.254.255"), "Reserved|Reserved|Reserved|0|0"},
	})
	vo := xdbHeaderLen + (255*xdbVectorCols+255)*xdbVectorSize
	sPtr := binary.LittleEndian.Uint32(xdb[vo:])
	binary.LittleEndian.PutUint32(xdb[vo+4:], sPtr+xdbV4SegSize)
	s, err := CompileWithRegion(nil, nil, nil, xdb)
	if err != nil {
		t.Fatalf("exclusive vector end rejected: %v", err)
	}
	if got := s.Locate("255.255.1.1"); got != (Location{Country: "PRIVATE"}) {
		t.Fatalf("hit = %+v, want PRIVATE", got)
	}
	if got := s.Locate("255.255.255.255"); got != (Location{}) {
		t.Fatalf("miss past final segment = %+v, want zero", got)
	}
}
