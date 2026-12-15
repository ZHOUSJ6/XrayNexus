package classify

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ip2region .xdb layout constants: a 256-byte header, a 256x256 vector index
// of 8-byte (start, end) pointer pairs, then index segments and region text.
// Everything on disk is little-endian.
const (
	xdbStructure20 = 2 // IPv4-only layout
	xdbStructure30 = 3 // IPv4 + IPv6 layout
	xdbHeaderLen   = 256
	xdbVectorRows  = 256
	xdbVectorCols  = 256
	xdbVectorSize  = 8
	xdbVectorBytes = xdbVectorRows * xdbVectorCols * xdbVectorSize
	xdbMinBytes    = xdbHeaderLen + xdbVectorBytes
	xdbIPv4        = 4
	xdbIPv6        = 6
	xdbV4SegSize   = 14 // 4 start + 4 end + 2 length + 4 pointer
	xdbV6SegSize   = 38 // 16 start + 16 end + 2 length + 4 pointer
)

var badXDB = errors.New("ip2region 数据无效")

// xdbIndex is an immutable view over a private clone of an ip2region .xdb
// image. It holds values only — no GC pointers — so lookups never leave
// garbage behind and concurrent reads need no locking.
type xdbIndex struct {
	data     []byte
	startPtr uint32
	endPtr   uint32
	segments int
	segSize  int
	ipVer    int
}

// parseXDB validates the header, the index pointer range and every vector
// index entry before keeping a cloned copy of src, so searchRaw can index
// the data without per-read bounds checks.
func parseXDB(src []byte) (xdbIndex, error) {
	if len(src) < xdbMinBytes {
		return xdbIndex{}, badXDB
	}
	version := binary.LittleEndian.Uint16(src)
	policy := binary.LittleEndian.Uint16(src[2:])
	startPtr := binary.LittleEndian.Uint32(src[8:])
	endPtr := binary.LittleEndian.Uint32(src[12:])
	segSize, ipVer := 0, int(binary.LittleEndian.Uint16(src[16:]))
	switch version {
	case xdbStructure20:
		segSize, ipVer = xdbV4SegSize, xdbIPv4 // 2.0 images are IPv4-only
	case xdbStructure30:
		switch ipVer {
		case xdbIPv4:
			segSize = xdbV4SegSize
		case xdbIPv6:
			segSize = xdbV6SegSize
		default:
			return xdbIndex{}, badXDB
		}
	default:
		return xdbIndex{}, badXDB
	}
	if policy != 1 || startPtr < xdbMinBytes || endPtr < startPtr ||
		int64(endPtr)+int64(segSize) > int64(len(src)) || (endPtr-startPtr)%uint32(segSize) != 0 {
		return xdbIndex{}, badXDB
	}
	segments := int((endPtr-startPtr)/uint32(segSize)) + 1
	if segments <= 0 {
		return xdbIndex{}, badXDB
	}
	for off := xdbHeaderLen; off < xdbHeaderLen+xdbVectorBytes; off += xdbVectorSize {
		sPtr := binary.LittleEndian.Uint32(src[off:])
		ePtr := binary.LittleEndian.Uint32(src[off+4:])
		if sPtr == 0 && ePtr == 0 {
			continue
		}
		if sPtr < startPtr || ePtr < sPtr || int64(ePtr) > int64(endPtr)+int64(segSize) || (ePtr-sPtr)%uint32(segSize) != 0 {
			return xdbIndex{}, badXDB
		}
	}
	return xdbIndex{
		data:     bytes.Clone(src),
		startPtr: startPtr,
		endPtr:   endPtr,
		segments: segments,
		segSize:  segSize,
		ipVer:    ipVer,
	}, nil
}

// bucket returns the vector-index pointer pair for the two leading address
// bytes; both pointers zero marks an empty bucket.
func (x *xdbIndex) bucket(hi, lo int) (uint32, uint32) {
	off := xdbHeaderLen + (hi*xdbVectorCols+lo)*xdbVectorSize
	return binary.LittleEndian.Uint32(x.data[off:]), binary.LittleEndian.Uint32(x.data[off+4:])
}

// regionText copies out the region text a matched segment points at; a
// pointer outside the data area yields an empty string.
func (x *xdbIndex) regionText(dLen int, dPtr uint32) string {
	if dPtr < xdbHeaderLen || int(dPtr)+dLen > len(x.data) {
		return ""
	}
	return string(x.data[int(dPtr) : int(dPtr)+dLen])
}

// searchRaw binary-searches the index segments behind the address's vector
// bucket and returns the raw region record, or "" when nothing matches.
func (x *xdbIndex) searchRaw(addr netip.Addr) string {
	if len(x.data) == 0 {
		return ""
	}
	addr = addr.Unmap()
	switch {
	case x.ipVer == xdbIPv4 && addr.Is4():
		b := addr.As4()
		target := binary.BigEndian.Uint32(b[:])
		sPtr, ePtr := x.bucket(int(b[0]), int(b[1]))
		if sPtr == 0 || ePtr == 0 || ePtr < sPtr {
			return ""
		}
		if ePtr > x.endPtr {
			ePtr = x.endPtr
		}
		l, h := 0, int((ePtr-sPtr)/uint32(xdbV4SegSize))
		for l <= h {
			m := l + (h-l)/2
			p := int(sPtr) + m*xdbV4SegSize
			sip := binary.LittleEndian.Uint32(x.data[p:])
			eip := binary.LittleEndian.Uint32(x.data[p+4:])
			switch {
			case target < sip:
				h = m - 1
			case target > eip:
				l = m + 1
			default:
				return x.regionText(int(binary.LittleEndian.Uint16(x.data[p+8:])), binary.LittleEndian.Uint32(x.data[p+10:]))
			}
		}
	case x.ipVer == xdbIPv6 && addr.Is6():
		b := addr.As16()
		sPtr, ePtr := x.bucket(int(b[0]), int(b[1]))
		if sPtr == 0 || ePtr == 0 || ePtr < sPtr {
			return ""
		}
		if ePtr > x.endPtr {
			ePtr = x.endPtr
		}
		l, h := 0, int((ePtr-sPtr)/uint32(xdbV6SegSize))
		for l <= h {
			m := l + (h-l)/2
			p := int(sPtr) + m*xdbV6SegSize
			switch {
			case bytes.Compare(b[:], x.data[p:p+16]) < 0:
				h = m - 1
			case bytes.Compare(b[:], x.data[p+16:p+32]) > 0:
				l = m + 1
			default:
				return x.regionText(int(binary.LittleEndian.Uint16(x.data[p+32:])), binary.LittleEndian.Uint32(x.data[p+34:]))
			}
		}
	}
	return ""
}

// lookup resolves addr to a Location parsed from the .xdb region record.
func (x *xdbIndex) lookup(addr netip.Addr) Location {
	return parseXDBRegion(x.searchRaw(addr))
}

// parseXDBRegion turns one ip2region record into a Location. Both the v3
// layout (country|prov|city|isp|iso2) and the legacy v2 layout
// (country|area|prov|city|isp) are understood: "0" and "Reserved" stand for
// empty, mainland provinces join their city with a space, municipalities
// collapse to the city name, Hong Kong / Macau / Taiwan provinces promote to
// their own country codes instead of CN, and mainland carrier names shorten.
func parseXDBRegion(raw string) Location {
	parts := strings.Split(raw, "|")
	if len(parts) != 5 {
		return Location{}
	}
	if parts[0] == "Reserved" || parts[0] == "内网IP" {
		return Location{Country: "PRIVATE"}
	}
	// v3 records end in a two-letter ISO code; legacy v2 ends in the ISP.
	v3 := isISO2(parts[4]) || (parts[0] == "Reserved" && parts[4] == "0")
	for _, p := range parts[1:] {
		if p == "内网IP" {
			return Location{Country: "PRIVATE"}
		}
	}
	country := cleanRegionField(parts[0])
	var prov, city, isp string
	if v3 {
		prov, city, isp = cleanRegionField(parts[1]), cleanRegionField(parts[2]), cleanRegionField(parts[3])
	} else {
		prov, city, isp = cleanRegionField(parts[2]), cleanRegionField(parts[3]), cleanRegionField(parts[4])
	}
	code := ""
	if v3 {
		code = strings.ToUpper(cleanRegionField(parts[4]))
	}
	if country == "中国" || code == "CN" {
		switch prov {
		case "香港特别行政区", "香港":
			code, prov = "HK", ""
			if city == "香港" || city == "香港特别行政区" {
				city = ""
			}
		case "澳门特别行政区", "澳门":
			code, prov = "MO", ""
			if city == "澳门" || city == "澳门特别行政区" {
				city = ""
			}
		case "台湾省", "台湾":
			code, prov = "TW", ""
			if city == "台湾" || city == "台湾省" {
				city = ""
			}
		default:
			if code == "" {
				code = "CN"
			}
		}
	}
	if code == "CN" {
		if utf8.RuneCountInString(prov) > 2 {
			prov = strings.TrimSuffix(strings.TrimSuffix(prov, "省"), "市")
		}
		if utf8.RuneCountInString(city) > 2 {
			city = strings.TrimSuffix(city, "市")
		}
		var region string
		switch {
		case prov != "" && city != "" && city != prov:
			region = prov + " " + city
		case prov != "":
			region = prov
		default:
			region = city
		}
		return Location{Country: code, Region: region, ISP: normalizeChinaISP(isp)}
	}
	if country != "" {
		if strings.EqualFold(city, country) {
			city = ""
		}
		if strings.EqualFold(prov, country) {
			prov = ""
		}
	}
	if city != "" {
		return Location{Country: code, Region: city, ISP: isp}
	}
	return Location{Country: code, Region: prov, ISP: isp}
}

// isISO2 reports whether s is a two-letter country code.
func isISO2(s string) bool {
	if len(s) != 2 {
		return false
	}
	return isASCIILetter(s[0]) && isASCIILetter(s[1])
}

func isASCIILetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// normalizeChinaISP shortens the mainland carrier names ip2region emits.
func normalizeChinaISP(isp string) string {
	switch isp {
	case "中国电信":
		return "电信"
	case "中国联通":
		return "联通"
	case "中国移动":
		return "移动"
	case "中国教育网":
		return "教育网"
	case "中国广电":
		return "广电"
	case "中移铁通":
		return "铁通"
	}
	return isp
}

// cleanRegionField drops the empty placeholders ip2region uses and rejects
// fields with control runes, broken UTF-8 or excessive length.
func cleanRegionField(s string) string {
	if s == "" || s == "0" || s == "Reserved" {
		return ""
	}
	if len(s) > 120 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}
