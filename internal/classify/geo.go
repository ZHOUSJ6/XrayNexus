package classify

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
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
type regions map[netip.Prefix]Location

func parseLocations(src []byte) (regions, error) {
	out := regions{}
	if len(src) == 0 {
		return out, nil
	}
	r := csv.NewReader(bytes.NewReader(src))
	r.FieldsPerRecord = 5
	header, err := r.Read()
	if err != nil || strings.Join(header, ",") != "cidr,country,region,isp,asn" {
		return nil, errors.New("归属地文件列名不匹配")
	}
	for row := 2; ; row++ {
		v, e := r.Read()
		if e == io.EOF {
			return out, nil
		}
		bad := fmt.Errorf("归属地文件第 %d 行无效或网段重复", row)
		if e != nil || len(out) >= 2000000 {
			return nil, bad
		}
		prefix, e := netip.ParsePrefix(v[0])
		if e != nil || prefix != prefix.Masked() {
			return nil, bad
		}
		if _, ok := out[prefix]; ok {
			return nil, bad
		}
		for _, field := range v {
			if len(field) > 120 || !utf8.ValidString(field) || strings.IndexFunc(field, unicode.IsControl) >= 0 {
				return nil, bad
			}
		}
		asn := strings.TrimPrefix(v[4], "AS")
		if asn != "" {
			n, err := strconv.ParseUint(asn, 10, 32)
			if err != nil || n == 0 {
				return nil, bad
			}
			asn = fmt.Sprintf("AS%d", n)
		}
		out[prefix] = Location{v[1], v[2], v[3], asn}
	}
}
func (s *Set) Locate(ip string) Location {
	if len(s.locations) == 0 {
		return Location{}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Location{}
	}
	for i := addr.BitLen(); i >= 0; i-- {
		network := netip.PrefixFrom(addr, i).Masked()
		if loc, ok := s.locations[network]; ok {
			return loc
		}
	}
	return Location{}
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

var badSite = errors.New("GeoSite 数据无效或超出限制")

// Read only the wire fields used by Xray's GeoSiteList, GeoSite and Domain.
// Attributes and unrelated lists are not needed for a whole-category rule.
func fields(b []byte, visit func(protowire.Number, []byte, uint64) error) error {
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
		if err := visit(tag, data, number); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
func readGeoSite(src []byte, want map[string]*site) error {
	found := map[string]bool{}
	entries := 0
	err := fields(src, func(n protowire.Number, b []byte, _ uint64) error {
		if n != 1 {
			return nil
		}
		var code string
		if err := fields(b, func(k protowire.Number, v []byte, _ uint64) error {
			if k == 1 {
				code = strings.ToUpper(string(v))
			}
			return nil
		}); err != nil {
			return err
		}
		m := want[code]
		if m == nil {
			return nil
		}
		return fields(b, func(k protowire.Number, v []byte, _ uint64) error {
			if k != 2 {
				return nil
			}
			var kind uint64
			var value string
			if err := fields(v, func(i protowire.Number, text []byte, t uint64) error {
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
				m.contains = append(m.contains, strings.ToLower(value))
			case 1:
				rx, err := regexp.Compile(value)
				if err != nil {
					return badSite
				}
				m.regex = append(m.regex, rx)
			case 2:
				m.suffix[strings.ToLower(value)] = true
			case 3:
				m.full[strings.ToLower(value)] = true
			default:
				return badSite
			}
			found[code] = true
			return nil
		})
	})
	if err != nil {
		return err
	}
	for code := range want {
		if !found[code] {
			return errors.New("GeoSite 中没有所选分类")
		}
	}
	return nil
}
