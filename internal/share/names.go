package share

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/language"
)

func leadingFlag(name string) string {
	a, n := utf8.DecodeRuneInString(name)
	b, m := utf8.DecodeRuneInString(name[n:])
	if a >= '🇦' && a <= '🇿' && b >= '🇦' && b <= '🇿' {
		return name[:n+m]
	}
	return ""
}

func countryFlag(code string) string {
	if len(code) != 2 {
		return ""
	}
	code = strings.ToUpper(code)
	region, err := language.ParseRegion(code)
	if err != nil || !region.IsCountry() {
		return ""
	}
	return string([]rune{'🇦' + rune(code[0]) - 'A', '🇦' + rune(code[1]) - 'A'})
}

func cleanName(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Bidi_Control, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s))
}

type nameSet map[string]int

func (seen nameSet) unique(e NodeEntry, country string) string {
	name := cleanName(e.Name)
	if name == "" {
		name = fmt.Sprintf("%s-%d", e.Protocol, e.Port)
	}
	if country != "" && leadingFlag(name) == "" {
		if flag := countryFlag(country); flag != "" {
			name = flag + " " + name
		}
	}
	base := name
	for seen[name] > 0 {
		seen[base]++
		name = fmt.Sprintf("%s #%d", base, seen[base])
	}
	seen[name] = 1
	return name
}
