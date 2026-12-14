// Package classify is offline and does not affect routing. Compiled sets
// are immutable; callers atomically publish a complete validated set.
package classify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

type Rule struct {
	ID       string `json:"id"`
	Match    string `json:"match"`
	Pattern  string `json:"pattern"`
	Priority int    `json:"priority"`
	Category string `json:"category"`
	Service  string `json:"service"`
}

func Defaults() []Rule {
	var rules []Rule
	for _, v := range [][3]string{
		{"chatgpt.com", "AI 服务", "OpenAI"}, {"openai.com", "AI 服务", "OpenAI"},
		{"anthropic.com", "AI 服务", "Anthropic"}, {"claude.ai", "AI 服务", "Anthropic"},
		{"gemini.google.com", "AI 服务", "Google Gemini"}, {"generativelanguage.googleapis.com", "AI 服务", "Google Gemini"},
		{"perplexity.ai", "AI 服务", "Perplexity"}, {"x.ai", "AI 服务", "xAI"}, {"grok.com", "AI 服务", "xAI"},
		{"deepseek.com", "AI 服务", "DeepSeek"}, {"cursor.sh", "AI 服务", "Cursor"}, {"cursor.com", "AI 服务", "Cursor"},
		{"copilot.github.com", "AI 服务", "GitHub Copilot"}, {"githubcopilot.com", "AI 服务", "GitHub Copilot"},
		{"youtube.com", "视频媒体", "YouTube"}, {"googlevideo.com", "视频媒体", "YouTube"},
		{"netflix.com", "视频媒体", "Netflix"}, {"nflxvideo.net", "视频媒体", "Netflix"},
		{"twitch.tv", "视频媒体", "Twitch"}, {"spotify.com", "视频媒体", "Spotify"}, {"ytimg.com", "视频媒体", "YouTube"},
		{"telegram.org", "社交媒体", "Telegram"}, {"discord.com", "社交媒体", "Discord"}, {"t.me", "社交媒体", "Telegram"},
		{"discordapp.com", "社交媒体", "Discord"}, {"x.com", "社交媒体", "X"}, {"twitter.com", "社交媒体", "X"}, {"twimg.com", "社交媒体", "X"},
		{"instagram.com", "社交媒体", "Meta"}, {"facebook.com", "社交媒体", "Meta"}, {"fbcdn.net", "社交媒体", "Meta"}, {"whatsapp.net", "社交媒体", "Meta"},
		{"reddit.com", "社交媒体", "Reddit"}, {"redd.it", "社交媒体", "Reddit"},
		{"github.com", "开发与云", "GitHub"}, {"githubusercontent.com", "开发与云", "GitHub"}, {"githubassets.com", "开发与云", "GitHub"},
		{"cloudflare.com", "开发与云", "Cloudflare"}, {"npmjs.org", "开发与云", "npm"}, {"npmjs.com", "开发与云", "npm"},
		{"docker.io", "开发与云", "Docker"}, {"docker.com", "开发与云", "Docker"}, {"pypi.org", "开发与云", "PyPI"},
		{"google.com", "综合与办公", "Google"}, {"googleapis.com", "综合与办公", "Google"},
		{"gstatic.com", "综合与办公", "Google"}, {"googleusercontent.com", "综合与办公", "Google"},
		{"microsoft.com", "综合与办公", "Microsoft"}, {"office.com", "综合与办公", "Microsoft"},
		{"live.com", "综合与办公", "Microsoft"}, {"msn.com", "综合与办公", "Microsoft"},
		{"apple.com", "综合与办公", "Apple"}, {"icloud.com", "综合与办公", "Apple"}, {"mzstatic.com", "综合与办公", "Apple"},
	} {
		rules = append(rules, Rule{v[0], "suffix", v[0], 0, v[1], v[2]})
	}
	return rules
}
func Domain(s string) string {
	raw := strings.TrimSuffix(strings.ToLower(s), ".")
	if raw == "" {
		return ""
	}
	v, err := idna.Lookup.ToASCII(raw)
	if err != nil || len(v) > 253 || strings.Contains(v, "..") || strings.HasPrefix(v, ".") {
		return ""
	}
	return v
}

type matcher struct {
	rule    Rule
	regex   *regexp.Regexp
	network netip.Prefix
	domain  string
	site    *site
}
type Set struct {
	Version   string
	Rules     []Rule
	ordered   []matcher
	locations locationIndex
}

// LocationCount reports how many CIDR entries the offline location index holds.
func (s *Set) LocationCount() int {
	if s == nil {
		return 0
	}
	return s.locations.total
}

// LocationFormat returns "" (no data), "csv" or "geoip.dat".
func (s *Set) LocationFormat() string {
	if s == nil {
		return ""
	}
	return s.locations.format
}

func Compile(rules []Rule, sites, geo []byte) (*Set, error) {
	if len(rules) > 4096 {
		return nil, errors.New("规则超过 4096 条")
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(encoded)
	for _, blob := range [][]byte{sites, geo} {
		sum := sha256.Sum256(blob)
		h.Write(sum[:])
	}
	set := &Set{Version: hex.EncodeToString(h.Sum(nil)[:16]), Rules: append([]Rule{}, rules...)}
	set.locations, err = parseLocations(geo)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	want := map[string]*site{}
	weights := map[string]int{"full": 5, "suffix": 4, "geosite": 3, "regex": 2, "cidr": 1}
	for i, r := range rules {
		invalid := fmt.Errorf("第 %d 条规则不合法或标识重复", i+1)
		if r.ID == "" || len(r.ID) > 64 || seen[r.ID] || r.Category == "" || r.Service == "" || len(r.Category) > 100 || len(r.Service) > 100 || len(r.Pattern) > 512 || r.Pattern == "" ||
			r.Priority < -100000 || r.Priority > 100000 || strings.IndexFunc(r.Category+r.Service+r.ID+r.Pattern, unicode.IsControl) >= 0 {
			return nil, invalid
		}
		seen[r.ID] = true
		m := matcher{rule: r}
		switch r.Match {
		case "full", "suffix":
			m.domain = Domain(r.Pattern)
			if m.domain == "" {
				return nil, invalid
			}
		case "regex":
			m.regex, err = regexp.Compile(r.Pattern)
			if err != nil {
				return nil, invalid
			}
		case "cidr":
			m.network, err = netip.ParsePrefix(r.Pattern)
			if err != nil {
				ip, e := netip.ParseAddr(r.Pattern)
				if e != nil || ip.Zone() != "" {
					return nil, invalid
				}
				m.network = netip.PrefixFrom(ip, ip.BitLen())
			}
		case "geosite":
			name := strings.ToUpper(r.Pattern)
			if want[name] == nil {
				want[name] = &site{full: map[string]bool{}, suffix: map[string]bool{}}
			}
			m.site = want[name]
		default:
			return nil, invalid
		}
		set.ordered = append(set.ordered, m)
	}
	if len(want) > 0 {
		if err := readGeoSite(sites, want); err != nil {
			return nil, err
		}
	}
	sort.Slice(set.ordered, func(i, j int) bool {
		a, b := set.ordered[i], set.ordered[j]
		if a.rule.Priority != b.rule.Priority {
			return a.rule.Priority > b.rule.Priority
		}
		if a.rule.Match != b.rule.Match {
			return weights[a.rule.Match] > weights[b.rule.Match]
		}
		if len(a.domain) != len(b.domain) {
			return len(a.domain) > len(b.domain)
		}
		if a.network.Bits() != b.network.Bits() {
			return a.network.Bits() > b.network.Bits()
		}
		return a.rule.ID < b.rule.ID
	})
	return set, nil
}

// Never use a relay address or resolve a name to fill in an unknown field.
func (s *Set) Match(domain, ip string) Rule {
	addr, _ := netip.ParseAddr(ip)
	for _, m := range s.ordered {
		if m.rule.Match == "cidr" {
			if addr.IsValid() && m.network.Contains(addr) {
				return m.rule
			}
			continue
		}
		if domain == "" {
			continue
		}
		switch m.rule.Match {
		case "full":
			if domain == m.domain {
				return m.rule
			}
		case "suffix":
			if domain == m.domain || strings.HasSuffix(domain, "."+m.domain) {
				return m.rule
			}
		case "regex":
			if m.regex.MatchString(domain) {
				return m.rule
			}
		case "geosite":
			if m.site.match(domain) {
				return m.rule
			}
		}
	}
	return Rule{}
}
