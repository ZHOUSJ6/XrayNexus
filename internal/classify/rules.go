// Package classify compiles immutable offline rule sets. Classification is
// independent of the GeoSite domains exported for client subscriptions.
package classify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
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
	Version          string
	Rules            []Rule
	ordered          []matcher
	locations        locationIndex
	region           xdbIndex
	siteEntries      int
	geoSiteFallbacks []fallbackSite
	adSuffixes       []string
	adHosts          []string
	cnSuffixes       []string
	cnHosts          []string
}

// LocationCount reports how many CIDR entries the offline location index holds.
func (s *Set) LocationCount() int {
	if s == nil {
		return 0
	}
	return s.locations.total
}

// RegionCount reports how many index segments the offline ip2region .xdb holds.
func (s *Set) RegionCount() int {
	if s == nil {
		return 0
	}
	return s.region.segments
}

// HasLocations reports whether any offline location source was loaded.
func (s *Set) HasLocations() bool {
	return s != nil && (s.locations.total > 0 || s.region.segments > 0)
}

// LocationFormat returns "" (no data), "csv" or "geoip.dat".
func (s *Set) LocationFormat() string {
	if s == nil {
		return ""
	}
	return s.locations.format
}

// SiteCount reports how many GeoSite domain entries the set loaded from the
// offline geosite.dat, counting each selected category once.
func (s *Set) SiteCount() int {
	if s == nil {
		return 0
	}
	return s.siteEntries
}

// AdDomains exposes read-only lists from the same GeoSite snapshot. User
// classification rules and their priorities never decide subscription routes.
func (s *Set) AdDomains() (suffixes, hosts []string) {
	if s == nil {
		return nil, nil
	}
	return s.adSuffixes, s.adHosts
}

// MainlandRoutes exports only the community lists, independent of traffic labels.
func (s *Set) MainlandRoutes() (suffixes, hosts, networks []string) {
	if s == nil {
		return nil, nil, nil
	}
	return s.cnSuffixes, s.cnHosts, s.locations.mainland
}

// Keep full and suffix matches distinct. Do not turn keyword/regexp patterns,
// IPs, or entire public suffixes into domain blocks.
func exportDomains(names map[string]bool) []string {
	out := make([]string, 0, len(names))
	for raw := range names {
		d := Domain(raw)
		if !strings.Contains(d, ".") || strings.HasSuffix(d, ".") {
			continue
		}
		if _, err := netip.ParseAddr(d); err == nil {
			continue
		}
		if tld, _ := publicsuffix.PublicSuffix(d); tld == d {
			continue
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// fallbackSite is one built-in GeoSite community category consulted when no
// explicit rule matches. id and pattern are the lower-case rule fields,
// precomputed so a fallback hit never allocates.
type fallbackSite struct {
	code     string // GeoSite group name, upper case
	id       string // "geosite:" + lower-case code
	pattern  string // lower-case code
	category string
	service  string
	site     *site
}

func newFallback(code, category, service string) fallbackSite {
	lower := strings.ToLower(code)
	return fallbackSite{code: code, id: "geosite:" + lower, pattern: lower, category: category, service: service}
}

// defaultGeoSiteFallbacks orders the built-in community categories from
// specific brands through community categories down to broad regions; the
// first group whose site matches the domain wins. Every code exists in
// Loyalsoldier's v2ray-rules-dat geosite.dat.
var defaultGeoSiteFallbacks = []fallbackSite{
	// Specific brands first.
	newFallback("OPENAI", "AI 服务", "OpenAI"),
	newFallback("ANTHROPIC", "AI 服务", "Anthropic"),
	newFallback("GOOGLE-GEMINI", "AI 服务", "Google Gemini"),
	newFallback("DEEPSEEK", "AI 服务", "DeepSeek"),
	newFallback("PERPLEXITY", "AI 服务", "Perplexity"),
	newFallback("XAI", "AI 服务", "xAI"),
	newFallback("CURSOR", "AI 服务", "Cursor"),
	newFallback("HUGGINGFACE", "AI 服务", "HuggingFace"),
	newFallback("YOUTUBE", "视频媒体", "YouTube"),
	newFallback("NETFLIX", "视频媒体", "Netflix"),
	newFallback("TIKTOK", "视频媒体", "TikTok"),
	newFallback("BILIBILI", "视频媒体", "Bilibili"),
	newFallback("TWITCH", "视频媒体", "Twitch"),
	newFallback("SPOTIFY", "视频媒体", "Spotify"),
	newFallback("TELEGRAM", "社交媒体", "Telegram"),
	newFallback("DISCORD", "社交媒体", "Discord"),
	newFallback("TWITTER", "社交媒体", "X"),
	newFallback("FACEBOOK", "社交媒体", "Meta"),
	newFallback("INSTAGRAM", "社交媒体", "Instagram"),
	newFallback("REDDIT", "社交媒体", "Reddit"),
	newFallback("GITHUB", "开发与云", "GitHub"),
	newFallback("GITLAB", "开发与云", "GitLab"),
	newFallback("CLOUDFLARE", "开发与云", "Cloudflare"),
	newFallback("AWS", "开发与云", "AWS"),
	newFallback("AZURE", "开发与云", "Azure"),
	newFallback("DOCKER", "开发与云", "Docker"),
	newFallback("NPMJS", "开发与云", "npm"),
	newFallback("STEAM", "游戏娱乐", "Steam"),
	newFallback("GOOGLE", "综合与办公", "Google"),
	newFallback("APPLE", "综合与办公", "Apple"),
	newFallback("MICROSOFT", "综合与办公", "Microsoft"),
	newFallback("AMAZON", "综合与办公", "Amazon"),
	// Community categories next.
	newFallback("CATEGORY-AI-!CN", "AI 服务", "AI"),
	newFallback("CATEGORY-AI-CN", "AI 服务", "国内 AI"),
	newFallback("CATEGORY-DEV", "开发与云", "开发工具"),
	newFallback("CATEGORY-DEV-CN", "开发与云", "国内开发"),
	newFallback("CATEGORY-CONTAINER", "开发与云", "容器镜像"),
	newFallback("CATEGORY-CDN-!CN", "开发与云", "海外 CDN"),
	newFallback("CATEGORY-CDN-CN", "开发与云", "国内 CDN"),
	newFallback("CATEGORY-MEDIA", "视频媒体", "海外媒体"),
	newFallback("CATEGORY-MEDIA-CN", "视频媒体", "国内媒体"),
	newFallback("CATEGORY-ENTERTAINMENT", "视频媒体", "影音娱乐"),
	newFallback("CATEGORY-ENTERTAINMENT-CN", "视频媒体", "国内娱乐"),
	newFallback("CATEGORY-SOCIAL-MEDIA-!CN", "社交媒体", "海外社交"),
	newFallback("CATEGORY-SOCIAL-MEDIA-CN", "社交媒体", "国内社交"),
	newFallback("CATEGORY-COMMUNICATION", "社交媒体", "即时通信"),
	newFallback("CATEGORY-FORUMS", "社交媒体", "社区论坛"),
	newFallback("CATEGORY-GAMES", "游戏娱乐", "游戏"),
	newFallback("CATEGORY-GAME-PLATFORMS-DOWNLOAD", "游戏娱乐", "游戏下载"),
	newFallback("CATEGORY-ECOMMERCE", "电商购物", "电商"),
	newFallback("CATEGORY-FINANCE", "金融财经", "金融"),
	newFallback("CATEGORY-CRYPTOCURRENCY", "金融财经", "加密资产"),
	newFallback("CATEGORY-SCHOLAR-!CN", "学术文档", "海外学术"),
	newFallback("CATEGORY-SCHOLAR-CN", "学术文档", "国内学术"),
	newFallback("CATEGORY-NETDISK-!CN", "综合与办公", "海外网盘"),
	newFallback("CATEGORY-NETDISK-CN", "综合与办公", "国内网盘"),
	newFallback("CATEGORY-BROWSER-!CN", "综合与办公", "浏览器服务"),
	newFallback("CATEGORY-ADS", "广告与遥测", "广告"),
	newFallback("CATEGORY-TELEMETRY", "广告与遥测", "遥测"),
	// Broad regions last.
	newFallback("GEOLOCATION-!CN", "海外服务", "其他海外"),
	newFallback("GEOLOCATION-CN", "境内服务", "其他境内"),
	newFallback("TLD-CN", "境内服务", "其他境内"),
}

// geoIPOrgFallbacks maps geoip.dat organization codes that belong to one
// service provider onto the categories used when no domain rule matched.
var geoIPOrgFallbacks = map[string][2]string{
	"TELEGRAM":   {"社交媒体", "Telegram"},
	"GOOGLE":     {"综合与办公", "Google"},
	"CLOUDFLARE": {"开发与云", "Cloudflare"},
	"CLOUDFRONT": {"开发与云", "CloudFront"},
	"FASTLY":     {"开发与云", "Fastly"},
	"NETFLIX":    {"视频媒体", "Netflix"},
	"FACEBOOK":   {"社交媒体", "Meta"},
	"TWITTER":    {"社交媒体", "X"},
	"TOR":        {"代理与隧道", "Tor"},
}

func Compile(rules []Rule, sites, geo []byte) (*Set, error) {
	return CompileWithRegion(rules, sites, geo, nil)
}

// CompileWithRegion additionally loads an ip2region .xdb image for hybrid
// location enrichment. A nil or empty region keeps the compiled set byte
// for byte identical to Compile, including the deterministic Version hash.
func CompileWithRegion(rules []Rule, sites, geo, region []byte) (*Set, error) {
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
	if len(region) > 0 {
		sum := sha256.Sum256(region)
		h.Write(sum[:])
	}
	set := &Set{Version: hex.EncodeToString(h.Sum(nil)[:16]), Rules: append([]Rule{}, rules...)}
	set.locations, err = parseLocations(geo)
	if err != nil {
		return nil, err
	}
	if len(region) > 0 {
		if set.region, err = parseXDB(region); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	want := map[string]*site{}
	optional := map[string]*site{}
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
	// Explicit categories stay mandatory; the built-in community groups are
	// optional, and sites are always wire-validated even without geosite rules.
	if len(want) > 0 || len(sites) > 0 {
		const ads = "CATEGORY-ADS-ALL"
		optional[ads] = &site{full: map[string]bool{}, suffix: map[string]bool{}}
		for _, fb := range defaultGeoSiteFallbacks {
			optional[fb.code] = &site{full: map[string]bool{}, suffix: map[string]bool{}}
		}
		for code, m := range want {
			if optional[code] != nil {
				optional[code] = m // one parse per group; required and fallback share the site
			}
		}
		entries, err := readGeoSite(sites, want, optional)
		if err != nil {
			return nil, err
		}
		set.siteEntries = entries
		set.adSuffixes = exportDomains(optional[ads].suffix)
		set.adHosts = exportDomains(optional[ads].full)
		cn := optional["GEOLOCATION-CN"]
		set.cnSuffixes = exportDomains(cn.suffix)
		set.cnHosts = exportDomains(cn.full)
		for _, fb := range defaultGeoSiteFallbacks {
			m := optional[fb.code]
			if m == nil || m.empty() {
				continue // group missing from this geosite.dat
			}
			fb.site = m
			set.geoSiteFallbacks = append(set.geoSiteFallbacks, fb)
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
// Explicit rules win; the built-in GeoSite community categories come next,
// then GeoIP organization classification and finally ip2region/GeoIP
// private and direct classification for bare addresses.
func (s *Set) Match(domain, target string) Rule {
	addr, _ := netip.ParseAddr(target)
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
	if domain != "" {
		for _, fb := range s.geoSiteFallbacks {
			if fb.site.match(domain) {
				return Rule{ID: fb.id, Match: "geosite", Pattern: fb.pattern, Category: fb.category, Service: fb.service}
			}
		}
	}
	if target != "" {
		// Consult the geoip organization table directly: ip2region may enrich
		// Locate's ISP with a vendor name ("Google LLC") that is not an
		// organization code and would miss the fallback mapping.
		if s.locations.format == "geoip.dat" && addr.IsValid() {
			if i := s.locations.org.lookup(addr); i != 0 {
				org := s.locations.palette[i].ISP
				if pair, ok := geoIPOrgFallbacks[org]; ok {
					return Rule{ID: "geoip:" + strings.ToLower(org), Match: "cidr", Category: pair[0], Service: pair[1]}
				}
			}
		}
		if s.locations.format == "geoip.dat" || s.region.segments > 0 {
			loc := s.Locate(target)
			if loc.Country == "PRIVATE" {
				return Rule{ID: "geoip:private", Match: "cidr", Category: "内网直连", Service: "Private"}
			}
			if loc.Country != "" {
				return Rule{ID: "geoip:direct", Match: "cidr", Category: "IP 直连", Service: loc.Country}
			}
		}
	}
	return Rule{}
}
