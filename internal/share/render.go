package share

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type RenderOptions struct {
	Target, ProfileName string
	XrayNode            string // Exact exported name, empty for automatic selection.
	Include, Exclude    string
	UDP                 bool // Pass true for the default subscription policy.
	Sort                string
	CountryByHost       map[string]string // Offline GeoIP results for exported hosts.
	Ads, Mainland       GeoSiteDomains
	MainlandIP          []string
	MetadataOnly        bool // No config body needed for previews and the portal.
}

type RenderResult struct {
	Target      string        `json:"target"`
	ContentType string        `json:"content_type"`
	Filename    string        `json:"filename,omitempty"`
	Body        string        `json:"body"`
	Count       int           `json:"count"`
	Names       []string      `json:"names"`
	Warnings    []SkipWarning `json:"warnings,omitempty"`
}

func DetectTarget(userAgent, accept, queryTarget string, allowPortal bool) string {
	switch target := strings.ToLower(queryTarget); target {
	case "base64", "links", "clash", "singbox", "xray", "html":
		return target
	case "", "auto":
	default:
		return ""
	}
	ua := strings.ToLower(userAgent)
	has := func(names ...string) bool {
		for _, name := range names {
			if strings.Contains(ua, name) {
				return true
			}
		}
		return false
	}
	switch {
	case has("clash", "mihomo", "stash"):
		return "clash"
	case has("sing-box", "singbox", "sfa", "sfi", "sfm", "karing"):
		return "singbox"
	case allowPortal && strings.Contains(strings.ToLower(accept), "text/html") && has("mozilla") && !has("v2ray", "v2box", "nekobox", "hiddify", "shadowrocket", "quantumult", "surge", "xray", "happ/", "streisand", "loon/", "nekoray", "v2fly", "sagernet"):
		return "html"
	}
	return "base64"
}

func FormatUserInfo(up, down, total, expire int64) string {
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", max(0, up), max(0, down), max(0, total), max(0, expire))
}

func FormatProfileTitle(name string) string {
	return "base64:" + base64.StdEncoding.EncodeToString([]byte(name))
}

func nameFilter(pattern string) (func(string) bool, error) {
	if utf8.RuneCountInString(pattern) > 256 {
		return nil, errors.New("过滤表达式过长")
	}
	if pattern == "" {
		return nil, nil
	}
	r, err := regexp.Compile("(?i)" + pattern)
	if err == nil {
		return r.MatchString, nil
	}
	sub := strings.ToLower(pattern)
	return func(s string) bool { return strings.Contains(strings.ToLower(s), sub) }, nil
}

func skipReason(e NodeEntry, target string) string {
	if e.Protocol == "hysteria2" && target == "xray" {
		return "Xray JSON 格式暂不导出 Hysteria2 节点，请使用 Clash/Mihomo、sing-box 或分享链接"
	}
	if !e.validTransport() {
		return incompatible.Error()
	}
	if e.GRPCMulti && (target == "clash" || target == "singbox") {
		return "客户端格式无法表示 gRPC multiMode，建议使用 Xray JSON 格式"
	}
	switch target {
	case "links", "base64":
		if e.MLDSA65 || len(e.XHTTPExtra) > 0 {
			return "分享链接无法完整表示 XHTTP extra 或 MLDSA65，建议使用 Xray JSON 格式"
		}
	case "clash":
		if e.Network == "xhttp" || e.MLDSA65 {
			return "Clash/Mihomo 暂不支持 XHTTP 或 MLDSA65，建议使用 Xray JSON 格式"
		}
	case "singbox":
		if e.Network == "xhttp" || e.MLDSA65 {
			return "sing-box 暂不支持 XHTTP 或 MLDSA65，建议使用 Xray JSON 格式"
		}
	case "xray":
		if len(e.XHTTPExtra) > 0 && !safeExtra(e.XHTTPExtra) {
			return incompatible.Error()
		}
		if e.MLDSA65 && e.mldsaVerify == "" {
			return "缺少 MLDSA65 验证公钥"
		}
	}
	return ""
}

func Render(entries []NodeEntry, opts RenderOptions) (RenderResult, error) {
	var result RenderResult
	switch opts.Target {
	case "", "base64", "links", "clash", "singbox", "xray":
		if opts.Target == "" {
			opts.Target = "base64"
		}
	default:
		return result, errors.New("未知的订阅格式")
	}
	if opts.Sort != "" && opts.Sort != "default" && opts.Sort != "name" {
		return result, errors.New("未知的排序方式")
	}
	include, err := nameFilter(opts.Include)
	if err != nil {
		return result, err
	}
	exclude, err := nameFilter(opts.Exclude)
	if err != nil {
		return result, err
	}
	result.Target = opts.Target
	nodes := make([]NodeEntry, 0, len(entries))
	for _, e := range entries {
		if include != nil && !include(e.Name) || exclude != nil && exclude(e.Name) {
			continue
		}
		if e.Network == "" {
			e.Network = "tcp"
		}
		if e.Security == "" {
			e.Security = "none"
		}
		if e.Security != "none" {
			if e.Protocol != "hysteria2" && e.Fingerprint == "" {
				e.Fingerprint = "chrome"
			}
			if e.SNI == "" {
				e.SNI = e.Host
			}
		}
		if reason := skipReason(e, opts.Target); reason != "" {
			result.Warnings = append(result.Warnings, SkipWarning{Node: e.NodeName, Inbound: e.InboundTag, Client: e.ClientLabel, Target: opts.Target, Reason: reason})
			continue
		}
		nodes = append(nodes, e)
	}
	if opts.Sort == "name" {
		sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	}
	seen := reservedNames(opts.Target)
	result.Names = make([]string, len(nodes))
	for i, e := range nodes {
		nodes[i].Name = seen.unique(e, opts.CountryByHost[e.Host])
		result.Names[i] = nodes[i].Name
	}
	if opts.XrayNode != "" {
		i := slices.Index(result.Names, opts.XrayNode)
		if opts.Target != "xray" || i < 0 {
			return RenderResult{}, errors.New("所选节点已不可用")
		}
		nodes = nodes[i : i+1]
		result.Names = result.Names[i : i+1]
	}
	result.Count = len(nodes)
	if opts.MetadataOnly {
		return result, nil
	}
	file := strings.Map(func(r rune) rune {
		switch r {
		case '"', '/', '\\', ':', '*', '?', '<', '>', '|':
			return '_'
		}
		return r
	}, cleanName(opts.ProfileName))
	if file == "" || file == "." || file == ".." {
		file = "subscription"
	}
	switch opts.Target {
	case "base64", "links":
		result.ContentType = "text/plain; charset=utf-8"
		result.Filename = file + ".txt"
		lines := make([]string, len(nodes))
		for i, e := range nodes {
			lines[i] = shareURI(e)
		}
		result.Body = strings.Join(lines, "\n")
		if opts.Target == "base64" {
			result.Body = base64.StdEncoding.EncodeToString([]byte(result.Body))
		}
	case "clash":
		result.ContentType = "application/yaml; charset=utf-8"
		result.Filename = file + ".yaml"
		result.Body = clashConfig(nodes, result.Names, opts.UDP)
	case "singbox", "xray":
		result.ContentType = "application/json; charset=utf-8"
		result.Filename = file + ".json"
		var cfg clientConfig
		if opts.Target == "singbox" {
			cfg = singConfig(nodes, result.Names, opts)
		} else {
			cfg = xrayConfig(nodes, opts)
		}
		var b []byte
		if opts.Ads.Count()+opts.Mainland.Count()+len(opts.MainlandIP) > 0 {
			b, err = json.Marshal(cfg)
		} else {
			b, err = json.MarshalIndent(cfg, "", "  ")
		}
		if err != nil {
			return RenderResult{}, incompatible
		}
		result.Body = string(b)
	}
	return result, nil
}

func shareURI(e NodeEntry) string {
	port := strconv.Itoa(e.Port)
	alpn := strings.Join(e.ALPN, ",")
	if e.Protocol == "vmess" {
		host, path, kind := e.WSHost, e.WSPath, "none"
		if e.Network == "grpc" {
			path, kind = e.GRPCService, "gun"
			if e.GRPCMulti {
				kind = "multi"
			}
		}
		tls := ""
		if e.Security == "tls" {
			tls = "tls"
		}
		b, _ := json.Marshal(map[string]string{
			"v": "2", "ps": e.Name, "add": e.Host, "port": port, "id": e.UUID, "aid": strconv.Itoa(e.AlterID), "scy": "auto",
			"net": e.Network, "type": kind, "host": host, "path": path, "tls": tls, "sni": e.SNI, "alpn": alpn, "fp": e.Fingerprint,
		})
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	u := url.URL{Scheme: e.Protocol, Host: net.JoinHostPort(e.Host, port), Fragment: e.Name}
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	switch e.Protocol {
	case "hysteria2":
		u.User = url.User(e.Password)
		set("mport", e.PortHopping)
		if e.HopInterval > 0 {
			q.Set("hop-interval", strconv.Itoa(e.HopInterval))
		}
		set("sni", e.SNI)
		if e.Insecure {
			q.Set("insecure", "1")
		}
		set("pinSHA256", e.PinSHA256)
		if e.Obfs != "" {
			q.Set("obfs", e.Obfs)
			set("obfs-password", e.ObfsPassword)
		}
		u.RawQuery = q.Encode()
		return u.String()
	case "shadowsocks":
		u.Scheme = "ss"
		if strings.HasPrefix(e.Method, "2022-") {
			u.User = url.UserPassword(e.Method, e.Password)
		} else {
			u.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(e.Method + ":" + e.Password)))
		}
		return u.String()
	case "vless":
		u.User = url.User(e.UUID)
		q.Set("encryption", "none")
		set("flow", e.Flow)
	case "trojan":
		u.User = url.User(e.Password)
	}
	q.Set("security", e.Security)
	q.Set("type", e.Network)
	set("sni", e.SNI)
	set("alpn", alpn)
	set("fp", e.Fingerprint)
	if e.Security == "reality" {
		q.Set("pbk", e.PublicKey)
		q.Set("sid", e.ShortID)
	}
	switch e.Network {
	case "ws":
		q.Set("path", e.WSPath)
		set("host", e.WSHost)
	case "grpc":
		q.Set("serviceName", e.GRPCService)
		if e.GRPCMulti {
			q.Set("mode", "multi")
		}
	case "xhttp":
		q.Set("path", e.XHTTPPath)
		set("host", e.XHTTPHost)
		set("mode", e.XHTTPMode)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
