package share

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Double-quoted JSON strings are YAML scalars. Escape NEL and C1 controls too.
func yamlStr(s string) string {
	b, _ := json.Marshal(s)
	var out strings.Builder
	for _, r := range string(b) {
		if r >= 0x7f && r <= 0x9f || r == 0xfeff {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func clashProxy(e NodeEntry, udp bool) string {
	var b strings.Builder
	field := func(key, value string) { fmt.Fprintf(&b, "    %s: %s\n", key, yamlStr(value)) }
	fmt.Fprintf(&b, "  - name: %s\n", yamlStr(e.Name))
	kind := e.Protocol
	if kind == "shadowsocks" {
		kind = "ss"
	}
	fmt.Fprintf(&b, "    type: %s\n    server: %s\n    port: %d\n    udp: %t\n", kind, yamlStr(e.Host), e.Port, udp)
	switch kind {
	case "hysteria2":
		if e.PortHopping != "" {
			field("ports", e.PortHopping)
		}
		if e.HopInterval > 0 {
			fmt.Fprintf(&b, "    hop-interval: %d\n", e.HopInterval)
		}
		field("password", e.Password)
		if e.UpMbps > 0 {
			field("up", fmt.Sprintf("%d Mbps", e.UpMbps))
		}
		if e.DownMbps > 0 {
			field("down", fmt.Sprintf("%d Mbps", e.DownMbps))
		}
		if e.Obfs != "" {
			field("obfs", e.Obfs)
			field("obfs-password", e.ObfsPassword)
		}
		if e.SNI != "" {
			field("sni", e.SNI)
		}
		if e.Insecure {
			b.WriteString("    skip-cert-verify: true\n")
		}
		if e.PinSHA256 != "" {
			field("fingerprint", e.PinSHA256)
		}
		if len(e.ALPN) > 0 {
			b.WriteString("    alpn:\n")
			b.WriteString(yamlNames(e.ALPN))
		}
		return b.String()
	case "ss":
		field("cipher", e.Method)
		field("password", e.Password)
		return b.String()
	case "trojan":
		field("password", e.Password)
	case "vmess":
		field("uuid", e.UUID)
		fmt.Fprintf(&b, "    alterId: %d\n    cipher: auto\n", e.AlterID)
	case "vless":
		field("uuid", e.UUID)
		if e.Flow != "" {
			field("flow", e.Flow)
		}
	}
	fmt.Fprintf(&b, "    network: %s\n    tls: %t\n", e.Network, e.Security != "none")
	if e.Security != "none" {
		if kind == "trojan" {
			field("sni", e.SNI)
		} else {
			field("servername", e.SNI)
		}
		field("client-fingerprint", e.Fingerprint)
		if len(e.ALPN) > 0 {
			b.WriteString("    alpn:\n")
			for _, a := range e.ALPN {
				fmt.Fprintf(&b, "      - %s\n", yamlStr(a))
			}
		}
	}
	if e.Security == "reality" {
		fmt.Fprintf(&b, "    reality-opts:\n      public-key: %s\n      short-id: %s\n      support-x25519mlkem768: true\n", yamlStr(e.PublicKey), yamlStr(e.ShortID))
	}
	switch e.Network {
	case "ws":
		fmt.Fprintf(&b, "    ws-opts:\n      path: %s\n", yamlStr(e.WSPath))
		if e.WSHost != "" {
			fmt.Fprintf(&b, "      headers:\n        Host: %s\n", yamlStr(e.WSHost))
		}
	case "grpc":
		fmt.Fprintf(&b, "    grpc-opts:\n      grpc-service-name: %s\n", yamlStr(e.GRPCService))
	}
	return b.String()
}

func yamlNames(names []string) string {
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "      - %s\n", yamlStr(n))
	}
	return b.String()
}

func clashConfig(entries []NodeEntry, names []string, udp bool) string {
	var b strings.Builder
	// Clash Verge 2.6 limits remote profiles to 4 MiB. Mihomo downloads the
	// databases independently, including on profiles with no server snapshot.
	b.WriteString("mode: rule\ngeodata-mode: true\ngeo-auto-update: true\ngeo-update-interval: 24\ngeox-url:\n")
	fmt.Fprintf(&b, "  geosite: %s\n  geoip: %s\n", yamlStr(DefaultGeoSiteURL), yamlStr(DefaultGeoIPURL))
	b.WriteString(`sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-system-hosts: true
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  nameserver-policy:
    "+.lan": system
    "+.local": system
    "+.home.arpa": system
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "*.arpa"
    - "localhost.ptlogin2.qq.com"
    - "+.srv.nintendo.net"
    - "+.stun.playstation.net"
    - "xbox.*.microsoft.com"
    - "+.xboxlive.com"
    - "time.*.com"
    - "time.*.gov"
    - "time.*.apple.com"
    - "ntp.*.com"
    - "*.msftncsi.com"
    - "www.msftconnecttest.com"
    - "+.market.xiaomi.com"
`)
	if len(entries) == 0 {
		b.WriteString("proxies: []\nproxy-groups: []\n")
	} else {
		b.WriteString("profile:\n  store-selected: true\nproxies:\n")
		for _, e := range entries {
			b.WriteString(clashProxy(e, udp))
		}
		b.WriteString("proxy-groups:\n  - name: \"PROXY\"\n    type: select\n    proxies:\n      - \"自动选择\"\n")
		b.WriteString(yamlNames(names))
		b.WriteString("  - name: \"自动选择\"\n    type: url-test\n    proxies:\n")
		b.WriteString(yamlNames(names))
		fmt.Fprintf(&b, "    url: %s\n    interval: 300\n    tolerance: 50\n", yamlStr(testURL))
	}
	b.WriteString("rules:\n  - GEOSITE,category-ads-all,REJECT\n")
	b.WriteString("  - DOMAIN,chrome.cloudflare-dns.com,REJECT\n")
	suffixRules := func(list []string, action string) {
		for _, d := range list {
			fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,%s,%s\n", d, action)
		}
	}
	ipRules := func(list []string, action string) {
		for _, network := range list {
			kind := "IP-CIDR"
			if strings.Contains(network, ":") {
				kind = "IP-CIDR6"
			}
			fmt.Fprintf(&b, "  - %s,%s,%s,no-resolve\n", kind, network, action)
		}
	}
	exit := "PROXY"
	if len(entries) == 0 {
		exit = "REJECT"
	}
	suffixRules(directDomains, "DIRECT")
	// steam@cn can include session servers. Use the dedicated download
	// category before matching the wider Steam and Google suffixes.
	for _, category := range []string{"apple-cn", "google-cn", "win-update", "category-game-platforms-download"} {
		fmt.Fprintf(&b, "  - GEOSITE,%s,DIRECT\n", category)
	}
	suffixRules(proxyDomains, exit)
	ipRules(proxyNetworks, exit)
	fmt.Fprintf(&b, "  - GEOSITE,gfw,%s\n", exit)
	b.WriteString("  - GEOSITE,cn,DIRECT\n")
	ipRules(localNetworks, "DIRECT")
	b.WriteString("  - GEOIP,CN,DIRECT,no-resolve\n")
	fmt.Fprintf(&b, "  - MATCH,%s\n", exit)
	return b.String()
}
