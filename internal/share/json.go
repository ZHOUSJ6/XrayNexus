package share

import (
	"fmt"
	"slices"
	"strings"
)

type object = map[string]any

type clientConfig struct {
	Inbounds    []object `json:"inbounds,omitempty"`
	Outbounds   []object `json:"outbounds"`
	Route       object   `json:"route,omitempty"`
	Routing     object   `json:"routing,omitempty"`
	Observatory object   `json:"observatory,omitempty"`
}

func singProxy(e NodeEntry) object {
	m := object{"type": e.Protocol, "tag": e.Name, "server": e.Host, "server_port": e.Port}
	switch e.Protocol {
	case "hysteria2":
		m["password"] = e.Password
		if e.PortHopping != "" {
			ports := strings.Split(e.PortHopping, ",")
			for i, part := range ports {
				lo, hi, span := strings.Cut(part, "-")
				if !span {
					hi = lo
				}
				ports[i] = lo + ":" + hi
			}
			delete(m, "server_port")
			m["server_ports"] = ports
		}
		if e.HopInterval > 0 {
			m["hop_interval"] = fmt.Sprintf("%ds", e.HopInterval)
		}
		if e.UpMbps > 0 {
			m["up_mbps"] = e.UpMbps
		}
		if e.DownMbps > 0 {
			m["down_mbps"] = e.DownMbps
		}
		if e.Obfs != "" {
			m["obfs"] = object{"type": e.Obfs, "password": e.ObfsPassword}
		}
		tls := object{"enabled": true, "server_name": e.SNI}
		if len(e.ALPN) > 0 {
			tls["alpn"] = e.ALPN
		}
		if e.Insecure {
			tls["insecure"] = true
		}
		if e.SPKISHA256 != "" {
			tls["certificate_public_key_sha256"] = []string{e.SPKISHA256}
		}
		m["tls"] = tls
		return m
	case "vless":
		m["uuid"] = e.UUID
		if e.Flow != "" {
			m["flow"] = e.Flow
		}
	case "vmess":
		m["uuid"], m["security"], m["alter_id"] = e.UUID, "auto", e.AlterID
	case "trojan":
		m["password"] = e.Password
	case "shadowsocks":
		m["method"], m["password"] = e.Method, e.Password
	}
	if e.Security == "reality" || e.Security == "tls" {
		tls := object{"enabled": true, "server_name": e.SNI, "utls": object{"enabled": true, "fingerprint": e.Fingerprint}}
		if len(e.ALPN) > 0 {
			tls["alpn"] = e.ALPN
		}
		if e.Security == "reality" {
			tls["reality"] = object{"enabled": true, "public_key": e.PublicKey, "short_id": e.ShortID}
		}
		m["tls"] = tls
	}
	switch e.Network {
	case "ws":
		ws := object{"type": "ws", "path": e.WSPath}
		if e.WSHost != "" {
			ws["headers"] = object{"Host": e.WSHost}
		}
		m["transport"] = ws
	case "grpc":
		m["transport"] = object{"type": "grpc", "service_name": e.GRPCService}
	}
	return m
}

func singConfig(nodes []NodeEntry, names []string, opts RenderOptions) clientConfig {
	domains := func(list GeoSiteDomains, fallback []string) object {
		if list.Count() == 0 {
			list.Suffix = fallback
		}
		rule := object{}
		if len(list.Suffix) > 0 {
			rule["domain_suffix"] = list.Suffix
		}
		if len(list.Full) > 0 {
			rule["domain"] = list.Full
		}
		return rule
	}
	ads := domains(opts.Ads, fallbackAds)
	ads["action"] = "reject"
	mainland := domains(opts.Mainland, fallbackMainland)
	mainland["outbound"] = "direct"
	service := object{"domain_suffix": proxyDomains}
	network := object{"ip_cidr": proxyNetworks}
	rules := []object{ads,
		{"domain_suffix": directDomains, "outbound": "direct"},
		service, network, mainland,
		{"ip_cidr": slices.Concat(localNetworks, opts.MainlandIP), "outbound": "direct"},
	}
	cfg := clientConfig{
		Inbounds:  []object{{"type": "mixed", "listen": "127.0.0.1", "listen_port": 10808}},
		Outbounds: []object{{"type": "direct", "tag": "direct"}},
		Route:     object{"rules": rules},
	}
	if len(nodes) == 0 {
		service["action"], network["action"] = "reject", "reject"
		cfg.Route["rules"] = append(rules, object{"network": []string{"tcp", "udp"}, "action": "reject"})
		return cfg
	}
	service["outbound"], network["outbound"] = "proxy", "proxy"
	cfg.Route["final"] = "proxy"
	cfg.Outbounds = append(cfg.Outbounds,
		object{"type": "selector", "tag": "proxy", "default": "auto", "outbounds": append([]string{"auto"}, names...)},
		object{"type": "urltest", "tag": "auto", "outbounds": names, "url": testURL, "interval": "5m", "tolerance": 50},
	)
	for _, e := range nodes {
		cfg.Outbounds = append(cfg.Outbounds, singProxy(e))
	}
	return cfg
}

func xrayProxy(e NodeEntry) object {
	server := object{"address": e.Host, "port": e.Port}
	settings := object{}
	switch e.Protocol {
	case "vless", "vmess":
		user := object{"id": e.UUID}
		if e.Protocol == "vless" {
			user["encryption"] = "none"
			if e.Flow != "" {
				user["flow"] = e.Flow
			}
		} else {
			user["alterId"], user["security"] = e.AlterID, "auto"
		}
		server["users"] = []object{user}
		settings["vnext"] = []object{server}
	case "trojan", "shadowsocks":
		server["password"] = e.Password
		if e.Protocol == "shadowsocks" {
			server["method"] = e.Method
		}
		settings["servers"] = []object{server}
	}
	st := object{"network": e.Network, "security": e.Security}
	switch e.Security {
	case "tls":
		tls := object{"serverName": e.SNI, "fingerprint": e.Fingerprint}
		if len(e.ALPN) > 0 {
			tls["alpn"] = e.ALPN
		}
		st["tlsSettings"] = tls
	case "reality":
		r := object{"serverName": e.SNI, "fingerprint": e.Fingerprint, "publicKey": e.PublicKey, "shortId": e.ShortID}
		if e.MLDSA65 {
			r["mldsa65Verify"] = e.mldsaVerify
		}
		st["realitySettings"] = r
	}
	switch e.Network {
	case "ws":
		st["wsSettings"] = object{"path": e.WSPath, "host": e.WSHost}
	case "grpc":
		st["grpcSettings"] = object{"serviceName": e.GRPCService, "multiMode": e.GRPCMulti}
	case "xhttp":
		x := object{"path": e.XHTTPPath, "host": e.XHTTPHost, "mode": e.XHTTPMode}
		if len(e.XHTTPExtra) > 0 {
			x["extra"] = e.XHTTPExtra
		}
		st["xhttpSettings"] = x
	}
	return object{"tag": "node/" + e.Name, "protocol": e.Protocol, "settings": settings, "streamSettings": st}
}

func xrayConfig(nodes []NodeEntry, opts RenderOptions) clientConfig {
	domains := func(list GeoSiteDomains, fallback []string) []string {
		if list.Count() == 0 {
			list.Suffix = fallback
		}
		out := make([]string, 0, list.Count())
		for _, d := range list.Suffix {
			out = append(out, "domain:"+d)
		}
		for _, d := range list.Full {
			out = append(out, "full:"+d)
		}
		return out
	}
	blocked := domains(opts.Ads, fallbackAds)
	rules := []object{{"type": "field", "domain": blocked, "outboundTag": "block"}}
	cfg := clientConfig{
		Inbounds: []object{
			{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": object{"udp": opts.UDP}},
			{"listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": object{}},
		},
		Outbounds: []object{{"protocol": "freedom", "tag": "direct"}},
		Routing:   object{"domainStrategy": "AsIs", "rules": rules},
	}
	for _, e := range nodes {
		cfg.Outbounds = append(cfg.Outbounds, xrayProxy(e))
	}
	cfg.Outbounds = append(cfg.Outbounds, object{"protocol": "blackhole", "tag": "block"})
	service := object{"type": "field", "domain": domains(GeoSiteDomains{}, proxyDomains)}
	network := object{"type": "field", "ip": proxyNetworks}
	catchAll := object{"type": "field", "network": "tcp,udp"}
	cfg.Routing["rules"] = append(rules,
		object{"type": "field", "domain": domains(GeoSiteDomains{}, directDomains), "outboundTag": "direct"},
		service, network,
		object{"type": "field", "domain": domains(opts.Mainland, fallbackMainland), "outboundTag": "direct"},
		object{"type": "field", "ip": slices.Concat(localNetworks, opts.MainlandIP), "outboundTag": "direct"},
		catchAll,
	)
	key, target := "outboundTag", "block"
	first := cfg.Outbounds[1]["tag"].(string)
	if len(nodes) == 1 {
		target = first
	} else if len(nodes) > 1 {
		// Xray matches tag prefixes. Never include the direct outbound, even
		// when an exported node happens to be named "d" or "direct".
		selector := []string{"node/"}
		cfg.Observatory = object{"subjectSelector": selector, "probeUrl": testURL, "probeInterval": "5m", "enableConcurrency": true}
		cfg.Routing["balancers"] = []object{{
			"tag": "auto", "selector": selector, "strategy": object{"type": "leastPing"}, "fallbackTag": first,
		}}
		key, target = "balancerTag", "auto"
	}
	for _, rule := range []object{service, network, catchAll} {
		rule[key] = target
	}
	return cfg
}
