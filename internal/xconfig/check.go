package xconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type inbound struct {
	Tag      string          `json:"tag"`
	Listen   string          `json:"listen"`
	Port     json.RawMessage `json:"port"`
	Protocol string          `json:"protocol"`
	Settings struct {
		Clients []json.RawMessage `json:"clients"`
		Users   []json.RawMessage `json:"users"`
	} `json:"settings"`
}
type outbound struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Proxy    struct {
		Tag string `json:"tag"`
	} `json:"proxySettings"`
	Stream struct {
		Socket struct {
			Dialer string `json:"dialerProxy"`
		} `json:"sockopt"`
	} `json:"streamSettings"`
}
type config struct {
	In      []inbound  `json:"inbounds"`
	Out     []outbound `json:"outbounds"`
	Routing struct {
		Rules []struct {
			In       []string `json:"inboundTag"`
			Out      string   `json:"outboundTag"`
			Balancer string   `json:"balancerTag"`
		} `json:"rules"`
		Balancers []struct {
			Tag      string   `json:"tag"`
			Fallback string   `json:"fallbackTag"`
			Selector []string `json:"selector"`
		} `json:"balancers"`
	} `json:"routing"`
	API struct {
		Tag string `json:"tag"`
	} `json:"api"`
	DNS struct {
		Tag string `json:"tag"`
	} `json:"dns"`
	Reverse struct {
		Bridges []struct {
			Tag string `json:"tag"`
		} `json:"bridges"`
		Portals []struct {
			Tag string `json:"tag"`
		} `json:"portals"`
	} `json:"reverse"`
}
type Summary struct {
	Inbounds  int `json:"inbounds"`
	Outbounds int `json:"outbounds"`
	Rules     int `json:"rules"`
	Clients   int `json:"clients"`
}

// Check static relationships we can prove locally. The exact core must
// still validate transport and protocol-specific settings before activation.
func (d *Document) Check() (Summary, error) {
	var c config
	if json.Unmarshal(d.JSON, &c) != nil {
		return Summary{}, errors.New("配置字段类型不符合要求")
	}
	result := Summary{Inbounds: len(c.In), Outbounds: len(c.Out), Rules: len(c.Routing.Rules)}
	in, out, bal := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, x := range c.In {
		if x.Protocol == "" || x.Tag != "" && in[x.Tag] {
			return result, fmt.Errorf("入站 %d 缺少协议或标签重复", i+1)
		}
		if x.Tag != "" {
			in[x.Tag] = true
		}
		if len(x.Port) > 0 {
			p := strings.Trim(string(x.Port), "\"")
			for part := range strings.SplitSeq(p, ",") {
				lo, hi, ranged := strings.Cut(part, "-")
				l, err := strconv.Atoi(strings.TrimSpace(lo))
				if err != nil || l < 1 || l > 65535 {
					return result, fmt.Errorf("入站 %d 端口无效", i+1)
				}
				if ranged {
					h, err := strconv.Atoi(strings.TrimSpace(hi))
					if err != nil || h < l || h > 65535 {
						return result, fmt.Errorf("入站 %d 端口范围无效", i+1)
					}
				}
			}
		}
		clients := x.Settings.Clients
		if strings.EqualFold(x.Protocol, "hysteria") && len(clients) == 0 {
			clients = x.Settings.Users
		}
		result.Clients += len(clients)
	}
	for i, x := range c.Out {
		if x.Protocol == "" || x.Tag != "" && out[x.Tag] {
			return result, fmt.Errorf("出站 %d 缺少协议或标签重复", i+1)
		}
		if x.Tag != "" {
			out[x.Tag] = true
		}
	}
	if c.API.Tag != "" {
		out[c.API.Tag] = true
	}
	if c.DNS.Tag != "" {
		in[c.DNS.Tag] = true
	}
	for _, b := range c.Reverse.Bridges {
		in[b.Tag] = true
	}
	for _, p := range c.Reverse.Portals {
		out[p.Tag] = true
	}
	graph := map[string][]string{}
	for i, x := range c.Out {
		for _, ref := range []string{x.Proxy.Tag, x.Stream.Socket.Dialer} {
			if ref == "" {
				continue
			}
			if !out[ref] {
				return result, fmt.Errorf("出站 %d 引用了不存在的出站", i+1)
			}
			if x.Tag != "" {
				graph[x.Tag] = append(graph[x.Tag], ref)
			}
		}
	}
	state := map[string]int{}
	var cycle func(string) bool
	cycle = func(tag string) bool {
		if state[tag] > 0 {
			return state[tag] == 1
		}
		state[tag] = 1
		for _, child := range graph[tag] {
			if cycle(child) {
				return true
			}
		}
		state[tag] = 2
		return false
	}
	for tag := range graph {
		if cycle(tag) {
			return result, errors.New("出站引用形成循环")
		}
	}
	for i, x := range c.Routing.Balancers {
		if x.Tag == "" || bal[x.Tag] || x.Fallback != "" && !out[x.Fallback] {
			return result, fmt.Errorf("均衡组 %d 标签或回退引用无效", i+1)
		}
		bal[x.Tag] = true
	}
	for i, r := range c.Routing.Rules {
		if r.Out != "" && !out[r.Out] || r.Balancer != "" && !bal[r.Balancer] || r.Out != "" && r.Balancer != "" {
			return result, fmt.Errorf("路由 %d 出站或均衡组引用无效", i+1)
		}
		for _, tag := range r.In {
			if !in[tag] {
				return result, fmt.Errorf("路由 %d 入站引用无效", i+1)
			}
		}
	}
	return result, nil
}
