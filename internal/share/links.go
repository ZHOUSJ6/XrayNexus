// Package share exports only client parameters. No inbound server key,
// unrelated client, route or other raw configuration ever enters a link.
package share

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/net/idna"
)

type Selection struct {
	Inbound int `json:"inbound"`
	Client  int `json:"client"`
}
type account struct{ ID, Flow, Password, Method string }
type stream struct {
	Network, Security string
	RealitySettings   struct {
		PrivateKey            string
		ServerNames, ShortIDs []string
		Mldsa65Seed           string
	}
	TLSSettings struct {
		ServerName string
		ALPN       []string
	}
	WSSettings struct {
		Path, Host string
		Headers    map[string]string
	}
	GRPCSettings struct {
		ServiceName string
		MultiMode   bool
	}
	XHTTPSettings struct {
		Path, Host, Mode string
		Extra            json.RawMessage
	}
	TCPSettings struct{ Header struct{ Type string } }
	RawSettings struct{ Header struct{ Type string } }
}
type endpoint struct {
	Tag, Protocol string
	Port          json.RawMessage
	Settings      struct {
		Clients                      []account
		Method, Password, Decryption string
	}
	StreamSettings stream
}

var incompatible = errors.New("无法无损导出此协议、传输或凭据组合")

func hostName(s string) (string, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return ip.String(), nil
	}
	value, err := idna.Lookup.ToASCII(s)
	if err != nil || value == "" || len(value) > 253 || strings.HasPrefix(value, ".") || strings.Contains(value, "..") {
		return "", errors.New("请输入主机名或 IP，不含端口")
	}
	return value, nil
}

func Links(raw json.RawMessage, host string, picks []Selection) ([]string, error) {
	var c struct{ Inbounds []json.RawMessage }
	if json.Unmarshal(raw, &c) != nil || len(picks) == 0 || len(picks) > 100 {
		return nil, incompatible
	}
	host, err := hostName(host)
	if err != nil {
		return nil, err
	}
	result := []string{}
	seen := map[Selection]bool{}
	for _, p := range picks {
		if p.Inbound < 0 || p.Inbound >= len(c.Inbounds) || p.Client < 0 || seen[p] {
			return nil, incompatible
		}
		seen[p] = true
		var x endpoint
		if json.Unmarshal(c.Inbounds[p.Inbound], &x) != nil {
			return nil, incompatible
		}
		if x.Protocol == "shadowsocks" && len(x.Settings.Clients) == 0 {
			x.Settings.Clients = []account{{Method: x.Settings.Method, Password: x.Settings.Password}}
		} else if x.Protocol == "shadowsocks" && x.Settings.Password != "" {
			return nil, incompatible
		}
		if p.Client >= len(x.Settings.Clients) {
			return nil, incompatible
		}
		port, err := strconv.Atoi(strings.Trim(string(x.Port), "\""))
		if err != nil || port < 1 || port > 65535 {
			return nil, incompatible
		}
		link, err := build(x, x.Settings.Clients[p.Client], host, port)
		if err != nil {
			return nil, err
		}
		result = append(result, link)
	}
	return result, nil
}
func build(x endpoint, a account, host string, port int) (string, error) {
	st := x.StreamSettings
	q := url.Values{}
	transport := strings.ToLower(st.Network)
	switch transport {
	case "", "raw", "tcp":
		for _, v := range []string{st.RawSettings.Header.Type, st.TCPSettings.Header.Type} {
			if v != "" && v != "none" {
				return "", incompatible
			}
		}
		transport = "tcp"
	case "ws":
		name := st.WSSettings.Host
		for k, v := range st.WSSettings.Headers {
			if !strings.EqualFold(k, "host") {
				return "", incompatible
			}
			name = v
		}
		q.Set("path", st.WSSettings.Path)
		if name != "" {
			q.Set("host", name)
		}
	case "grpc":
		q.Set("serviceName", st.GRPCSettings.ServiceName)
		if st.GRPCSettings.MultiMode {
			q.Set("mode", "multi")
		}
	case "xhttp":
		if len(st.XHTTPSettings.Extra) > 0 {
			return "", incompatible
		}
		q.Set("path", st.XHTTPSettings.Path)
		if st.XHTTPSettings.Host != "" {
			q.Set("host", st.XHTTPSettings.Host)
		}
		if st.XHTTPSettings.Mode != "" {
			q.Set("mode", st.XHTTPSettings.Mode)
		}
	default:
		return "", incompatible
	}
	q.Set("type", transport)
	switch st.Security {
	case "reality":
		r := st.RealitySettings
		if x.Protocol != "vless" || len(r.ServerNames) == 0 || len(r.ShortIDs) == 0 || r.Mldsa65Seed != "" {
			return "", incompatible
		}
		b, err := base64.RawURLEncoding.DecodeString(r.PrivateKey)
		if err != nil {
			return "", incompatible
		}
		key, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			return "", incompatible
		}
		q.Set("security", "reality")
		q.Set("fp", "chrome")
		q.Set("sni", r.ServerNames[0])
		q.Set("sid", r.ShortIDs[0])
		q.Set("pbk", base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
	case "tls":
		q.Set("security", "tls")
		sni := st.TLSSettings.ServerName
		if sni == "" {
			sni = host
		}
		q.Set("sni", sni)
		if len(st.TLSSettings.ALPN) > 0 {
			q.Set("alpn", strings.Join(st.TLSSettings.ALPN, ","))
		}
	case "", "none":
		q.Set("security", "none")
	default:
		return "", incompatible
	}
	name := x.Tag
	if name == "" {
		name = fmt.Sprintf("%s-%d", x.Protocol, port)
	}
	uri := url.URL{Scheme: x.Protocol, Host: net.JoinHostPort(host, strconv.Itoa(port)), Fragment: name}
	switch x.Protocol {
	case "vless":
		if uuid.Validate(a.ID) != nil || x.Settings.Decryption != "none" || st.Security == "" || st.Security == "none" {
			return "", incompatible
		}
		uri.User = url.User(a.ID)
		q.Set("encryption", "none")
		if a.Flow != "" {
			q.Set("flow", a.Flow)
		}
	case "trojan":
		if a.Password == "" || st.Security != "tls" {
			return "", incompatible
		}
		uri.User = url.User(a.Password)
	case "shadowsocks":
		if transport != "tcp" || q.Get("security") != "none" || a.Password == "" || a.Method == "" || a.Method == "none" {
			return "", incompatible
		}
		uri.Scheme = "ss"
		if strings.HasPrefix(a.Method, "2022-") {
			uri.User = url.UserPassword(a.Method, a.Password)
		} else {
			uri.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(a.Method + ":" + a.Password)))
		}
		return uri.String(), nil
	default:
		return "", incompatible
	}
	uri.RawQuery = q.Encode()
	return uri.String(), nil
}

// ValidateHost normalizes a bare hostname or unscoped IP address for export.
func ValidateHost(s string) (string, error) { return hostName(s) }
