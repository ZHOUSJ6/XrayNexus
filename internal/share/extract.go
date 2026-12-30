package share

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

type Selector struct {
	Inbound     *int   `json:"inbound,omitempty"`
	Client      *int   `json:"client,omitempty"`
	InboundTag  string `json:"inbound_tag,omitempty"`
	ClientEmail string `json:"client_email,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
}

type InboundExportMeta struct {
	PortHopping string `json:"port_hopping,omitempty"`
	HopInterval int    `json:"hop_interval,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"`
	PinSHA256   string `json:"pin_sha256,omitempty"`
	SPKISHA256  string `json:"spki_sha256,omitempty"`
	UpMbps      int    `json:"up_mbps,omitempty"`
	DownMbps    int    `json:"down_mbps,omitempty"`
}

func ValidateInboundExportMeta(m InboundExportMeta) (InboundExportMeta, error) {
	m.PortHopping = strings.TrimSpace(m.PortHopping)
	if m.PortHopping != "" {
		parts := strings.Split(m.PortHopping, ",")
		if len(parts) > 16 {
			return m, errors.New("跳跃端口最多支持 16 段")
		}
		for _, part := range parts {
			lo, hi, span := strings.Cut(part, "-")
			if !span {
				hi = lo
			}
			a, errLo := strconv.ParseUint(lo, 10, 16)
			b, errHi := strconv.ParseUint(hi, 10, 16)
			if errLo != nil || errHi != nil || a == 0 || a > b {
				return m, errors.New("跳跃端口须为 1 到 65535 之间的单个端口或升序范围")
			}
		}
	}
	if m.HopInterval != 0 && (m.HopInterval < 5 || m.HopInterval > 3600) {
		return m, errors.New("跳跃间隔须为 0 或 5 到 3600 秒")
	}
	m.SNI = strings.TrimSpace(m.SNI)
	if m.SNI != "" {
		host, err := ValidateHost(m.SNI)
		if err != nil {
			return m, err
		}
		m.SNI = host
	}
	m.PinSHA256 = strings.TrimSpace(m.PinSHA256)
	if m.PinSHA256 != "" {
		pin := strings.ReplaceAll(m.PinSHA256, ":", "")
		b, err := hex.DecodeString(pin)
		if err != nil || len(b) != 32 {
			return m, errors.New("证书指纹须为 64 位十六进制数")
		}
		m.PinSHA256 = hex.EncodeToString(b)
	}
	m.SPKISHA256 = strings.TrimSpace(m.SPKISHA256)
	if m.SPKISHA256 != "" {
		b, err := base64.StdEncoding.DecodeString(m.SPKISHA256)
		if err != nil || len(b) != 32 {
			return m, errors.New("公钥指纹须为 32 字节的标准 Base64 编码")
		}
		m.SPKISHA256 = base64.StdEncoding.EncodeToString(b)
	}
	if m.UpMbps < 0 || m.UpMbps > 100000 || m.DownMbps < 0 || m.DownMbps > 100000 {
		return m, errors.New("上下行带宽须在 0 到 100000 Mbps 之间")
	}
	return m, nil
}

type ExtractOptions struct {
	InboundMeta                 map[string]InboundExportMeta
	Host, NodeName, Fingerprint string
	Strict                      bool
}

type SkipWarning struct {
	Node    string `json:"node,omitempty"`
	Inbound string `json:"inbound,omitempty"`
	Client  string `json:"client,omitempty"`
	Target  string `json:"target,omitempty"`
	Reason  string `json:"reason"`
}

// NodeEntry contains client credentials. Use ListExportable for public metadata.
type NodeEntry struct {
	PortHopping                             string
	HopInterval                             int
	Insecure                                bool
	PinSHA256, SPKISHA256, Obfs             string
	ObfsPassword                            string `json:"-"`
	UpMbps, DownMbps                        int
	Name, NodeName, InboundTag, ClientLabel string
	Protocol, Host                          string
	Port                                    int
	UUID                                    string `json:"-"`
	AlterID                                 int
	Flow                                    string
	Password                                string `json:"-"`
	Method                                  string
	Network, WSPath, WSHost, GRPCService    string
	GRPCMulti                               bool
	XHTTPPath, XHTTPHost, XHTTPMode         string
	XHTTPExtra                              json.RawMessage `json:"-"`
	Security, SNI                           string
	ALPN                                    []string
	Fingerprint, PublicKey, ShortID         string
	MLDSA65                                 bool
	mldsaVerify                             string
}

type ExportableClient struct {
	InboundIndex int    `json:"inbound_index"`
	InboundTag   string `json:"inbound_tag"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	Network      string `json:"network"`
	Security     string `json:"security"`
	ClientIndex  int    `json:"client_index"`
	Email        string `json:"email"`
}

type client struct {
	account
	Email, Auth string
	AlterID     int
}

type inbound struct {
	Tag, Protocol string
	Port          json.RawMessage
	Settings      struct {
		Version                      int
		Clients, Users               []json.RawMessage
		Method, Password, Decryption string
	}
	StreamSettings struct {
		stream
		Method           string
		HysteriaSettings struct{ Auth string }
		FinalMask        struct {
			UDP []struct {
				Type     string
				Settings struct{ Password string }
			}
		}
	}
}

// Check the same transport constraints at both public API boundaries.
func (e NodeEntry) validTransport() bool {
	if e.Protocol == "hysteria2" {
		return e.Network == "hysteria" && e.Security == "tls"
	}
	switch e.Network {
	case "tcp", "ws", "grpc", "xhttp":
	default:
		return false
	}
	switch e.Protocol {
	case "vless":
		return e.Security == "tls" || e.Security == "reality"
	case "vmess":
		return e.Network != "xhttp" && (e.Security == "tls" || e.Security == "none")
	case "trojan":
		return e.Security == "tls"
	case "shadowsocks":
		return e.Network == "tcp" && e.Security == "none"
	}
	return false
}

func (x inbound) base(opts ExtractOptions) (NodeEntry, error) {
	st := x.StreamSettings
	port, err := strconv.Atoi(strings.Trim(string(x.Port), `"`))
	if err != nil || port < 1 || port > 65535 {
		return NodeEntry{}, errors.New("入站需要单个有效端口")
	}
	e := NodeEntry{NodeName: opts.NodeName, InboundTag: x.Tag, Protocol: x.Protocol, Port: port, Host: opts.Host, Network: strings.ToLower(st.Network), Security: st.Security}
	e.Name = e.InboundTag
	if e.Name == "" {
		e.Name = fmt.Sprintf("%s-%d", x.Protocol, port)
	}
	if opts.NodeName != "" {
		e.Name = opts.NodeName + " · " + e.Name
	}
	if x.Protocol == "hysteria" {
		e.Protocol = "hysteria2"
		if st.Method == "hysteria" {
			e.Network = "hysteria"
		}
		if x.Settings.Version != 2 || !e.validTransport() {
			return e, incompatible
		}
		if masks := st.FinalMask.UDP; len(masks) > 0 {
			if len(masks) != 1 || masks[0].Type != "salamander" || masks[0].Settings.Password == "" {
				return e, incompatible
			}
			e.Obfs, e.ObfsPassword = masks[0].Type, masks[0].Settings.Password
		}
		meta, err := ValidateInboundExportMeta(opts.InboundMeta[x.Tag])
		if err != nil {
			return e, err
		}
		e.PortHopping, e.HopInterval = meta.PortHopping, meta.HopInterval
		e.Insecure, e.PinSHA256, e.SPKISHA256 = meta.Insecure, meta.PinSHA256, meta.SPKISHA256
		e.UpMbps, e.DownMbps = meta.UpMbps, meta.DownMbps
		e.SNI, e.ALPN = st.TLSSettings.ServerName, st.TLSSettings.ALPN
		if meta.SNI != "" {
			e.SNI = meta.SNI
		}
		if e.SNI == "" {
			e.SNI = e.Host
		}
		if len(e.ALPN) == 0 {
			e.ALPN = []string{"h3"}
		}
		return e, nil
	}
	switch e.Network {
	case "", "raw", "tcp":
		e.Network = "tcp"
		for _, t := range []string{st.RawSettings.Header.Type, st.TCPSettings.Header.Type} {
			if t != "" && t != "none" {
				return e, incompatible
			}
		}
	case "ws":
		e.WSPath, e.WSHost = st.WSSettings.Path, st.WSSettings.Host
		for k, v := range st.WSSettings.Headers {
			if !strings.EqualFold(k, "host") || e.WSHost != "" && e.WSHost != v {
				return e, incompatible
			}
			e.WSHost = v
		}
	case "grpc":
		e.GRPCService, e.GRPCMulti = st.GRPCSettings.ServiceName, st.GRPCSettings.MultiMode
	case "xhttp":
		h := st.XHTTPSettings
		e.XHTTPPath, e.XHTTPHost, e.XHTTPMode = h.Path, h.Host, h.Mode
		if len(h.Extra) > 0 && string(h.Extra) != "null" {
			if !safeExtra(h.Extra) {
				return e, incompatible
			}
			e.XHTTPExtra = h.Extra
		}
	default:
		return e, incompatible
	}
	if e.Security == "" {
		e.Security = "none"
	}
	if !e.validTransport() || (x.Protocol == "vless" && x.Settings.Decryption != "" && x.Settings.Decryption != "none") {
		return e, incompatible
	}
	if e.Security != "none" {
		e.Fingerprint = opts.Fingerprint
	}
	switch e.Security {
	case "tls":
		e.SNI, e.ALPN = st.TLSSettings.ServerName, st.TLSSettings.ALPN
		if e.SNI == "" {
			e.SNI = e.Host
		}
	case "reality":
		r := st.RealitySettings
		if len(r.ServerNames) == 0 || strings.TrimSpace(r.ServerNames[0]) == "" || len(r.ShortIDs) == 0 {
			return e, incompatible
		}
		e.SNI, e.ShortID = r.ServerNames[0], r.ShortIDs[0]
		b, err := base64.RawURLEncoding.DecodeString(r.PrivateKey)
		if err != nil {
			return e, incompatible
		}
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			return e, incompatible
		}
		e.PublicKey = base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
		if r.Mldsa65Seed != "" {
			seed, err := base64.RawURLEncoding.DecodeString(r.Mldsa65Seed)
			if err != nil {
				return e, incompatible
			}
			key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
			if err != nil {
				return e, incompatible
			}
			e.MLDSA65 = true
			e.mldsaVerify = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
		}
	}
	return e, nil
}

// XHTTP extra can contain nested stream settings. Fail closed for server
// credentials instead of passing them through to the client unchanged.
func safeExtra(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	for {
		v, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if s, ok := v.(string); ok {
			switch strings.ToLower(s) {
			case "privatekey", "mldsa65seed", "certificates", "keyfile", "password", "clients", "accounts":
				return false
			}
		}
	}
}

func (x inbound) credential(a client) string {
	if x.Protocol == "vless" || x.Protocol == "vmess" {
		return a.ID
	}
	if x.Protocol == "hysteria" {
		return a.Auth
	}
	return a.Password
}

func (x inbound) entry(e NodeEntry, a client) (NodeEntry, error) {
	e.ClientLabel = cleanName(a.Email)
	if e.ClientLabel == x.credential(a) || e.ClientLabel == e.ObfsPassword || e.ClientLabel == x.Settings.Password || uuid.Validate(e.ClientLabel) == nil {
		e.ClientLabel = ""
	}
	switch e.Protocol {
	case "vless", "vmess":
		id, err := uuid.Parse(a.ID)
		if err != nil {
			return e, incompatible
		}
		e.UUID = id.String()
		if e.Protocol == "vless" {
			e.Flow = a.Flow
		} else {
			if a.AlterID < 0 || a.AlterID > 65535 {
				return e, incompatible
			}
			e.AlterID = a.AlterID
		}
	case "trojan", "hysteria2":
		e.Password = x.credential(a)
		if e.Password == "" {
			return e, incompatible
		}
	case "shadowsocks":
		e.Method, e.Password = a.Method, a.Password
		if e.Method == "" {
			e.Method = x.Settings.Method
		}
		if e.Method == "" || strings.EqualFold(e.Method, "none") || e.Password == "" {
			return e, incompatible
		}
		if len(x.Settings.Clients) > 0 && x.Settings.Password != "" {
			if !strings.HasPrefix(e.Method, "2022-") || x.Settings.Method != "" && x.Settings.Method != e.Method {
				return e, incompatible
			}
			e.Password = x.Settings.Password + ":" + a.Password
		}
	}
	return e, nil
}

type source struct {
	inbound
	baseEntry NodeEntry
	clients   []client
	err       error
}

// resolve refuses ambiguous labels. A stale or missing selector must never
// silently select a different account or fall back to exporting everything.
func resolve(index *int, n int, match func(int) bool) int {
	if match == nil {
		if index != nil && *index >= 0 && *index < n {
			return *index
		}
		return -1
	}
	found := -1
	for i := range n {
		if match(i) {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	return found
}

func ExtractNodes(raw json.RawMessage, opts ExtractOptions, picks []Selector) ([]NodeEntry, []SkipWarning, error) {
	return extract(raw, opts, picks, nil)
}

func ListExportable(raw json.RawMessage) ([]ExportableClient, error) {
	items := []ExportableClient{}
	_, _, err := extract(raw, ExtractOptions{Host: "localhost"}, nil, func(i, j int, protocol string, e NodeEntry) {
		items = append(items, ExportableClient{i, e.InboundTag, protocol, e.Port, e.Network, e.Security, j, e.ClientLabel})
	})
	return items, err
}

func extract(raw json.RawMessage, opts ExtractOptions, picks []Selector, visit func(int, int, string, NodeEntry)) ([]NodeEntry, []SkipWarning, error) {
	host, err := ValidateHost(opts.Host)
	if err != nil {
		return nil, nil, err
	}
	opts.Host = host
	switch opts.Fingerprint {
	case "":
		opts.Fingerprint = "chrome"
	case "chrome", "safari", "firefox", "edge", "ios", "android", "random", "randomized", "qq", "360":
	default:
		return nil, nil, errors.New("无效的客户端指纹")
	}
	var cfg struct{ Inbounds []json.RawMessage }
	if json.Unmarshal(raw, &cfg) != nil || cfg.Inbounds == nil {
		return nil, nil, incompatible
	}
	sources := make([]source, len(cfg.Inbounds))
	for i, b := range cfg.Inbounds {
		s := &sources[i]
		if json.Unmarshal(b, &s.inbound) != nil {
			s.err = incompatible
			continue
		}
		s.Protocol = strings.ToLower(s.Protocol)
		s.baseEntry, s.err = s.base(opts)
		if s.Protocol == "hysteria" && len(s.Settings.Clients) == 0 {
			s.Settings.Clients = s.Settings.Users
			if auth := s.StreamSettings.HysteriaSettings.Auth; len(s.Settings.Clients) == 0 && auth != "" {
				s.clients = []client{{Auth: auth}}
				continue
			}
		}
		s.clients = make([]client, len(s.Settings.Clients))
		for j, c := range s.Settings.Clients {
			if json.Unmarshal(c, &s.clients[j]) != nil {
				s.clients[j] = client{}
			}
		}
		if s.Protocol == "shadowsocks" && len(s.clients) == 0 {
			s.clients = []client{{account: account{Password: s.Settings.Password, Method: s.Settings.Method}}}
		}
	}
	var warnings []SkipWarning
	var nodes []NodeEntry
	seen := map[Selection]bool{}
	names := nameSet{}
	add := func(i, j int) error {
		w := SkipWarning{Node: opts.NodeName}
		err := incompatible
		if i >= 0 {
			s := sources[i]
			w.Inbound = s.Tag
			if w.Inbound == "" {
				w.Inbound = fmt.Sprintf("#%d", i)
			}
			if j >= 0 {
				key := Selection{i, j}
				if seen[key] {
					return nil
				}
				seen[key] = true
				w.Client = fmt.Sprintf("#%d", j)
			}
			if s.err != nil {
				err = s.err
			} else if j >= 0 {
				e, entryErr := s.entry(s.baseEntry, s.clients[j])
				if entryErr == nil {
					if visit != nil {
						visit(i, j, s.Protocol, e)
					} else {
						e.Name = names.unique(e, "")
						nodes = append(nodes, e)
					}
					return nil
				}
				err = entryErr
			}
		}
		if opts.Strict {
			return err
		}
		w.Reason = err.Error()
		warnings = append(warnings, w)
		return nil
	}
	if len(picks) == 0 {
		for i, s := range sources {
			if s.err != nil || len(s.clients) == 0 {
				if err := add(i, -1); err != nil {
					return nil, nil, err
				}
				continue
			}
			for j := range s.clients {
				if err := add(i, j); err != nil {
					return nil, nil, err
				}
			}
		}
	} else {
		for _, p := range picks {
			var byTag, byClient func(int) bool
			if p.InboundTag != "" {
				byTag = func(i int) bool { return sources[i].Tag == p.InboundTag }
			}
			i := resolve(p.Inbound, len(sources), byTag)
			j := -1
			if i >= 0 {
				s := sources[i]
				if p.ClientID != "" {
					byClient = func(j int) bool { return s.credential(s.clients[j]) == p.ClientID }
				} else if p.ClientEmail != "" {
					byClient = func(j int) bool { return s.clients[j].Email == p.ClientEmail }
				}
				j = resolve(p.Client, len(s.clients), byClient)
			}
			if err := add(i, j); err != nil {
				return nil, nil, err
			}
		}
	}
	return nodes, warnings, nil
}
