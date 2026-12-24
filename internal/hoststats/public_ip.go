package hoststats

import (
	"net"
	"net/netip"
	"strings"
	"time"
)

const PublicIPHeader = "X-Nexus-Public-IP"

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:10::/28"), netip.MustParsePrefix("2001:20::/28"),
}

// IsPublicIP screens node address hints. It does not establish reachability.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func ParsePublicIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") && strings.Contains(raw, ":") {
		raw = raw[1 : len(raw)-1]
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !IsPublicIP(addr) {
		return ""
	}
	return addr.Unmap().String()
}

func pickPublicIP(groups [][]netip.Addr) string {
	var v6 netip.Addr
	for _, group := range groups {
		for _, addr := range group {
			if !IsPublicIP(addr) {
				continue
			}
			addr = addr.Unmap()
			if addr.Is4() {
				return addr.String()
			}
			if !v6.IsValid() {
				v6 = addr
			}
		}
	}
	if v6.IsValid() {
		return v6.String()
	}
	return ""
}

// PublicIP inspects local interfaces only. Prefer device within each family.
func PublicIP(device string) string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	if validDevice(device) {
		for i, iface := range interfaces {
			if iface.Name == device {
				copy(interfaces[1:i+1], interfaces[:i])
				interfaces[0] = iface
				break
			}
		}
	}
	var groups [][]netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var group []netip.Addr
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ip.IP); ok {
					group = append(group, addr)
				}
			}
		}
		groups = append(groups, group)
	}
	return pickPublicIP(groups)
}

// PublicIPCache is owned by one serial reporting loop. Cache misses too.
type PublicIPCache struct {
	ip      string
	refresh time.Time
}

func (c *PublicIPCache) Get(device string) string {
	if now := time.Now(); !now.Before(c.refresh) {
		c.ip = PublicIP(device)
		c.refresh = now.Add(time.Minute)
	}
	return c.ip
}
