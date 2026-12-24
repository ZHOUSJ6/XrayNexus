package hoststats

import (
	"net/netip"
	"testing"
)

func TestParsePublicIP(t *testing.T) {
	for _, raw := range []string{"", "host.test", "203.0.113.2:443", "[203.0.113.1]", "[2001:db8::1]:80", "2001:db8::1%eth0", "::ffff:10.1.2.3", "0.1.2.3", "100.127.255.255", "192.0.0.9", "198.19.255.255", "240.1.1.1", "127.0.0.1", "169.254.2.2", "172.16.0.1", "192.168.0.1", "224.0.0.1", "::", "::1", "fc00::1", "fe80::1", "ff01::1", "100::1", "64:ff9b::1", "64:ff9b:1::1", "2001::1", "2001:2::1", "2001:1f::1", "2001:20::1"} {
		if got := ParsePublicIP(raw); got != "" {
			t.Errorf("%q returned %s", raw, got)
		}
	}
	for raw, want := range map[string]string{" 192.0.2.1 ": "192.0.2.1", "::ffff:198.51.100.2": "198.51.100.2", "203.0.113.3": "203.0.113.3", " [2001:0DB8::1] ": "2001:db8::1", "100.128.0.1": "100.128.0.1"} {
		if got := ParsePublicIP(raw); got != want {
			t.Errorf("%q returned %q, want %q", raw, got, want)
		}
	}
}

func TestPickPublicIP(t *testing.T) {
	a := netip.MustParseAddr
	v4, other4, v6, other6 := a("203.0.113.1"), a("192.0.2.2"), a("2001:db8::1"), a("2001:db8::2")
	for _, tc := range []struct {
		groups [][]netip.Addr
		want   string
	}{
		{nil, ""},
		{[][]netip.Addr{{{}, a("10.0.0.1")}, {a("fe80::1")}}, ""},
		{[][]netip.Addr{{v6, v4, other4}, {other4}}, v4.String()},
		{[][]netip.Addr{{v6}, {other6, other4}, {v4}}, other4.String()},
		{[][]netip.Addr{{v6}, {other6}}, v6.String()},
		{[][]netip.Addr{nil, {other6, v6}}, other6.String()},
		{[][]netip.Addr{{v6}, {a("::ffff:192.0.2.2")}}, other4.String()},
	} {
		if got := pickPublicIP(tc.groups); got != tc.want {
			t.Errorf("%v returned %q, want %q", tc.groups, got, tc.want)
		}
	}
}
