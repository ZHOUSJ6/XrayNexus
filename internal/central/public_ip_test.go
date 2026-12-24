package central

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xraynexus/internal/hoststats"
)

func TestRequestPublicIP(t *testing.T) {
	const direct = "192.0.2.1"
	const proxy = "203.0.113.2"
	const hint = "198.51.100.3"
	for _, tc := range []struct{ peer, header, xff, real, want string }{
		{direct + ":443", hint, proxy, proxy, hint},
		{direct, "10.0.0.2", proxy, proxy, direct},
		{"[::ffff:192.0.2.1]:80", "", "", "", direct},
		{"[2001:db8::1]:80", "", proxy, "", "2001:db8::1"},
		{"10.0.0.2:443", "", hint + ", " + proxy + ", 172.16.0.1", hint, proxy},
		{"[::1]:9000", "", hint + ", " + proxy, "", proxy},
		{"127.0.0.1:80", "", "bad, 10.0.0.2", proxy, proxy},
		{"192.168.0.1", "", "", "", ""},
		{"::1", "invalid", "", "127.0.0.1", ""},
		{"100.64.0.1", "", proxy, hint, ""},
		{"bogus:80", "", proxy, hint, ""},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set(hoststats.PublicIPHeader, tc.header)
		r.Header.Set("X-Forwarded-For", tc.xff)
		r.Header.Set("X-Real-IP", tc.real)
		if got := requestPublicIP(r); got != tc.want {
			t.Errorf("%+v returned %q", tc, got)
		}
	}
}

func publicIPSample() hoststats.Sample {
	return hoststats.Sample{At: time.Now().UnixMilli(), Boot: strings.Repeat("a", 32), Device: "eth0", Index: 1, CPUTotal: 1, MemoryTotal: 1, DiskTotal: 1}
}
