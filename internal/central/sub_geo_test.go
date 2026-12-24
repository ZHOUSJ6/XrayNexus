package central

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"xraynexus/internal/classify"
	"xraynexus/internal/share"
)

func subscriptionGeoFixture(t *testing.T) *classify.Set {
	t.Helper()
	set, err := classify.Compile(nil, nil, []byte(`cidr,country,region,isp,asn
8.8.8.0/24,US,,,
2001:4860::/32,us,,,
1.1.1.0/24,AU,,,
10.0.0.0/8,IN,,,
198.18.0.0/15,IN,,,
100.64.0.0/10,IN,,,
`))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

type testSubscriptionDNS struct{ calls atomic.Int32 }

func (d *testSubscriptionDNS) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	d.calls.Add(1)
	if _, ok := ctx.Deadline(); !ok || network != "ip" {
		return nil, errors.New("missing DNS deadline or dual-stack lookup")
	}
	us := netip.MustParseAddr("8.8.8.8")
	switch host {
	case "edge.example":
		return []netip.Addr{us, netip.MustParseAddr("2001:4860::1")}, nil
	case "mixed.example":
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), us}, nil
	case "unknown.example":
		return []netip.Addr{us, netip.MustParseAddr("9.9.9.9")}, nil
	case "fake.example":
		return []netip.Addr{netip.MustParseAddr("198.18.1.1")}, nil
	}
	return nil, errors.New("DNS lookup failed")
}

func TestSubscriptionCountries(t *testing.T) {
	set := subscriptionGeoFixture(t)
	dns := new(testSubscriptionDNS)
	want := map[string]string{
		"edge.example": "US", "mixed.example": "", "unknown.example": "", "fake.example": "", "error.example": "",
		"::ffff:8.8.8.8": "US", "2001:4860::1": "US", "1.1.1.1": "AU", "9.9.9.9": "",
		"10.0.0.1": "", "100.64.0.1": "", "198.19.1.1": "",
	}
	entries := []share.NodeEntry{{Host: "edge.example"}}
	for host := range want {
		entries = append(entries, share.NodeEntry{Host: host})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	subscriptionCountries(ctx, set, entries, dns)
	subscriptionCountries(t.Context(), nil, entries, dns)
	if dns.calls.Load() != 0 {
		t.Fatal("DNS used with no database or cancelled request")
	}
	got := subscriptionCountries(t.Context(), set, entries, dns)
	if dns.calls.Load() != 5 {
		t.Fatal("expected one lookup per domain", dns.calls.Load())
	}
	for host, country := range want {
		if got[host] != country {
			t.Errorf("%s: got %q want %q", host, got[host], country)
		}
	}
}

func TestSubscriptionGeoIPRendering(t *testing.T) {
	rules := new(Rules)
	sub := dynamicSub{Options: subOptions{Emoji: true}}
	const name = "edge · vless-in"
	entries := []share.NodeEntry{{Name: name, Protocol: "vless", Security: "tls", Host: "8.8.8.8", Port: 443, UUID: "b325c5df-96ea-4328-a8ea-0954033f4c14"}}
	check := func(opts share.RenderOptions, want string) share.RenderResult {
		t.Helper()
		got, err := rules.renderSub(t.Context(), sub, entries, opts)
		if err != nil || len(got.Names) != 1 || got.Names[0] != want {
			t.Fatalf("%s: %v, %q", opts.Target, err, got.Names)
		}
		return got
	}
	check(share.RenderOptions{Target: "clash"}, name)
	rules.current.Store(subscriptionGeoFixture(t))
	const flagged = "🇺🇸 " + name
	for _, target := range []string{"clash", "links", "base64", "xray", "singbox"} {
		check(share.RenderOptions{Target: target, MetadataOnly: true}, flagged)
		res := check(share.RenderOptions{Target: target}, flagged)
		if target == "clash" && !strings.Contains(res.Body, flagged) {
			t.Fatal("missing flag in Clash profile")
		}
	}
	check(share.RenderOptions{Target: "xray", XrayNode: flagged}, flagged)
	sub.Options.Emoji = false
	check(share.RenderOptions{Target: "clash"}, name)
}
