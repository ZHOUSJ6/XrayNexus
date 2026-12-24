package central

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"xraynexus/internal/classify"
	"xraynexus/internal/share"
)

type subscriptionResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// Resolve each exported host once per subscription, with a shared DNS budget.
// Only DNS is needed for domains. Never connect to a node or replace its host.
func subscriptionCountries(ctx context.Context, set *classify.Set, entries []share.NodeEntry, resolver subscriptionResolver) map[string]string {
	if set == nil || !set.HasLocations() || len(entries) == 0 {
		return nil
	}
	countries := make(map[string]string)
	domains := make(chan string, len(entries))
	for _, e := range entries {
		if _, seen := countries[e.Host]; seen || e.Host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(e.Host); err == nil {
			countries[e.Host] = subscriptionCountry(set, []netip.Addr{addr})
		} else {
			countries[e.Host] = ""
			domains <- e.Host
		}
	}
	close(domains)
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range min(8, len(domains)) {
		wg.Go(func() {
			for host := range domains {
				if ctx.Err() != nil {
					return
				}
				ips, err := resolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					continue
				}
				country := subscriptionCountry(set, ips)
				mu.Lock()
				countries[host] = country
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return countries
}

var fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")

// A multi-address domain has no single flag if the public answers disagree.
func subscriptionCountry(set *classify.Set, ips []netip.Addr) string {
	var country string
	for _, ip := range ips {
		ip = ip.Unmap()
		if !isPublicIP(ip) || fakeIPRange.Contains(ip) {
			continue
		}
		code := strings.ToUpper(set.Locate(ip.String()).Country)
		if len(code) != 2 || country != "" && country != code {
			return ""
		}
		country = code
	}
	return country
}
