package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"xraynexus/internal/hoststats"
)

// Voluntary outbound availability checks (F13/F15). Nothing probes unless the
// operator points NEXUS_PROBES_FILE at a JSON array such as
// [{"tag":"test-exit","proxy":"127.0.0.1:1080","url":"https://example.invalid/health"}].
// Targets come only from this node-local file: the management side and report
// data can never specify one. Xray routing is untouched; the operator is
// expected to configure a dedicated inbound and route to the chosen exit in
// advance, so a result only validates that configured path, not all business
// traffic. The proxy must be a numeric loopback SOCKS5 entry, the URL plain
// HTTPS without credentials, query or fragment, redirects are not followed,
// the system proxy is never consulted, and results never carry the URL,
// credentials or any response body.
const (
	probeFileEnv  = "NEXUS_PROBES_FILE"
	probeFileSize = 64 * 1024
	probeTimeout  = 4 * time.Second
	probeInterval = 30 * time.Second
)

type probeEntry struct {
	Tag   string `json:"tag"`
	Proxy string `json:"proxy"`
	URL   string `json:"url"`
}

type probeTarget struct {
	tag, target string
	client      *http.Client
}

func probeProxy(raw string) (*url.URL, error) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("proxy host must be a numeric loopback address")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, errors.New("proxy port invalid")
	}
	return &url.URL{Scheme: "socks5", Host: net.JoinHostPort(ip.String(), port)}, nil
}

func probeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("target must be HTTPS without credentials, query or fragment")
	}
	return u.String(), nil
}

// loadProbes reads and validates the whole file; on any violation probing
// stays off entirely (fail closed). Nothing is logged beyond the reason.
func loadProbes() []probeTarget {
	path := os.Getenv(probeFileEnv)
	if path == "" {
		return nil
	}
	disable := func(reason string) []probeTarget {
		log.Print("outbound probes disabled: " + reason)
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return disable("cannot open NEXUS_PROBES_FILE")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, probeFileSize+1))
	if err != nil {
		return disable("cannot read NEXUS_PROBES_FILE")
	}
	if len(data) > probeFileSize {
		return disable("NEXUS_PROBES_FILE exceeds 64 KiB")
	}
	var entries []probeEntry
	if json.Unmarshal(data, &entries) != nil {
		return disable("NEXUS_PROBES_FILE is not a JSON array of entries")
	}
	if len(entries) == 0 || len(entries) > hoststats.ProbeLimit {
		return disable("NEXUS_PROBES_FILE must hold 1 to 8 entries")
	}
	seen := map[string]bool{}
	targets := make([]probeTarget, 0, len(entries))
	for _, e := range entries {
		if !hoststats.ValidTag(e.Tag) || seen[e.Tag] {
			return disable("probe tag must be unique and use short safe characters")
		}
		seen[e.Tag] = true
		proxy, err := probeProxy(e.Proxy)
		if err != nil {
			return disable("probe proxy must be a numeric loopback SOCKS5 address")
		}
		target, err := probeURL(e.URL)
		if err != nil {
			return disable("probe URL must be plain HTTPS without credentials, query or fragment")
		}
		// The fixed proxy URL is the only proxy ever consulted; per-request
		// contexts bound dial, TLS and headers to one 4 second window.
		transport := &http.Transport{
			Proxy:                 http.ProxyURL(proxy),
			DialContext:           (&net.Dialer{Timeout: probeTimeout}).DialContext,
			TLSHandshakeTimeout:   probeTimeout,
			ResponseHeaderTimeout: probeTimeout,
			DisableKeepAlives:     true,
		}
		targets = append(targets, probeTarget{tag: e.Tag, target: target, client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}})
	}
	return targets
}

type probeRunner struct {
	targets []probeTarget
	latest  atomic.Pointer[[]hoststats.Probe]
	done    chan struct{}
}

// startProbes runs its own goroutine so host reporting is never blocked; it
// stops with the Agent context and wait() joins it.
func startProbes(ctx context.Context) *probeRunner {
	r := &probeRunner{targets: loadProbes(), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		if len(r.targets) == 0 {
			return
		}
		ticker := time.NewTicker(probeInterval)
		defer ticker.Stop()
		r.round(ctx)
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.round(ctx)
			}
		}
	}()
	return r
}

func (r *probeRunner) wait() { <-r.done }

func (r *probeRunner) snapshot() []hoststats.Probe {
	if p := r.latest.Load(); p != nil {
		return *p
	}
	return nil
}

func (r *probeRunner) round(ctx context.Context) {
	results := make([]hoststats.Probe, len(r.targets))
	var wg sync.WaitGroup
	for i, t := range r.targets {
		wg.Add(1)
		go func(i int, t probeTarget) {
			defer wg.Done()
			results[i] = t.run(ctx)
		}(i, t)
	}
	wg.Wait()
	r.latest.Store(&results)
}

func (t probeTarget) run(parent context.Context) hoststats.Probe {
	result := hoststats.Probe{Tag: t.tag}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, t.target, nil)
	if err != nil {
		result.At = time.Now().UnixMilli()
		return result
	}
	start := time.Now()
	res, err := t.client.Do(req)
	result.At = time.Now().UnixMilli()
	result.LatencyMs = time.Since(start).Milliseconds()
	if err == nil {
		res.Body.Close()
		result.OK = res.StatusCode >= 200 && res.StatusCode < 300
	}
	return result
}
