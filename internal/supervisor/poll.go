package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"xraynexus/internal/hoststats"
	"xraynexus/internal/xconfig"
)

func (r Report) Valid() bool {
	if r.State != "running" && r.State != "recovering" && r.State != "stopped" {
		return false
	}
	if r.ID < 0 || r.Uptime < 0 || len(r.Version) > 40 || strings.Trim(r.Version, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") != "" {
		return false
	}
	if r.Fingerprint != "" && (len(r.Fingerprint) != 64 || strings.Trim(r.Fingerprint, "0123456789abcdef") != "") {
		return false
	}
	if len(r.Clients) > maxClientBindings {
		return false
	}
	for _, c := range r.Clients {
		if c.ClientIndex < 0 || len(c.UserID) != 32 || strings.Trim(c.UserID, "0123456789abcdef") != "" {
			return false
		}
		if c.InboundTag == "" || len(c.InboundTag) > 128 || strings.IndexFunc(c.InboundTag, unicode.IsControl) >= 0 {
			return false
		}
		if c.Protocol == "" || len(c.Protocol) > 32 || strings.Trim(c.Protocol, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
		if len(c.Label) > 128 || strings.IndexFunc(c.Label, unicode.IsControl) >= 0 {
			return false
		}
	}
	if r.ID == 0 {
		return r.Result == ""
	}
	switch r.Result {
	case "confirmed", "interrupted", "invalid", "expired", "start_failed", "rolled_back", "rollback_failed":
		return true
	}
	return false
}

func (m *Manager) Run(ctx context.Context, origin, token string) error {
	if len(token) != 46 || !strings.HasPrefix(token, "nc_") {
		return errors.New("invalid control token")
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid central origin")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return errors.New("control requires HTTPS outside loopback")
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	warned := false
	for ctx.Err() == nil {
		m.Maintain()
		job, err := m.exchange(ctx, client, strings.TrimSuffix(origin, "/")+"/api/v2/control", token)
		if err != nil {
			if !warned && ctx.Err() == nil {
				log.Print("central management offline, preserving local state")
			}
			warned = true
		} else {
			warned = false
			if job != nil && job.Policy != nil {
				raw, e := json.Marshal(job.Policy)
				old, _ := os.ReadFile(filepath.Join(m.settings.Directory, "access.json"))
				if e == nil && !bytes.Equal(raw, old) {
					if err = persist(m.db.dir, "access.json", raw, 0600); err != nil {
						log.Print("failed to update access policy")
					}
				}
			}
			if job != nil && job.ID > m.saved.Last && job.Deadline >= time.Now().Unix() {
				if err = m.Execute(*job); err != nil {
					log.Print("unable to commit supervised change, check state storage")
				} else {
					log.Printf("supervised change %d: %s", job.ID, m.saved.Outcome)
					continue
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
	}
	return nil
}

func (m *Manager) exchange(ctx context.Context, c *http.Client, endpoint, token string) (*Job, error) {
	report := m.Report()
	cached := report.Fingerprint != "" && report.Fingerprint == m.sentDirectory && time.Now().Before(m.refreshDirectory)
	if cached {
		report.Clients = nil
	}
	body, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if ip := m.publicIP.Get(""); ip != "" {
		req.Header.Set(hoststats.PublicIPHeader, ip)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if cached {
		req.Header.Set("X-Nexus-Directory", "cached")
	}
	// Only advertise a policy already persisted locally, not the last one seen.
	if raw, err := os.ReadFile(filepath.Join(m.settings.Directory, "access.json")); err == nil && len(raw) <= 2<<20 {
		sum := sha256.Sum256(raw)
		req.Header.Set("X-Nexus-Policy", hex.EncodeToString(sum[:16]))
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if (res.StatusCode == 200 || res.StatusCode == 204) && res.Header.Get("X-Nexus-Directory") == "stored" {
		if !cached {
			m.sentDirectory = report.Fingerprint
			m.refreshDirectory = time.Now().Add(5 * time.Minute)
		}
	} else {
		m.sentDirectory = ""
	}
	if res.StatusCode == 204 {
		return nil, nil
	}
	if res.StatusCode != 200 {
		return nil, errors.New("control rejected")
	}
	var job Job
	dec := json.NewDecoder(io.LimitReader(res.Body, 6*xconfig.MaxBytes+4096))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&job); err != nil {
		return nil, err
	}
	return &job, nil
}
