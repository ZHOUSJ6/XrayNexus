package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
	"xraynexus/internal/hoststats"
)

// Resource samples are independent of the flow queue. After a central outage
// cumulative kernel counters can still be compared, with an imprecise window.
func (a *Agent) metrics(ctx context.Context) {
	device := os.Getenv("NEXUS_INTERFACE")
	if device == "off" {
		return
	}
	// Voluntary probes run in their own goroutine and stop with this context;
	// their latest round is attached to samples without blocking reporting.
	probes := startProbes(ctx)
	defer probes.wait()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	warned := false
	var cachedHistory hoststats.ExternalHistory
	var lastHistory time.Time
	for ctx.Err() == nil {
		current, err := hoststats.Read(device)
		if err == nil {
			// Pin the first default route, even if routing later changes.
			device = current.Device
			if lastHistory.IsZero() || time.Since(lastHistory) >= 5*time.Minute {
				if h, hErr := hoststats.ReadVnstat(ctx, device); hErr == nil {
					cachedHistory = h
				}
				lastHistory = time.Now()
			}
			current.History = cachedHistory
			if latest := probes.snapshot(); latest != nil {
				copy(current.Probes[:], latest)
			}
			err = a.sendSystem(ctx, current)
		}
		if err != nil && !warned && ctx.Err() == nil {
			log.Print("system sample unavailable, check NEXUS_INTERFACE and central connectivity")
		}
		warned = err != nil
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (a *Agent) sendSystem(ctx context.Context, s hoststats.Sample) error {
	payload, err := json.Marshal(s)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(a.endpoint, "/batches")+"/system", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if ip := hoststats.PublicIP(s.Device); ip != "" {
		req.Header.Set(hoststats.PublicIPHeader, ip)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	res, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		return errors.New("system report rejected")
	}
	return nil
}
