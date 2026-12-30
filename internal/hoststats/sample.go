// Package hoststats observes exactly one host interface. These counters are
// intentionally independent from any proxy protocol or user accounting.
package hoststats

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"time"
)

// Probe is the result of one voluntary outbound availability check. It only
// carries the configured tag, outcome, completion time and latency: never the
// URL, credentials or any response body.
type Probe struct {
	Tag       string `json:"tag"`
	OK        bool   `json:"ok"`
	At        int64  `json:"at_ms"`
	LatencyMs int64  `json:"latency_ms"`
}

// ProbeLimit caps probe entries per sample. A fixed-size array keeps Sample
// comparable, so central replay with old == sample stays idempotent.
const ProbeLimit = 8

// HistoryDayLimit caps daily entries from an external host counter such as
// vnstat (covers two full calendar months while keeping Sample comparable).
const HistoryDayLimit = 62

// Empty reports an unused slot; such entries are ignored everywhere.
func (p Probe) Empty() bool { return p.Tag == "" && !p.OK && p.At == 0 && p.LatencyMs == 0 }

// ValidTag accepts short ASCII tags safe for display and JSON keys.
func ValidTag(tag string) bool {
	return 0 < len(tag) && len(tag) <= 24 && strings.Trim(tag, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == ""
}

// HistoryDay holds one local-calendar day of host NIC bytes reported by an
// external collector such as vnstat.
type HistoryDay struct {
	Date string `json:"date"`
	RX   int64  `json:"rx"`
	TX   int64  `json:"tx"`
}

func (d HistoryDay) Empty() bool { return d.Date == "" && d.RX == 0 && d.TX == 0 }

// ExternalHistory carries optional historical NIC usage read from a host-local
// collector (currently vnstat) to help seed billing baselines after mid-cycle
// installation. Fixed-size Days keeps Sample comparable with ==.
type ExternalHistory struct {
	Source     string                      `json:"source,omitempty"`
	UpdatedAt  int64                       `json:"updated_at_ms,omitempty"`
	MonthBytes int64                       `json:"month_bytes,omitempty"`
	Days       [HistoryDayLimit]HistoryDay `json:"days,omitempty"`
}

func (h ExternalHistory) Empty() bool { return h.Source == "" }

type wireHistory struct {
	Source     string       `json:"source"`
	UpdatedAt  int64        `json:"updated_at_ms,omitempty"`
	MonthBytes int64        `json:"month_bytes,omitempty"`
	Days       []HistoryDay `json:"days,omitempty"`
}

func (h ExternalHistory) MarshalJSON() ([]byte, error) {
	if h.Empty() {
		return []byte("null"), nil
	}
	var days []HistoryDay
	for _, d := range h.Days {
		if !d.Empty() {
			days = append(days, d)
		}
	}
	return json.Marshal(wireHistory{
		Source:     h.Source,
		UpdatedAt:  h.UpdatedAt,
		MonthBytes: h.MonthBytes,
		Days:       days,
	})
}

func (h *ExternalHistory) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*h = ExternalHistory{}
		return nil
	}
	var raw wireHistory
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("invalid history payload")
	}
	if len(raw.Days) > HistoryDayLimit {
		return errors.New("too many history days")
	}
	*h = ExternalHistory{
		Source:     raw.Source,
		UpdatedAt:  raw.UpdatedAt,
		MonthBytes: raw.MonthBytes,
	}
	copy(h.Days[:], raw.Days)
	return nil
}

type Sample struct {
	At              int64             `json:"at_ms"`
	Boot            string            `json:"boot"`
	Device          string            `json:"device"`
	Index           int               `json:"index"`
	RX              int64             `json:"rx"`
	TX              int64             `json:"tx"`
	CPUTotal        int64             `json:"cpu_total"`
	CPUIdle         int64             `json:"cpu_idle"`
	MemoryTotal     int64             `json:"memory_total"`
	MemoryAvailable int64             `json:"memory_available"`
	DiskTotal       int64             `json:"disk_total"`
	DiskAvailable   int64             `json:"disk_available"`
	Load1           float64           `json:"load1"`
	Uptime          int64             `json:"uptime"`
	Probes          [ProbeLimit]Probe `json:"probes"`
	History         ExternalHistory   `json:"history"`
}

// MarshalJSON keeps the historic shape and emits only configured probes and
// optional external history, so nodes without them produce the exact old wire
// payload.
func (s Sample) MarshalJSON() ([]byte, error) {
	type base Sample
	out := struct {
		base
		Probes  []Probe          `json:"probes,omitempty"`
		History *ExternalHistory `json:"history,omitempty"`
	}{base: base(s)}
	for _, p := range s.Probes {
		if !p.Empty() {
			out.Probes = append(out.Probes, p)
		}
	}
	if !s.History.Empty() {
		h := s.History
		out.History = &h
	}
	return json.Marshal(out)
}

type Change struct {
	RX      int64    `json:"rx"`
	TX      int64    `json:"tx"`
	Seconds float64  `json:"seconds"`
	CPU     *float64 `json:"cpu"`
	Gap     string   `json:"gap,omitempty"`
}

func validDevice(name string) bool {
	return len(name) > 0 && len(name) <= 15 && name != "." && name != ".." && !strings.ContainsAny(name, " /\\:\t\n\r\x00")
}

func (s Sample) Validate(now time.Time) error {
	if !validDevice(s.Device) || s.Index < 1 || s.At < 1 || s.At > now.Add(2*time.Minute).UnixMilli() || s.At < now.Add(-5*time.Minute).UnixMilli() ||
		len(s.Boot) != 32 || strings.Trim(s.Boot, "0123456789abcdef") != "" || s.RX < 0 || s.TX < 0 || s.CPUTotal <= 0 || s.CPUIdle < 0 || s.CPUIdle > s.CPUTotal ||
		s.MemoryTotal <= 0 || s.MemoryAvailable < 0 || s.MemoryAvailable > s.MemoryTotal ||
		s.DiskTotal <= 0 || s.DiskAvailable < 0 || s.DiskAvailable > s.DiskTotal || s.Load1 < 0 || math.IsInf(s.Load1, 0) || math.IsNaN(s.Load1) || s.Uptime < 0 {
		return errors.New("invalid host sample")
	}
	for i := range s.Probes {
		p := s.Probes[i]
		if p.Empty() {
			continue
		}
		// Probe results ride on later samples, so judge them against the
		// sample clock instead of the receive time to survive clock steps.
		if !ValidTag(p.Tag) || p.At < s.At-10*time.Minute.Milliseconds() || p.At > s.At+2*time.Minute.Milliseconds() || p.LatencyMs < 0 || p.LatencyMs > 60000 {
			return errors.New("invalid host sample")
		}
		for j := i + 1; j < len(s.Probes); j++ {
			if !s.Probes[j].Empty() && s.Probes[j].Tag == p.Tag {
				return errors.New("invalid host sample")
			}
		}
	}
	if !s.History.Empty() {
		if s.History.Source != "vnstat" || s.History.UpdatedAt < 0 || s.History.UpdatedAt > now.Add(24*time.Hour).UnixMilli() || s.History.MonthBytes < 0 {
			return errors.New("invalid host sample")
		}
		seen := make(map[string]struct{}, HistoryDayLimit)
		for _, d := range s.History.Days {
			if d.Empty() {
				continue
			}
			if _, err := time.Parse(time.DateOnly, d.Date); err != nil || d.RX < 0 || d.TX < 0 {
				return errors.New("invalid host sample")
			}
			if _, dup := seen[d.Date]; dup {
				return errors.New("invalid host sample")
			}
			seen[d.Date] = struct{}{}
		}
	}
	return nil
}

func Diff(a, b Sample) Change {
	if a.At == 0 {
		return Change{Gap: "baseline"}
	}
	if b.At <= a.At {
		return Change{Gap: "out_of_order"}
	}
	if a.Boot != b.Boot || b.Uptime < a.Uptime {
		return Change{Gap: "restart"}
	}
	ch := Change{Seconds: float64(b.At-a.At) / 1000}
	total, idle := b.CPUTotal-a.CPUTotal, b.CPUIdle-a.CPUIdle
	if total > 0 && idle >= 0 && idle <= total {
		usage := 100 * float64(total-idle) / float64(total)
		ch.CPU = &usage
	}
	if a.Device != b.Device || a.Index != b.Index {
		ch.Gap = "interface"
		return ch
	}
	if b.RX < a.RX || b.TX < a.TX {
		ch.Gap = "reset"
		return ch
	}
	ch.RX = b.RX - a.RX
	ch.TX = b.TX - a.TX
	if ch.Seconds > 15 {
		ch.Gap = "interval"
	}
	return ch
}
