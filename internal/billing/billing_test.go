package billing

import (
	"math"
	"testing"
	"time"
)

func TestWindows(t *testing.T) {
	p := Plan{Quota: 1000, Cost: 345, Currency: "USD", Direction: "both", Timezone: "Asia/Shanghai", Reset: 31}
	for _, tt := range [][3]string{
		{"2024-02-28T15:59:59Z", "2024-01-31", "2024-02-29"},
		{"2024-02-28T16:00:00Z", "2024-02-29", "2024-03-31"},
		{"2025-03-01T00:00:00Z", "2025-02-28", "2025-03-31"},
		{"2025-01-01T00:00:00Z", "2024-12-31", "2025-01-31"}} {
		at, _ := time.Parse(time.RFC3339, tt[0])
		w, err := p.Period(at)
		if err != nil || w.Start.Format(time.DateOnly) != tt[1] || w.End.Format(time.DateOnly) != tt[2] {
			t.Fatal(w, err)
		}
	}
	p.Timezone = "America/New_York"
	p.Days = 7
	p.Anchor = "2026-03-11"
	p.Reset = 0
	w, err := p.Period(time.Date(2026, 3, 8, 13, 0, 0, 0, time.UTC))
	if err != nil || w.Start.Day() != 4 || w.End.Day() != 11 || w.End.Sub(w.Start) != 167*time.Hour {
		t.Fatal(w, err)
	}
}

func TestNormalizeAndBaseline(t *testing.T) {
	now := time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)
	base := Plan{Quota: 1000, Currency: "USD", Timezone: "UTC", Reset: 1}

	// Empty direction normalizes to "both"; explicit one-way directions are rejected on save.
	norm, err := base.Normalize(now)
	if err != nil || norm.Direction != "both" {
		t.Fatalf("normalize empty direction: %+v %v", norm, err)
	}
	for _, bad := range []string{"rx", "tx", "other"} {
		p := base
		p.Direction = bad
		if _, err := p.Normalize(now); err == nil {
			t.Fatalf("expected direction %q to be rejected", bad)
		}
	}

	// Fixed cycle with reset_day=0 normalizes cleanly.
	fixed := Plan{Quota: 1000, Currency: "USD", Timezone: "UTC", Days: 30, Anchor: "2026-04-01"}
	norm, err = fixed.Normalize(now)
	if err != nil || norm.Direction != "both" || norm.Reset != 1 {
		t.Fatalf("normalize fixed cycle: %+v %v", norm, err)
	}

	// Baseline validation: positive bytes require baseline_at; future timestamp is rejected.
	p := base
	p.Baseline = 250
	if _, err := p.Normalize(now); err == nil {
		t.Fatal("baseline without timestamp accepted")
	}
	p.BaselineAt = now.Add(time.Hour).Format(time.RFC3339)
	if _, err := p.Normalize(now); err == nil {
		t.Fatal("future baseline accepted")
	}
	p.BaselineAt = "2026-04-10T10:15:30+08:00"
	norm, err = p.Normalize(now)
	if err != nil || norm.BaselineAt != "2026-04-10T02:15:30Z" {
		t.Fatalf("expected UTC normalized baseline_at, got %+v %v", norm, err)
	}

	// BaselineWindow aligns non-minute timestamps upward to avoid double counting.
	w, err := norm.Period(now)
	if err != nil {
		t.Fatal(err)
	}
	b, since, ok := norm.BaselineWindow(w)
	if !ok || b != 250 || !since.Equal(time.Date(2026, 4, 10, 2, 16, 0, 0, time.UTC)) {
		t.Fatalf("baseline window mismatch: ok=%v base=%d since=%v", ok, b, since)
	}
	// Exact minute stays at that minute.
	norm.BaselineAt = "2026-04-10T02:15:00Z"
	b, since, ok = norm.BaselineWindow(w)
	if !ok || b != 250 || !since.Equal(time.Date(2026, 4, 10, 2, 15, 0, 0, time.UTC)) {
		t.Fatalf("exact minute baseline mismatch: ok=%v base=%d since=%v", ok, b, since)
	}
	// Next billing period automatically ignores prior period's baseline.
	nextW, err := norm.Period(time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := norm.BaselineWindow(nextW); ok {
		t.Fatal("stale baseline leaked into next period")
	}
}

func TestBilling(t *testing.T) {
	p := Plan{Quota: 1000, Currency: "CNY", Direction: "both", Timezone: "UTC", Reset: 1}
	at := time.Date(2026, 4, 14, 0, 0, 0, 0, time.UTC)
	w, err := p.Period(at)
	if err != nil {
		t.Fatal(err)
	}
	// All legacy and current directions evaluate bidirectionally (RX + TX).
	for _, tc := range []struct {
		mode         string
		rx, tx, used int64
		threshold    int
	}{
		{"rx", 300, 399, 699, 0},
		{"tx", 200, 500, 700, 70},
		{"both", 700, 200, 900, 90},
		{"both", 1000, 50, 1050, 100},
	} {
		p.Direction = tc.mode
		f, e := p.Calculate(at, w, tc.rx, tc.tx, false)
		if e != nil || f.Used != tc.used || f.Remaining != max(1000-tc.used, 0) || f.Overage != max(tc.used-1000, 0) || f.Threshold != tc.threshold || math.Abs(*f.Predicted-float64(tc.used)*30/13) > 0.001 {
			t.Fatal(f, e)
		}
	}
	// Baseline adds onto bidirectional delta cleanly.
	fb, err := p.CalculateWithBaseline(at, w, 400, "2026-04-05T00:00:00Z", 200, 100, false)
	if err != nil || fb.Used != 700 || fb.Threshold != 70 || fb.Baseline != 400 || fb.BaselineAt != "2026-04-05T00:00:00Z" {
		t.Fatal(fb, err)
	}
	f, _ := p.Calculate(w.Start, w, 100, 20, false)
	if f.Average != nil || f.Predicted != nil {
		t.Fatal("no elapsed time")
	}
	f, _ = p.Calculate(w.End, w, 100, 20, false)
	if f.Budget != nil || *f.Predicted != 120 {
		t.Fatal("period ended")
	}
	f, _ = p.Calculate(at, w, 100, 20, true)
	if f.Predicted != nil || f.Budget != nil {
		t.Fatal("partial coverage")
	}
	if _, e := p.Calculate(at, w, math.MaxInt64, 123, false); e == nil {
		t.Fatal("overflow")
	}
	if _, e := p.CalculateWithBaseline(at, w, math.MaxInt64, "2026-04-05T00:00:00Z", 1, 0, false); e == nil {
		t.Fatal("baseline overflow")
	}
}
