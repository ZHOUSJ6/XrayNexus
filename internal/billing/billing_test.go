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
	w, err := p.Period(time.Date(2026, 3, 8, 13, 0, 0, 0, time.UTC))
	if err != nil || w.Start.Day() != 4 || w.End.Day() != 11 || w.End.Sub(w.Start) != 167*time.Hour {
		t.Fatal(w, err)
	}
}
func TestBilling(t *testing.T) {
	p := Plan{Quota: 1000, Currency: "CNY", Direction: "both", Timezone: "UTC", Reset: 1}
	at := time.Date(2026, 4, 14, 0, 0, 0, 0, time.UTC)
	w, err := p.Period(at)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode         string
		rx, tx, used int64
		threshold    int
	}{
		{"rx", 699, 301, 699, 0}, {"tx", 200, 700, 700, 70}, {"both", 700, 200, 900, 90}, {"both", 1000, 50, 1050, 100}} {
		p.Direction = tc.mode
		f, e := p.Calculate(at, w, tc.rx, tc.tx, false)
		if e != nil || f.Used != tc.used || f.Remaining != max(1000-tc.used, 0) || f.Overage != max(tc.used-1000, 0) || f.Threshold != tc.threshold || math.Abs(*f.Predicted-float64(tc.used)*30/13) > 0.001 {
			t.Fatal(f, e)
		}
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
}
