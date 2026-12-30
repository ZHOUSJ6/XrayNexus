package hoststats

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseVnstatV2AndSumWindow(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 28, 20, 15, 0, 0, loc)
	raw := `{
		"vnstatversion": "2.10",
		"jsonversion": "2",
		"interfaces": [
			{
				"name": "eth0",
				"updated": {
					"date": {"year": 2026, "month": 12, "day": 28},
					"time": {"hour": 20, "minute": 10}
				},
				"traffic": {
					"day": [
						{"id": 1, "date": {"year": 2026, "month": 11, "day": 30}, "rx": 100, "tx": 200},
						{"id": 2, "date": {"year": 2026, "month": 12, "day": 1}, "rx": 1000, "tx": 2000},
						{"id": 3, "date": {"year": 2026, "month": 12, "day": 15}, "rx": 3000, "tx": 4000},
						{"id": 4, "date": {"year": 2026, "month": 12, "day": 28}, "rx": 500, "tx": 500}
					],
					"month": [
						{"id": 1, "date": {"year": 2026, "month": 12}, "rx": 4500, "tx": 6500}
					]
				}
			}
		]
	}`
	h, err := ParseVnstatJSON([]byte(raw), "eth0", now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if h.Source != "vnstat" || h.MonthBytes != 11000 {
		t.Fatalf("unexpected history header: %+v", h)
	}
	wantUpdated := time.Date(2026, 12, 28, 20, 10, 0, 0, loc).UTC().UnixMilli()
	if h.UpdatedAt != wantUpdated {
		t.Fatalf("updated_at got %d want %d", h.UpdatedAt, wantUpdated)
	}

	// Billing window Dec 15 .. Jan 15 should include Dec 15 (7000) + Dec 28 (1000) = 8000.
	wStart := time.Date(2026, 12, 15, 0, 0, 0, 0, loc)
	wEnd := time.Date(2027, 1, 15, 0, 0, 0, 0, loc)
	got, days, fromMonth, ok := h.SumWindow(wStart, wEnd, now, loc)
	if !ok || got != 8000 || days != 2 || fromMonth {
		t.Fatalf("custom window sum got (%d, %d, %v, %v)", got, days, fromMonth, ok)
	}

	// Natural month Dec 1 .. Jan 1 includes Dec 1 + Dec 15 + Dec 28 = 11000.
	mStart := time.Date(2026, 12, 1, 0, 0, 0, 0, loc)
	mEnd := time.Date(2027, 1, 1, 0, 0, 0, 0, loc)
	got, days, fromMonth, ok = h.SumWindow(mStart, mEnd, now, loc)
	if !ok || got != 11000 || days != 3 || fromMonth {
		t.Fatalf("natural month sum got (%d, %d, %v, %v)", got, days, fromMonth, ok)
	}

	// Round-trip through Sample JSON keeps equality and validation intact.
	s := Sample{
		At: now.UnixMilli(), Boot: strings.Repeat("a", 32), Device: "eth0", Index: 2,
		RX: 100, TX: 200, CPUTotal: 100, CPUIdle: 50,
		MemoryTotal: 1000, MemoryAvailable: 500, DiskTotal: 1000, DiskAvailable: 500,
		Uptime: 120, History: h,
	}
	if err := s.Validate(now); err != nil {
		t.Fatalf("sample with history failed validate: %v", err)
	}
	wire, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Sample
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != s {
		t.Fatalf("sample round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, s)
	}
}

func TestParseVnstatV1KiBScaling(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	raw := `{
		"vnstatversion": "1.18",
		"jsonversion": "1",
		"interfaces": [
			{
				"id": "ens3",
				"updated": {
					"date": {"year": 2026, "month": 12, "day": 28},
					"time": {"hour": 11, "minute": 55}
				},
				"traffic": {
					"days": [
						{"id": 0, "date": {"year": 2026, "month": 12, "day": 28}, "rx": 10, "tx": 20}
					],
					"months": [
						{"id": 0, "date": {"year": 2026, "month": 12}, "rx": 100, "tx": 200}
					]
				}
			}
		]
	}`
	h, err := ParseVnstatJSON([]byte(raw), "ens3", now, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if h.MonthBytes != 300*1024 {
		t.Fatalf("expected KiB scaled month bytes %d, got %d", 300*1024, h.MonthBytes)
	}
	if h.Days[0].RX != 10*1024 || h.Days[0].TX != 20*1024 {
		t.Fatalf("expected KiB scaled day bytes, got %+v", h.Days[0])
	}
	// Natural month falls back to MonthBytes when MonthBytes exceeds daily sum.
	mStart := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mEnd := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	got, _, fromMonth, ok := h.SumWindow(mStart, mEnd, now, time.UTC)
	if !ok || !fromMonth || got != 300*1024 {
		t.Fatalf("expected month fallback %d, got (%d, %v, %v)", 300*1024, got, fromMonth, ok)
	}
}

func TestSampleOmitsEmptyHistory(t *testing.T) {
	now := time.Now()
	s := Sample{
		At: now.UnixMilli(), Boot: strings.Repeat("b", 32), Device: "eth0", Index: 2,
		CPUTotal: 100, CPUIdle: 50, MemoryTotal: 1000, MemoryAvailable: 500, DiskTotal: 1000, DiskAvailable: 500,
	}
	wire, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), `"history"`) {
		t.Fatalf("empty history must be omitted from wire JSON: %s", wire)
	}
}
