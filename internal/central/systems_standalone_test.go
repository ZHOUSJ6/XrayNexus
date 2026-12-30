//go:build standalone

package central

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"xraynexus/internal/hoststats"
)

func TestStandaloneBidirectionalPlanBaselineAndHints(t *testing.T) {
	f := newLocalFixture(t)
	realNow := time.Now().UTC()
	boot := strings.Repeat("c", 32)
	today := realNow.Format(time.DateOnly)

	// Send two consecutive host samples within 5s (fresh and no interval gap) plus vnstat history.
	s1At := realNow.Add(-7 * time.Second)
	s2At := realNow.Add(-2 * time.Second)
	s1 := hoststats.Sample{
		At:              s1At.UnixMilli(),
		Boot:            boot,
		Device:          "eth0",
		Index:           2,
		RX:              500_000,
		TX:              700_000,
		CPUTotal:        1000,
		CPUIdle:         800,
		MemoryTotal:     1000,
		MemoryAvailable: 500,
		DiskTotal:       1000,
		DiskAvailable:   500,
		Uptime:          600,
		History: hoststats.ExternalHistory{
			Source:     "vnstat",
			UpdatedAt:  s1At.UnixMilli(),
			MonthBytes: 9_000_000,
			Days: [hoststats.HistoryDayLimit]hoststats.HistoryDay{
				{Date: today, RX: 4_000_000, TX: 5_000_000},
			},
		},
	}
	f.call("/api/v2/system", s1, 204)

	s2 := s1
	s2.At = s2At.UnixMilli()
	s2.RX += 300_000
	s2.TX += 400_000
	s2.CPUTotal += 100
	s2.CPUIdle += 80
	s2.Uptime += 5
	f.call("/api/v2/system", s2, 204)

	// Without a plan, systems still returns monthly NIC rx/tx and both vnstat + boot hints.
	sys := localDecodeTest[struct{ Nodes []resources }](t, f.call("systems?tz=UTC", nil, 200))
	if len(sys.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(sys.Nodes))
	}
	node := sys.Nodes[0]
	if node.RX != 300_000 || node.TX != 400_000 || node.Plan != nil {
		t.Fatalf("unexpected pre-plan systems: %+v", node)
	}
	if len(node.HistoryHints) != 2 || node.HistoryHints[0].Source != "vnstat" || node.HistoryHints[0].Bytes != 9_000_000 ||
		node.HistoryHints[1].Source != "boot" || node.HistoryHints[1].Bytes != 1_900_000 || !node.HistoryHints[1].InWindow {
		t.Fatalf("unexpected history hints: %+v", node.HistoryHints)
	}

	// One-way plans are rejected.
	planPath := f.prefix + "plan"
	f.call(planPath, localPayload{
		"quota": 20_000_000, "cost": 500, "currency": "USD", "direction": "tx", "timezone": "UTC", "reset_day": 1,
	}, 400)

	// Pre-baseline minute row must NOT be double-counted once baseline_at is set after it.
	f.exec(`INSERT INTO interface_minute(node_id,bucket,device,rx,tx,partial) VALUES(?,?,?,?,?,0)`,
		f.node.String(), s1At.Truncate(time.Minute).Add(-10*time.Minute).Unix(), "eth0", 1_000_000, 1_000_000)

	// Set baseline at minute start of s1: s2's 700_000 delta is at/after that minute,
	// while the earlier -10m row is excluded. Coverage is complete because first_at is in that minute.
	baseAt := s1At.Truncate(time.Minute).Format(time.RFC3339)
	f.call(planPath, localPayload{
		"quota": 20_000_000, "cost": 500, "currency": "USD", "direction": "both", "timezone": "UTC", "reset_day": 1,
		"baseline_bytes": 9_000_000, "baseline_at": baseAt,
	}, 204)

	sys = localDecodeTest[struct{ Nodes []resources }](t, f.call("systems?tz=UTC", nil, 200))
	node = sys.Nodes[0]
	if node.Forecast == nil {
		t.Fatalf("expected forecast after plan save: %+v", node)
	}
	if node.Forecast.Used != 9_700_000 || node.Forecast.Baseline != 9_000_000 || node.Forecast.BaselineAt != baseAt {
		t.Fatalf("expected used=9_700_000 (9M base + 700K delta), got %+v", node.Forecast)
	}
	if node.Forecast.Partial || node.Forecast.Average == nil {
		t.Fatalf("baseline covering start should yield complete coverage, got %+v", node.Forecast)
	}

	// Clearing plan with JSON null removes it cleanly.
	f.call(planPath, json.RawMessage("null"), 204)
	sys = localDecodeTest[struct{ Nodes []resources }](t, f.call("systems?tz=UTC", nil, 200))
	if sys.Nodes[0].Plan != nil || sys.Nodes[0].Forecast != nil {
		t.Fatalf("expected plan cleared, got %+v", sys.Nodes[0])
	}
}
