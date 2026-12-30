package central

import (
	"math"
	"time"

	"xraynexus/internal/billing"
	"xraynexus/internal/hoststats"
)

// businessTrafficMultiplier converts single-pass proxy payload bytes into
// bidirectional relay consumption (ingress + egress on the proxy host).
// Stored ledgers and cursor baselines always retain raw 1x payload counts so
// historical rows and delta replay stay exact without data migration.
const businessTrafficMultiplier = 2

func bidirectional(n int64) int64 {
	if n <= 0 {
		return 0
	}
	if n > math.MaxInt64/businessTrafficMultiplier {
		return math.MaxInt64
	}
	return n * businessTrafficMultiplier
}

type historyHint struct {
	Source      string `json:"source"`
	Bytes       int64  `json:"bytes"`
	At          string `json:"at"`
	InWindow    bool   `json:"in_window"`
	CoveredDays int    `json:"covered_days,omitempty"`
	FromMonth   bool   `json:"from_month,omitempty"`
	BootAt      string `json:"boot_at,omitempty"`
}

func safeSumBytes(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func buildHistoryHints(sample *hoststats.Sample, window billing.Window, now time.Time, loc *time.Location) []historyHint {
	if sample == nil {
		return nil
	}
	if loc == nil {
		loc = time.UTC
	}
	var hints []historyHint
	if !sample.History.Empty() {
		if total, days, fromMonth, ok := sample.History.SumWindow(window.Start, window.End, now, loc); ok {
			at := time.UnixMilli(sample.At).UTC()
			if sample.History.UpdatedAt > 0 {
				at = time.UnixMilli(sample.History.UpdatedAt).UTC()
			}
			hints = append(hints, historyHint{
				Source:      sample.History.Source,
				Bytes:       total,
				At:          at.Format(time.RFC3339),
				InWindow:    true,
				CoveredDays: days,
				FromMonth:   fromMonth,
			})
		}
	}
	at := time.UnixMilli(sample.At).UTC()
	bootAt := at.Add(-time.Duration(sample.Uptime) * time.Second).UTC()
	hints = append(hints, historyHint{
		Source:   "boot",
		Bytes:    safeSumBytes(sample.RX, sample.TX),
		At:       at.Format(time.RFC3339),
		InWindow: !bootAt.Before(window.Start) && bootAt.Before(window.End),
		BootAt:   bootAt.Format(time.RFC3339),
	})
	return hints
}
