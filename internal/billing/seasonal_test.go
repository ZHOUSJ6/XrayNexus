package billing

import (
	"testing"
	"time"
)

func TestPreviousAndSeasonal(t *testing.T) {
	p := Plan{Currency: "USD", Quota: 10000, Direction: "both", Timezone: "America/New_York", Reset: 1}
	now := time.Date(2026, 3, 10, 17, 0, 0, 0, time.UTC)
	w, err := p.Period(now)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := p.Previous(w)
	if err != nil || prev.Start.Format(time.DateOnly) != "2026-02-01" || !prev.End.Equal(w.Start) {
		t.Fatal(prev, err)
	}
	// March starts on a Sunday. Its 22 weekdays at 10 and 9 weekend
	// days at 30 give 490. March 8 spans the spring DST change.
	samples := map[string]int64{"2026-03-10": 99999, "2026-02-28": 99999}
	for day := w.Start; day.Day() < 10; day = day.AddDate(0, 0, 1) {
		amount := int64(10)
		if day.Weekday() == time.Sunday || day.Weekday() == time.Saturday {
			amount = 30
		}
		samples[day.Format(time.DateOnly)] = amount
	}
	if value := p.Seasonal(now, w, samples, false); value == nil || *value != 490 {
		t.Fatalf("expected 490, got %v", value)
	}
	if p.Seasonal(now, w, samples, true) != nil || p.Seasonal(w.Start, w, samples, false) != nil {
		t.Fatal("forecast with inadequate history")
	}
	delete(samples, "2026-03-08")
	if p.Seasonal(now, w, samples, false) != nil {
		t.Fatal("missing day silently imputed")
	}
	samples["2026-03-08"] = -1
	if p.Seasonal(now, w, samples, false) != nil {
		t.Fatal("negative daily amount")
	}
	p.Reset = 31
	w, err = p.Period(time.Date(2024, 3, 1, 3, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	prev, err = p.Previous(w)
	if err != nil || prev.Start.Format(time.DateOnly) != "2024-01-31" || prev.End.Format(time.DateOnly) != "2024-02-29" {
		t.Fatal(prev, err)
	}
	p.Days = 14
	p.Anchor = "2026-03-08"
	w, err = p.Period(now)
	if err != nil {
		t.Fatal(err)
	}
	prev, err = p.Previous(w)
	if err != nil || prev.Start.Format(time.DateOnly) != "2026-02-22" || !prev.End.Equal(w.Start) {
		t.Fatal(prev, err)
	}
}
