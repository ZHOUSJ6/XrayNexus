// Package billing computes VPS billing windows from interface deltas.
// All server plans use bidirectional accounting (RX + TX) with optional
// initial vendor/external baseline offsets.
package billing

import (
	"errors"
	"math"
	"time"
	_ "time/tzdata"
)

const maxBytes = 9_000_000_000_000_000

// Amounts use integer bytes and hundredths of the configured currency.
type Plan struct {
	Quota      int64  `json:"quota"`
	Cost       int64  `json:"cost"`
	Currency   string `json:"currency"`
	Direction  string `json:"direction"`
	Timezone   string `json:"timezone"`
	Reset      int    `json:"reset_day"`
	Days       int    `json:"cycle_days"`
	Anchor     string `json:"anchor"`
	Baseline   int64  `json:"baseline_bytes,omitempty"`
	BaselineAt string `json:"baseline_at,omitempty"`
}
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}
type Forecast struct {
	Window
	Used       int64     `json:"used"`
	Remaining  int64     `json:"remaining"`
	Overage    int64     `json:"overage"`
	Percent    float64   `json:"percent"`
	Threshold  int       `json:"threshold"`
	Partial    bool      `json:"partial"`
	Baseline   int64     `json:"baseline_bytes,omitempty"`
	BaselineAt string    `json:"baseline_at,omitempty"`
	Average    *float64  `json:"daily_average"`
	Predicted  *float64  `json:"predicted"`
	Budget     *float64  `json:"daily_budget"`
	Seasonal   *float64  `json:"seasonal_predicted"`
	Previous   *Previous `json:"previous"`
}

// Previous is the finished billing period shown next to the current one.
type Previous struct {
	Window
	Used     int64 `json:"used"`
	Coverage bool  `json:"coverage"`
}

var errPlan = errors.New("invalid plan")

// Normalize forces the plan onto bidirectional accounting and validates fields
// for persistence. New or updated plans must not select one-way billing.
func (p Plan) Normalize(now time.Time) (Plan, error) {
	if p.Direction != "" && p.Direction != "both" {
		return Plan{}, errPlan
	}
	p.Direction = "both"
	if p.Days != 0 && p.Reset == 0 {
		p.Reset = 1
	}
	if p.Baseline < 0 || p.Baseline > maxBytes {
		return Plan{}, errPlan
	}
	if p.Baseline > 0 && p.BaselineAt == "" {
		return Plan{}, errPlan
	}
	if p.BaselineAt != "" {
		at, err := time.Parse(time.RFC3339, p.BaselineAt)
		if err != nil || at.Year() < 2000 || at.Year() > 2200 || at.After(now.Add(5*time.Minute)) {
			return Plan{}, errPlan
		}
		p.BaselineAt = at.UTC().Format(time.RFC3339)
	}
	if _, err := p.Period(now); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// BaselineWindow reports whether the plan's baseline reading falls inside w.
// When active, callers must sum interface deltas only from since (inclusive)
// so bytes already captured in the baseline are never double-counted.
func (p Plan) BaselineWindow(w Window) (base int64, since time.Time, active bool) {
	if p.Baseline < 0 || p.Baseline > maxBytes || p.BaselineAt == "" {
		return 0, w.Start, false
	}
	at, err := time.Parse(time.RFC3339, p.BaselineAt)
	if err != nil {
		return 0, w.Start, false
	}
	at = at.UTC()
	if at.Before(w.Start) || !at.Before(w.End) {
		return 0, w.Start, false
	}
	since = at.Truncate(time.Minute)
	if !since.Equal(at) {
		since = since.Add(time.Minute)
	}
	if since.After(w.End) {
		since = w.End
	}
	return p.Baseline, since, true
}

func (p Plan) Period(now time.Time) (Window, error) {
	resetOK := p.Reset >= 1 && p.Reset <= 31
	if p.Days != 0 {
		resetOK = p.Reset >= 0 && p.Reset <= 31
	}
	dirOK := p.Direction == "" || p.Direction == "both" || p.Direction == "rx" || p.Direction == "tx"
	if p.Quota < 1 || p.Quota > maxBytes || p.Cost < 0 || p.Cost > 1_000_000_000 || len(p.Currency) != 3 ||
		!dirOK || !resetOK || p.Timezone == "" || p.Timezone == "Local" || len(p.Timezone) > 64 || p.Days < 0 || p.Days > 366 ||
		p.Baseline < 0 || p.Baseline > maxBytes {
		return Window{}, errPlan
	}
	for _, c := range p.Currency {
		if c < 'A' || c > 'Z' {
			return Window{}, errPlan
		}
	}
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		return Window{}, errPlan
	}
	t := now.In(loc)
	if p.Days != 0 {
		origin, err := time.ParseInLocation(time.DateOnly, p.Anchor, loc)
		if err != nil || origin.Year() < 1970 || origin.Year() > 2200 {
			return Window{}, errPlan
		}
		elapsed := calendarDays(origin, t)
		offset := ((elapsed % p.Days) + p.Days) % p.Days
		start := time.Date(t.Year(), t.Month(), t.Day()-offset, 0, 0, 0, 0, loc)
		return Window{start, start.AddDate(0, 0, p.Days)}, nil
	}
	if p.Anchor != "" {
		return Window{}, errPlan
	}
	reset := func(month time.Month) time.Time {
		last := time.Date(t.Year(), month+1, 0, 0, 0, 0, 0, loc).Day()
		return time.Date(t.Year(), month, min(p.Reset, last), 0, 0, 0, 0, loc)
	}
	m := t.Month()
	if t.Before(reset(m)) {
		m--
	}
	return Window{reset(m), reset(m + 1)}, nil
}

func calendarDays(a, b time.Time) int {
	day := func(t time.Time) int64 {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400
	}
	return int(day(b) - day(a))
}

func (p Plan) Calculate(at time.Time, w Window, rx, tx int64, partial bool) (Forecast, error) {
	return p.CalculateWithBaseline(at, w, 0, "", rx, tx, partial)
}

// CalculateWithBaseline computes bidirectional (RX + TX) usage plus an
// optional period-scoped baseline reading taken at baselineAt.
func (p Plan) CalculateWithBaseline(at time.Time, w Window, base int64, baselineAt string, rx, tx int64, partial bool) (Forecast, error) {
	if !w.Start.Before(w.End) || rx < 0 || tx < 0 || base < 0 || p.Quota < 1 {
		return Forecast{}, errPlan
	}
	if rx > math.MaxInt64-tx {
		return Forecast{}, errPlan
	}
	delta := rx + tx
	if base > math.MaxInt64-delta {
		return Forecast{}, errPlan
	}
	used := base + delta
	f := Forecast{
		Window:     w,
		Used:       used,
		Remaining:  max(p.Quota-used, 0),
		Overage:    max(used-p.Quota, 0),
		Percent:    float64(used) * 100 / float64(p.Quota),
		Partial:    partial,
		Baseline:   base,
		BaselineAt: baselineAt,
	}
	for _, level := range []int{70, 90, 100} {
		if f.Percent >= float64(level) {
			f.Threshold = level
		}
	}
	if partial || !at.After(w.Start) {
		return f, nil
	}
	// Map the elapsed fraction to local calendar days, including DST transitions.
	days := float64(calendarDays(w.Start, w.End))
	if days <= 0 {
		return Forecast{}, errPlan
	}
	elapsed := min(1.0, float64(at.Sub(w.Start))/float64(w.End.Sub(w.Start))) * days
	average := float64(used) / elapsed
	f.Average = &average
	if elapsed >= 1 {
		prediction := average * days
		f.Predicted = &prediction
	}
	if elapsed < days {
		budget := float64(f.Remaining) / (days - elapsed)
		f.Budget = &budget
	}
	return f, nil
}

// Previous returns the billing window immediately before the given one by
// resolving the instant one nanosecond before its start.
func (p Plan) Previous(window Window) (Window, error) {
	if !window.Start.Before(window.End) {
		return Window{}, errPlan
	}
	prev, err := p.Period(window.Start.Add(-time.Nanosecond))
	if err != nil {
		return Window{}, err
	}
	if !prev.End.Equal(window.Start) || !prev.Start.Before(prev.End) {
		return Window{}, errPlan
	}
	return prev, nil
}

// Seasonal predicts whole-period usage from the completed local days of the
// current window, sizing working days and weekend days separately. daily maps
// each billing-timezone YYYY-MM-DD to bidirectional bytes; days that have not
// ended are ignored. It returns nil when sampling is incomplete, when any
// completed day is missing, when both kinds are not covered by at least one
// sample, when the map holds days beyond today, or on negative data.
func (p Plan) Seasonal(now time.Time, window Window, daily map[string]int64, partial bool) *float64 {
	if partial || !window.Start.Before(window.End) || p.Timezone == "" || p.Timezone == "Local" {
		return nil
	}
	for _, v := range daily {
		if v < 0 {
			return nil
		}
	}
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		return nil
	}
	stop := now.In(loc)
	if stop.Before(window.Start) || !stop.Before(window.End) {
		return nil
	}
	today := time.Date(stop.Year(), stop.Month(), stop.Day(), 0, 0, 0, 0, loc)
	for key := range daily {
		day, err := time.ParseInLocation(time.DateOnly, key, loc)
		if err != nil || day.After(today) {
			return nil
		}
	}
	var work, weekend int64
	var workDays, weekendDays int
	for day := window.Start.In(loc); day.Before(today); day = day.AddDate(0, 0, 1) {
		v, ok := daily[day.Format(time.DateOnly)]
		if !ok {
			return nil
		}
		if day.Weekday() == time.Saturday || day.Weekday() == time.Sunday {
			weekend += v
			weekendDays++
		} else {
			work += v
			workDays++
		}
	}
	if workDays == 0 || weekendDays == 0 {
		return nil
	}
	var totalWork, totalWeekend int
	for day := window.Start.In(loc); day.Before(window.End.In(loc)); day = day.AddDate(0, 0, 1) {
		if day.Weekday() == time.Saturday || day.Weekday() == time.Sunday {
			totalWeekend++
		} else {
			totalWork++
		}
	}
	prediction := float64(work)/float64(workDays)*float64(totalWork) +
		float64(weekend)/float64(weekendDays)*float64(totalWeekend)
	return &prediction
}
