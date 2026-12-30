package hoststats

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"
)

type vnstatOutput struct {
	JSONVersion string            `json:"jsonversion"`
	Interfaces  []vnstatInterface `json:"interfaces"`
}

type vnstatDate struct {
	Year  int `json:"year"`
	Month int `json:"month"`
	Day   int `json:"day"`
}

type vnstatTime struct {
	Hour   int `json:"hour"`
	Minute int `json:"minute"`
}

type vnstatUpdated struct {
	Date vnstatDate `json:"date"`
	Time vnstatTime `json:"time"`
}

type vnstatEntry struct {
	Date vnstatDate `json:"date"`
	RX   int64      `json:"rx"`
	TX   int64      `json:"tx"`
}

type vnstatTraffic struct {
	Day    []vnstatEntry `json:"day"`
	Days   []vnstatEntry `json:"days"`
	Month  []vnstatEntry `json:"month"`
	Months []vnstatEntry `json:"months"`
}

type vnstatInterface struct {
	Name    string        `json:"name"`
	ID      string        `json:"id"`
	Updated vnstatUpdated `json:"updated"`
	Traffic vnstatTraffic `json:"traffic"`
}

func safeScale(v, factor int64) (int64, bool) {
	if v < 0 {
		return 0, false
	}
	if factor > 1 && v > math.MaxInt64/factor {
		return 0, false
	}
	return v * factor, true
}

func safeAdd(a, b int64) int64 {
	if a < 0 || b < 0 {
		return max(a, b, 0)
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// ParseVnstatJSON parses output from `vnstat -i <dev> --json` for both
// jsonversion "1" (KiB counters, days/months) and "2" (byte counters, day/month).
func ParseVnstatJSON(data []byte, device string, now time.Time, loc *time.Location) (ExternalHistory, error) {
	if loc == nil {
		loc = time.UTC
	}
	var out vnstatOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return ExternalHistory{}, err
	}
	var unit int64 = 1
	switch out.JSONVersion {
	case "2":
		unit = 1
	case "1":
		unit = 1024
	default:
		return ExternalHistory{}, errors.New("unsupported vnstat jsonversion")
	}
	var chosen *vnstatInterface
	for i := range out.Interfaces {
		iface := &out.Interfaces[i]
		name := iface.Name
		if name == "" {
			name = iface.ID
		}
		if device == "" && len(out.Interfaces) == 1 || name == device {
			chosen = iface
			break
		}
	}
	if chosen == nil {
		return ExternalHistory{}, errors.New("interface not found in vnstat output")
	}
	updated := now
	u := chosen.Updated
	if u.Date.Year >= 2000 && u.Date.Year <= 2200 && u.Date.Month >= 1 && u.Date.Month <= 12 && u.Date.Day >= 1 && u.Date.Day <= 31 &&
		u.Time.Hour >= 0 && u.Time.Hour <= 23 && u.Time.Minute >= 0 && u.Time.Minute <= 59 {
		candidate := time.Date(u.Date.Year, time.Month(u.Date.Month), u.Date.Day, u.Time.Hour, u.Time.Minute, 0, 0, loc)
		if !candidate.After(now.Add(24 * time.Hour)) {
			updated = candidate
		}
	}

	rawDays := chosen.Traffic.Day
	if len(rawDays) == 0 {
		rawDays = chosen.Traffic.Days
	}
	byDate := map[string]HistoryDay{}
	for _, e := range rawDays {
		if e.Date.Year < 2000 || e.Date.Year > 2200 || e.Date.Month < 1 || e.Date.Month > 12 || e.Date.Day < 1 || e.Date.Day > 31 {
			continue
		}
		rx, ok1 := safeScale(e.RX, unit)
		tx, ok2 := safeScale(e.TX, unit)
		if !ok1 || !ok2 {
			continue
		}
		key := fmt.Sprintf("%04d-%02d-%02d", e.Date.Year, e.Date.Month, e.Date.Day)
		if _, err := time.Parse(time.DateOnly, key); err != nil {
			continue
		}
		prev := byDate[key]
		byDate[key] = HistoryDay{Date: key, RX: safeAdd(prev.RX, rx), TX: safeAdd(prev.TX, tx)}
	}
	days := make([]HistoryDay, 0, len(byDate))
	for _, d := range byDate {
		days = append(days, d)
	}
	sort.Slice(days, func(i, j int) bool { return days[i].Date < days[j].Date })
	if len(days) > HistoryDayLimit {
		days = days[len(days)-HistoryDayLimit:]
	}

	rawMonths := chosen.Traffic.Month
	if len(rawMonths) == 0 {
		rawMonths = chosen.Traffic.Months
	}
	curLocal := now.In(loc)
	var monthBytes int64
	for _, m := range rawMonths {
		if m.Date.Year == curLocal.Year() && m.Date.Month == int(curLocal.Month()) {
			rx, ok1 := safeScale(m.RX, unit)
			tx, ok2 := safeScale(m.TX, unit)
			if ok1 && ok2 {
				monthBytes = safeAdd(monthBytes, safeAdd(rx, tx))
			}
		}
	}

	h := ExternalHistory{
		Source:     "vnstat",
		UpdatedAt:  updated.UTC().UnixMilli(),
		MonthBytes: monthBytes,
	}
	copy(h.Days[:], days)
	return h, nil
}

// SumWindow returns bidirectional (RX + TX) bytes captured by this external
// history inside [wStart, wEnd), evaluated in loc (typically the plan's
// billing timezone or the caller's timezone). When wStart..wEnd is the current
// natural month and vnstat's monthly table exceeds the available daily sum,
// MonthBytes is used and fromMonth is true.
func (h ExternalHistory) SumWindow(wStart, wEnd, now time.Time, loc *time.Location) (total int64, coveredDays int, fromMonth bool, ok bool) {
	if h.Empty() || !wStart.Before(wEnd) {
		return 0, 0, false, false
	}
	if loc == nil {
		loc = time.UTC
	}
	startDate := wStart.In(loc).Format(time.DateOnly)
	endRef := wEnd.Add(-time.Nanosecond)
	if h.UpdatedAt > 0 {
		u := time.UnixMilli(h.UpdatedAt)
		if u.Before(endRef) {
			endRef = u
		}
	}
	if now.Before(endRef) {
		endRef = now
	}
	endDate := endRef.In(loc).Format(time.DateOnly)
	if endDate < startDate {
		return 0, 0, false, false
	}
	for _, d := range h.Days {
		if d.Empty() || d.Date < startDate || d.Date > endDate {
			continue
		}
		total = safeAdd(total, safeAdd(d.RX, d.TX))
		coveredDays++
	}
	cur := now.In(loc)
	monthStart := time.Date(cur.Year(), cur.Month(), 1, 0, 0, 0, 0, loc)
	if wStart.In(loc).Format(time.DateOnly) == monthStart.Format(time.DateOnly) && h.MonthBytes > total {
		return h.MonthBytes, coveredDays, true, true
	}
	return total, coveredDays, false, coveredDays > 0
}
