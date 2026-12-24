package central

import (
	"errors"
	"math"
	"time"
	"xraynexus/internal/classify"

	"xraynexus/internal/meter"
)

var errSequence = errors.New("invalid batch sequence or inconsistent counters")

type liveFlow struct {
	UserLabel string            `json:"user_label,omitempty"`
	SourceGeo classify.Location `json:"source_geo"`
	TargetGeo classify.Location `json:"target_geo"`
	meter.Sample
	UpRate   int64  `json:"up_bps"`
	DownRate int64  `json:"down_bps"`
	Category string `json:"category"`
	Service  string `json:"service"`
}
type cursor struct {
	Epoch                string
	Seq, LastID, Skipped int64
	Seen                 time.Time
	Live                 []liveFlow
}

type dimensions struct {
	Rule      string            `json:"rule_id"`
	SourceGeo classify.Location `json:"source_geo"`
	TargetGeo classify.Location `json:"target_geo"`
	Source    string            `json:"source_ip"`
	User      string            `json:"user_id"`
	Domain    string            `json:"domain"`
	Target    string            `json:"target_ip"`
	Inbound   string            `json:"inbound"`
	Outbound  string            `json:"outbound"`
	Network   string            `json:"network"`
	Category  string            `json:"category"`
	Service   string            `json:"service"`
	Version   string            `json:"rule_version"`
	Partial   bool              `json:"partial"`
	Bucket    time.Time         `json:"bucket"`
}
type increment struct {
	dimensions
	Up     int64 `json:"uplink"`
	Down   int64 `json:"downlink"`
	Starts int64 `json:"starts"`
	// First/Last bound when bytes were observed; Since bounds when they were
	// produced: the earliest flow start or previous sampling instant merged
	// into this fact. Role attribution refuses intervals overlapping a role
	// change, so a wide Since keeps bytes unassigned instead of guessing.
	First time.Time `json:"first_at"`
	Last  time.Time `json:"last_at"`
	Since time.Time `json:"since"`
}
type changes struct {
	cursor
	Facts    map[dimensions]*increment
	Gaps     map[string]int64
	Up, Down int64
}

func rate(bytes, ms int64) int64 {
	if ms <= 0 {
		return 0
	}
	// bytes per second, using the observed interval
	return int64(min(float64(math.MaxInt64-1024), float64(bytes)*1000/float64(ms)))
}

func advance(prev cursor, b meter.Batch, rules *classify.Set) (changes, error) {
	seen := time.UnixMilli(b.At).UTC()
	next := changes{cursor: cursor{Epoch: b.Epoch, Seq: b.Seq, LastID: prev.LastID, Seen: seen, Skipped: b.Skipped, Live: []liveFlow{}}, Facts: map[dimensions]*increment{}, Gaps: map[string]int64{}}
	if prev.Epoch != b.Epoch {
		if prev.Epoch != "" && len(prev.Live) > 0 {
			next.Gaps["interrupted"] = int64(len(prev.Live))
		}
		prev = cursor{}
		next.LastID = 0
	}
	if b.Seq != prev.Seq+1 || seen.Before(prev.Seen) || b.Skipped < prev.Skipped {
		return changes{}, errSequence
	}
	if b.Skipped > prev.Skipped {
		next.Gaps["capacity"] = b.Skipped - prev.Skipped
	}
	longWindow := prev.Seq != 0 && seen.Sub(prev.Seen) > 3*time.Second
	if longWindow {
		next.Gaps["interval_ms"] = seen.Sub(prev.Seen).Milliseconds()
	}
	active := make(map[int64]meter.Sample, len(prev.Live))
	for _, l := range prev.Live {
		active[l.ID] = l.Sample
	}
	for _, s := range b.Flows {
		old, found := active[s.ID]
		if found {
			if old.Labels != s.Labels || old.Started != s.Started || old.Up > s.Up || old.Down > s.Down || old.Partial && !s.Partial {
				return changes{}, errSequence
			}
			delete(active, s.ID)
		} else if s.ID != next.LastID+1 {
			return changes{}, errSequence
		}
		next.LastID = max(next.LastID, s.ID)
		up, down := s.Up-old.Up, s.Down-old.Down
		if next.Up > math.MaxInt64-up || next.Down > math.MaxInt64-down {
			return changes{}, errSequence
		}
		next.Up += up
		next.Down += down
		if s.Partial && !old.Partial {
			// A crashed draining core reaped by the agent merger closes a
			// previously live flow: Ended is set but no bytes flowed and the
			// client never cancelled. That is a collection interruption, not a
			// client write_error.
			if found && s.Ended > 0 && up == 0 && down == 0 && !s.Cancelled {
				next.Gaps["interrupted"]++
			} else {
				next.Gaps["write_error"]++
			}
		}
		domain := classify.Domain(s.Domain)
		rule := rules.Match(domain, s.Target)
		sourceGeo, targetGeo := rules.Locate(s.Source), rules.Locate(s.Target)
		category, service := rule.Category, rule.Service
		if s.Ended == 0 {
			dt := b.At - s.Started
			if found {
				dt = b.At - prev.Seen.UnixMilli()
			}
			next.Live = append(next.Live, liveFlow{Sample: s, SourceGeo: sourceGeo, TargetGeo: targetGeo, UpRate: rate(up, dt), DownRate: rate(down, dt), Category: category, Service: service})
		}
		at := seen
		if s.Ended > 0 {
			at = time.UnixMilli(s.Ended).UTC()
		}
		start := time.UnixMilli(s.Started).UTC()
		uncertain := longWindow && found || !found && at.Sub(start) > 3*time.Second
		if !found && uncertain {
			next.Gaps["delayed_start"]++
		}
		d := dimensions{Source: s.Source, User: s.User, Domain: domain, Target: s.Target, Inbound: s.Inbound, Outbound: s.Outbound, Network: s.Network, Category: category, Service: service, Version: rules.Version, Rule: rule.ID, SourceGeo: sourceGeo, TargetGeo: targetGeo, Partial: s.Partial || uncertain}
		if !found {
			next.merge(d, start, 0, 0, 1, start)
		}
		if up > 0 || down > 0 || s.Ended > 0 {
			// Bytes of a continuing flow were produced since the previous
			// sample; a new flow owes its full lifetime so far.
			from := start
			if found {
				from = prev.Seen
			}
			next.merge(d, at, up, down, 0, from)
		}
	}
	if len(active) > 0 {
		return changes{}, errSequence
	}
	return next, nil
}

func (c *changes) merge(d dimensions, at time.Time, up, down, starts int64, since time.Time) {
	d.Bucket = at.Truncate(time.Minute)
	f := c.Facts[d]
	if f == nil {
		f = &increment{dimensions: d, First: at, Last: at, Since: since}
		c.Facts[d] = f
	}
	if at.Before(f.First) {
		f.First = at
	}
	if at.After(f.Last) {
		f.Last = at
	}
	if since.Before(f.Since) {
		f.Since = since
	}
	f.Up += up
	f.Down += down
	f.Starts += starts
}
