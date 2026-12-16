package central

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestParseTimezone(t *testing.T) {
	for _, name := range []string{"", "UTC", "Asia/Shanghai", "America/New_York", "Asia/Kolkata"} {
		loc, tzName, err := parseTimezone(name)
		if err != nil {
			t.Fatalf("parseTimezone(%q) returned %v", name, err)
		}
		if loc == nil {
			t.Fatalf("parseTimezone(%q) returned a nil location", name)
		}
		want := name
		if want == "" {
			want = "UTC"
		}
		if tzName != want {
			t.Fatalf("parseTimezone(%q) echoed %q, want %q", name, tzName, want)
		}
		if (name == "" || name == "UTC") && loc != time.UTC {
			t.Fatalf("parseTimezone(%q) resolved %v, want UTC", name, loc)
		}
	}
	for _, name := range []string{"Local", "../etc/passwd", "Asia/Shanghai'; DROP TABLE", "Invalid/Zone", strings.Repeat("A", 65)} {
		loc, _, err := parseTimezone(name)
		if loc != nil || !errors.Is(err, errQuery) {
			t.Fatalf("parseTimezone(%q) = (%v, %v), want errQuery and nil location", name, loc, err)
		}
	}
}

func TestParseFilterTimezones(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 30, 0, 0, time.UTC)
	parse := func(query url.Values, name string) filter {
		t.Helper()
		f, err := parseFilter(query, now)
		if err != nil {
			t.Fatalf("%s: parseFilter: %v", name, err)
		}
		return f
	}
	wantStart := func(f filter, name, rfc3339 string) {
		t.Helper()
		want, err := time.Parse(time.RFC3339, rfc3339)
		if err != nil {
			t.Fatalf("%s: bad expectation %q: %v", name, rfc3339, err)
		}
		if !f.Start.Equal(want) {
			t.Fatalf("%s: Start = %s, want %s", name, f.Start.UTC().Format(time.RFC3339Nano), rfc3339)
		}
	}

	v := url.Values{"period": {"today"}, "tz": {"Asia/Shanghai"}}
	f := parse(v, "shanghai today")
	wantStart(f, "shanghai today", "2026-12-15T16:00:00Z")
	if f.TZ != "Asia/Shanghai" {
		t.Fatalf("shanghai today: TZ = %q, want Asia/Shanghai", f.TZ)
	}

	v = url.Values{"period": {"today"}, "tz": {"America/New_York"}}
	f = parse(v, "new york today")
	wantStart(f, "new york today", "2026-12-15T05:00:00Z")
	if f.TZ != "America/New_York" {
		t.Fatalf("new york today: TZ = %q, want America/New_York", f.TZ)
	}

	v = url.Values{"period": {"today"}}
	f = parse(v, "default utc")
	wantStart(f, "default utc", "2026-12-16T00:00:00Z")
	if f.TZ != "UTC" {
		t.Fatalf("default utc: TZ = %q, want UTC", f.TZ)
	}

	v = url.Values{"period": {"month"}, "tz": {"Asia/Shanghai"}}
	f = parse(v, "shanghai month")
	wantStart(f, "shanghai month", "2026-11-30T16:00:00Z")

	v = url.Values{"period": {"7d"}, "tz": {"Asia/Shanghai"}}
	f = parse(v, "shanghai 7d")
	wantStart(f, "shanghai 7d", "2026-12-09T16:00:00Z")

	// Custom windows parse RFC3339 with any offset and normalize to exact
	// UTC bounds, with or without a display timezone.
	v = url.Values{"period": {"custom"}, "start": {"2026-12-01T08:00:00+08:00"}, "end": {"2026-12-15T00:00:00Z"}, "tz": {"Asia/Shanghai"}}
	f = parse(v, "custom +08:00")
	wantStart(f, "custom +08:00", "2026-12-01T00:00:00Z")
	wantEnd := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if !f.End.Equal(wantEnd) {
		t.Fatalf("custom +08:00: End = %s, want %s", f.End.UTC().Format(time.RFC3339Nano), wantEnd)
	}
	v = url.Values{"period": {"custom"}, "start": {"2026-12-01T00:00:00Z"}, "end": {"2026-12-15T00:00:00Z"}}
	f = parse(v, "custom Z")
	wantStart(f, "custom Z", "2026-12-01T00:00:00Z")
	if !f.End.Equal(wantEnd) {
		t.Fatalf("custom Z: End = %s, want %s", f.End.UTC().Format(time.RFC3339Nano), wantEnd)
	}
}

func TestFilterQueryTimezoneSQL(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 30, 0, 0, time.UTC)

	v := url.Values{"group": {"hour"}, "tz": {"Asia/Shanghai"}}
	f, err := parseFilter(v, now)
	if err != nil {
		t.Fatal(err)
	}
	sql, args := f.query()
	if !strings.Contains(sql, "AT TIME ZONE $4") {
		t.Fatalf("tz query should bind the timezone as $4:\n%s", sql)
	}
	if len(args) != 4 || args[3] != "Asia/Shanghai" {
		t.Fatalf("tz query args = %v, want the timezone bound at index 3", args)
	}

	v = url.Values{"group": {"hour"}}
	f, err = parseFilter(v, now)
	if err != nil {
		t.Fatal(err)
	}
	sql, args = f.query()
	if !strings.Contains(sql, "AT TIME ZONE 'UTC'") {
		t.Fatalf("default query should keep the fixed UTC expression:\n%s", sql)
	}
	if len(args) != 3 {
		t.Fatalf("default query carries %d args, want 3", len(args))
	}

	v = url.Values{"group": {"domain"}, "tz": {"Asia/Shanghai"}}
	f, err = parseFilter(v, now)
	if err != nil {
		t.Fatal(err)
	}
	sql, args = f.query()
	if strings.Contains(sql, "$4") {
		t.Fatalf("non-time group must not bind an unused tz parameter:\n%s", sql)
	}
	if len(args) != 3 {
		t.Fatalf("non-time group carries %d args, want 3", len(args))
	}
}
