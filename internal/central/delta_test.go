package central

import (
	"testing"
	"time"
	"xraynexus/internal/classify"
	"xraynexus/internal/meter"
)

var testRules, _ = classify.Compile(classify.Defaults(), nil, nil)

func TestCrossMinuteCounter(t *testing.T) {
	start := time.Date(2024, 2, 29, 23, 59, 59, 100000000, time.UTC)
	var prev cursor
	var starts, bytes int64
	for i, n := range []int64{100, 180, 180, 250} {
		sample := meter.Sample{ID: 1, Started: start.UnixMilli(), Down: n, Labels: meter.Labels{Source: "2001:db8::1", Domain: "api.openai.com", Network: "tcp"}}
		at := start.Add(time.Duration(i) * time.Second).UnixMilli()
		if i == 3 {
			sample.Ended = at
		}
		b := meter.Batch{Epoch: "00112233445566778899aabbccddeeff", Seq: int64(i + 1), At: at, Flows: []meter.Sample{sample}}
		if err := b.Validate(time.Now()); err != nil {
			t.Fatal(err)
		}
		next, err := advance(prev, b, testRules)
		if err != nil {
			t.Fatal(err)
		}
		if next.Down != []int64{100, 80, 0, 70}[i] {
			t.Fatal(next.Down)
		}
		for d, f := range next.Facts {
			if d.Category != "AI 服务" || d.Service != "OpenAI" || d.Bucket.Day() != []int{29, 1, 1, 1}[i] {
				t.Fatal(d)
			}
			starts += f.Starts
			bytes += f.Down
		}
		prev = next.cursor
	}
	if len(prev.Live) != 0 || starts != 1 || bytes != 250 {
		t.Fatal("reconciliation", starts, bytes)
	}
	if testRules.Match("notopenai.com", "").Category != "" {
		t.Fatal("invalid suffix boundary")
	}
}
func TestAdvanceDiscontinuities(t *testing.T) {
	before := cursor{Epoch: "a", Seq: 1, LastID: 1, Seen: time.UnixMilli(1000), Live: []liveFlow{{Sample: meter.Sample{ID: 1, Started: 1, Up: 40}}}}
	b := meter.Batch{Epoch: "a", Seq: 2, At: 8000, Skipped: 7, Flows: []meter.Sample{{ID: 1, Started: 1, Up: 44}}}
	got, err := advance(before, b, testRules)
	if err != nil || got.Up != 4 || got.Gaps["capacity"] != 7 || got.Gaps["interval_ms"] != 7000 {
		t.Fatal(got, err)
	}
	for d := range got.Facts {
		if !d.Partial {
			t.Fatal("unmarked imprecise interval")
		}
	}
	b.Flows[0].Up = 39
	if _, err := advance(before, b, testRules); err != errSequence {
		t.Fatal("decreasing counters")
	}
	b.Epoch = "b"
	b.Seq = 1
	got, err = advance(before, b, testRules)
	if err != nil || got.Up != 39 || got.Gaps["interrupted"] != 1 {
		t.Fatal("epoch reset", got, err)
	}
}
func TestAdvancePartialGapClassification(t *testing.T) {
	for _, tc := range []struct {
		name            string
		sample          meter.Sample
		wantInterrupted int64
		wantWriteError  int64
	}{
		// merger.go reaping a crashed draining core: a previously live flow
		// closes with Ended set, no new bytes and no cancellation.
		{"reaped crashed core", meter.Sample{ID: 1, Started: 1000, Ended: 2000, Up: 10, Down: 20, Partial: true}, 1, 0},
		{"write_error with new bytes", meter.Sample{ID: 1, Started: 1000, Ended: 2000, Up: 10, Down: 30, Partial: true}, 0, 1},
		{"write_error without end", meter.Sample{ID: 1, Started: 1000, Up: 10, Down: 30, Partial: true}, 0, 1},
		{"cancelled close", meter.Sample{ID: 1, Started: 1000, Ended: 2000, Up: 10, Down: 20, Cancelled: true, Partial: true}, 0, 1},
	} {
		before := cursor{Epoch: "a", Seq: 1, LastID: 1, Seen: time.UnixMilli(1500),
			Live: []liveFlow{{Sample: meter.Sample{ID: 1, Started: 1000, Up: 10, Down: 20}}}}
		b := meter.Batch{Epoch: "a", Seq: 2, At: 2000, Flows: []meter.Sample{tc.sample}}
		got, err := advance(before, b, testRules)
		if err != nil {
			t.Fatal(err)
		}
		if got.Gaps["interrupted"] != tc.wantInterrupted || got.Gaps["write_error"] != tc.wantWriteError {
			t.Fatalf("%s: gaps = %v, want interrupted=%d write_error=%d", tc.name, got.Gaps, tc.wantInterrupted, tc.wantWriteError)
		}
	}
}
