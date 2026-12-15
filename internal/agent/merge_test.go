package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"xraynexus/internal/meter"
)

// policy builds a 32-character lowercase-hex policy hash for tests.
func policy(n int64) string { return fmt.Sprintf("%032x", n) }

// partial marks a sample as Partial=true, as a registry does after write errors.
func partial(s meter.Sample) meter.Sample {
	s.Partial = true
	return s
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) ms() int64               { return c.t.UnixMilli() }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// recorder validates every frame the merger queues and keeps the decoded
// batches in order. When full is set, push fails like a saturated disk.
type recorder struct {
	t       *testing.T
	clk     *fakeClock
	m       *merger
	full    bool
	pushes  int
	batches []meter.Batch
}

func (r *recorder) push(data []byte) error {
	r.pushes++
	if r.full {
		return errFull
	}
	var b meter.Batch
	if err := json.Unmarshal(data, &b); err != nil {
		r.t.Fatalf("queued frame does not decode: %v", err)
	}
	if err := b.Validate(r.clk.now()); err != nil {
		r.t.Fatalf("emitted batch fails Validate: %v", err)
	}
	r.batches = append(r.batches, b)
	return nil
}

func srcBatch(epoch string, seq, at, skipped int64, pol string, flows ...meter.Sample) meter.Batch {
	return meter.Batch{Policy: pol, Epoch: epoch, Seq: seq, At: at, Skipped: skipped, Flows: flows}
}

func mkFlow(id, started, up, down int64, domain string) meter.Sample {
	s := meter.Sample{ID: id, Started: started, Up: up, Down: down, CanDisconnect: true}
	s.Labels = meter.Labels{Network: "tcp", Inbound: "in", Outbound: "proxy", Domain: domain}
	return s
}

func endAt(s meter.Sample, ended int64) meter.Sample {
	s.Ended = ended
	s.CanDisconnect = false
	return s
}

// checkStream replays the emitted batches the way internal/central advance
// does: a single unified epoch, strictly consecutive seq, monotonic At and
// Skipped, live flows that never vanish or regress, strictly consecutive new
// unified IDs, and ended flows that never reappear.
func checkStream(t *testing.T, batches []meter.Batch) {
	t.Helper()
	if len(batches) == 0 {
		t.Fatal("no batches emitted")
	}
	live := map[int64]meter.Sample{}
	nextID := int64(0)
	var prevSeq, prevAt, prevSkipped int64
	for i, b := range batches {
		if b.Seq != prevSeq+1 {
			t.Fatalf("batch %d: seq %d, want %d", i, b.Seq, prevSeq+1)
		}
		if b.At < prevAt {
			t.Fatalf("batch %d: At %d regressed below %d", i, b.At, prevAt)
		}
		if b.Skipped < prevSkipped {
			t.Fatalf("batch %d: skipped %d regressed below %d", i, b.Skipped, prevSkipped)
		}
		prevSeq, prevAt, prevSkipped = b.Seq, b.At, b.Skipped
		seen := map[int64]bool{}
		var lastID int64
		for _, s := range b.Flows {
			if seen[s.ID] || s.ID <= lastID {
				t.Fatalf("batch %d: unified IDs not strictly ascending at %d", i, s.ID)
			}
			seen[s.ID] = true
			lastID = s.ID
			if prev, ok := live[s.ID]; ok {
				if prev.Labels != s.Labels || prev.Started != s.Started || prev.Up > s.Up || prev.Down > s.Down || prev.Partial && !s.Partial {
					t.Fatalf("batch %d: unified flow %d regressed: %+v -> %+v", i, s.ID, prev, s)
				}
				if s.Ended == 0 {
					live[s.ID] = s
				} else {
					delete(live, s.ID)
				}
				continue
			}
			if s.ID != nextID+1 {
				t.Fatalf("batch %d: new unified flow ID %d, want %d", i, s.ID, nextID+1)
			}
			nextID = s.ID
			if s.Ended == 0 {
				live[s.ID] = s
			}
		}
		for id := range live {
			if !seen[id] {
				t.Fatalf("batch %d: live flow %d vanished", i, id)
			}
		}
	}
	for _, b := range batches[1:] {
		if b.Epoch != batches[0].Epoch {
			t.Fatal("emitted batches mix unified epochs")
		}
	}
}

func finalStates(batches []meter.Batch) map[int64]meter.Sample {
	out := make(map[int64]meter.Sample)
	for _, b := range batches {
		for _, s := range b.Flows {
			out[s.ID] = s
		}
	}
	return out
}

// mergerSnapshot captures all committed merger state for equality checks.
type mergerSnapshot struct {
	seq, nextID, nextCarrier, lastAt, skipped int64
	policy, newestEpoch                       string
	owners                                    map[int64]flowOwner
	sources                                   map[string]sourceState
}

func (m *merger) snapshot() mergerSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := mergerSnapshot{
		seq: m.seq, nextID: m.nextID, nextCarrier: m.nextCarrier, lastAt: m.lastAt, skipped: m.skipped,
		policy: m.policy, newestEpoch: m.newestEpoch,
		owners:  make(map[int64]flowOwner, len(m.owners)),
		sources: make(map[string]sourceState, len(m.sources)),
	}
	for id, o := range m.owners {
		s.owners[id] = o
	}
	for epoch, st := range m.sources {
		c := sourceState{
			lastSeq: st.lastSeq, lastSkipped: st.lastSkipped, lastHeard: st.lastHeard, policy: st.policy,
			flows:    make(map[int64]meter.Sample, len(st.flows)),
			carriers: make(map[int64]int64, len(st.carriers)),
			dropped:  make(map[int64]bool, len(st.dropped)),
		}
		for id, f := range st.flows {
			c.flows[id] = f
		}
		for local, unified := range st.carriers {
			c.carriers[local] = unified
		}
		for id := range st.dropped {
			c.dropped[id] = true
		}
		s.sources[epoch] = c
	}
	return s
}

func TestMergerInterleavedDrainExactBytes(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(1_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"

	// T0: A (active) opens flow 1.
	aStart := clk.ms() - 50
	if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, aStart, 100, 200, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// T1: config switch — B starts flow 1 while A drains.
	clk.advance(time.Second)
	b1Start := clk.ms() - 30
	if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, b1Start, 50, 60, "b1.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// T2: A updates its flow.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochA, 2, clk.ms(), 0, policy(1), mkFlow(1, aStart, 300, 500, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// T3: B updates flow 1 and opens flow 2.
	clk.advance(time.Second)
	b2Start := clk.ms() - 10
	if err := m.ingest(srcBatch(epochB, 2, clk.ms(), 0, policy(2), mkFlow(1, b1Start, 150, 260, "b1.example"), mkFlow(2, b2Start, 10, 5, "b2.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// T4: A closes its flow.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochA, 3, clk.ms(), 0, policy(1), endAt(mkFlow(1, aStart, 300, 500, "a.example"), clk.ms())), rec.push); err != nil {
		t.Fatal(err)
	}
	// T5: B keeps flowing.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 3, clk.ms(), 0, policy(2), mkFlow(1, b1Start, 150, 260, "b1.example"), mkFlow(2, b2Start, 20, 8, "b2.example")), rec.push); err != nil {
		t.Fatal(err)
	}

	checkStream(t, rec.batches)
	if len(rec.batches) != 6 {
		t.Fatalf("emitted %d batches, want 6", len(rec.batches))
	}
	for _, b := range rec.batches {
		if b.Epoch != m.epoch {
			t.Fatal("emitted batch carries a foreign epoch")
		}
	}
	first := rec.batches[0].Flows
	if len(first) != 1 || first[0].ID != 1 || first[0].Up != 100 || first[0].Down != 200 || first[0].Labels.Domain != "a.example" {
		t.Fatalf("first emission = %+v", first)
	}
	second := rec.batches[1].Flows
	if len(second) != 2 || second[0].ID != 1 || second[0].Up != 100 || second[1].ID != 2 || second[1].Up != 50 || second[1].Labels.Domain != "b1.example" {
		t.Fatalf("draining A and active B not merged: %+v", second)
	}
	if got := rec.batches[3].Flows; len(got) != 3 || got[2].ID != 3 || got[2].Up != 10 {
		t.Fatalf("B's new flow not appended: %+v", got)
	}
	closed := rec.batches[4].Flows[0]
	if closed.ID != 1 || closed.Ended != rec.batches[4].At || closed.Up != 300 || closed.Down != 500 {
		t.Fatalf("A's flow not closed with its final bytes: %+v", closed)
	}
	if last := rec.batches[5].Flows; len(last) != 2 || last[0].ID != 2 {
		t.Fatalf("ended flow reappeared: %+v", last)
	}
	fs := finalStates(rec.batches)
	if fs[1].Up != 300 || fs[1].Down != 500 || fs[1].Ended == 0 || fs[1].Labels.Domain != "a.example" {
		t.Fatalf("A flow final = %+v", fs[1])
	}
	if fs[2].Up != 150 || fs[2].Down != 260 || fs[2].Ended != 0 || fs[2].Labels.Domain != "b1.example" {
		t.Fatalf("B flow 1 final = %+v", fs[2])
	}
	if fs[3].Up != 20 || fs[3].Down != 8 || fs[3].Ended != 0 || fs[3].Labels.Domain != "b2.example" {
		t.Fatalf("B flow 2 final = %+v", fs[3])
	}
	if up, down := fs[1].Up+fs[2].Up+fs[3].Up, fs[1].Down+fs[2].Down+fs[3].Down; up != 470 || down != 768 {
		t.Fatalf("total bytes = %d/%d, want 470/768", up, down)
	}
}

func TestMergerPushFailureRollback(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(2_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"

	batch1 := srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, clk.ms()-50, 100, 200, "a.example"))
	if err := m.ingest(batch1, rec.push); err != nil {
		t.Fatal(err)
	}
	batch2 := srcBatch(epochA, 2, clk.ms(), 0, policy(1), mkFlow(1, clk.ms()-50, 200, 300, "a.example"))
	batchB := srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-20, 50, 60, "b.example"))

	before := m.snapshot()
	rec.full = true
	if err := m.ingest(batch2, rec.push); !errors.Is(err, errFull) {
		t.Fatalf("want errFull, got %v", err)
	}
	if after := m.snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatal("failed push mutated committed state")
	}
	if len(rec.batches) != 1 {
		t.Fatal("failed push emitted a batch")
	}
	if err := m.ingest(batchB, rec.push); !errors.Is(err, errFull) {
		t.Fatalf("want errFull, got %v", err)
	}
	if after := m.snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatal("failed push for a new source mutated committed state")
	}

	rec.full = false
	if err := m.ingest(batch2, rec.push); err != nil {
		t.Fatal(err)
	}
	if err := m.ingest(batchB, rec.push); err != nil {
		t.Fatal(err)
	}
	checkStream(t, rec.batches)
	if len(rec.batches) != 3 {
		t.Fatalf("emitted %d batches, want 3", len(rec.batches))
	}
	if rec.batches[1].Seq != 2 || rec.batches[2].Seq != 3 {
		t.Fatal("retry did not resume at the exact expected seq")
	}
	pushes := rec.pushes
	if err := m.ingest(batch2, rec.push); err != nil {
		t.Fatal(err)
	}
	if rec.pushes != pushes || len(rec.batches) != 3 {
		t.Fatal("duplicate batch was re-pushed")
	}
	fs := finalStates(rec.batches)
	if fs[1].Up != 200 || fs[1].Down != 300 || fs[2].Up != 50 || fs[2].Down != 60 {
		t.Fatalf("bytes lost across the outage: %+v", fs)
	}
}

func TestMergerDisconnectRouting(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(3_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"

	aStart := clk.ms() - 50
	if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, aStart, 10, 20, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-30, 30, 40, "b.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// A owns unified 1 (local 1); B owns unified 2 (also local 1).
	expires := clk.ms() + 10_000
	cmds := []meter.Disconnect{
		{Epoch: m.epoch, ID: 1, Expires: expires},
		{Epoch: m.epoch, ID: 2, Expires: expires},
		{Epoch: policy(9), ID: 1, Expires: expires}, // foreign unified epoch
		{Epoch: m.epoch, ID: 99, Expires: expires},  // unknown unified flow
	}
	got := m.translateDisconnects(epochA, cmds)
	if len(got) != 1 || got[0].Epoch != epochA || got[0].ID != 1 || got[0].Expires != expires {
		t.Fatalf("A translation = %+v", got)
	}
	got = m.translateDisconnects(epochB, cmds)
	if len(got) != 1 || got[0].Epoch != epochB || got[0].ID != 1 || got[0].Expires != expires {
		t.Fatalf("B translation = %+v", got)
	}
	if other := m.translateDisconnects("source-c", cmds); len(other) != 0 {
		t.Fatalf("unknown source got commands: %+v", other)
	}
	// A closes its flow: unified 1 loses its owner and is no longer routed.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochA, 2, clk.ms(), 0, policy(1), endAt(mkFlow(1, aStart, 10, 20, "a.example"), clk.ms())), rec.push); err != nil {
		t.Fatal(err)
	}
	checkStream(t, rec.batches)
	if got := m.translateDisconnects(epochA, cmds); len(got) != 0 {
		t.Fatalf("ended flow still routed: %+v", got)
	}
	if got := m.translateDisconnects(epochB, cmds); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("B translation after A closed = %+v", got)
	}
}

func TestMergerMuxCarrierIsolation(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(4_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"
	mkMux := func(id, started, carrier int64, domain string) meter.Sample {
		s := mkFlow(id, started, 10, 20, domain)
		s.Carrier = carrier
		return s
	}

	aMuxStart := clk.ms() - 50
	aDirectStart := clk.ms() - 40
	if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkMux(1, aMuxStart, 1, "a-mux.example"), mkMux(4, aMuxStart, 1, "a-mux-same-batch.example"), mkFlow(2, aDirectStart, 5, 6, "a-direct.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	bMuxStart := clk.ms() - 50
	bDirectStart := clk.ms() - 40
	if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkMux(1, bMuxStart, 1, "b-mux.example"), mkFlow(2, bDirectStart, 7, 8, "b-direct.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochA, 2, clk.ms(), 0, policy(1), mkMux(1, aMuxStart, 1, "a-mux.example"), mkMux(4, aMuxStart, 1, "a-mux-same-batch.example"), mkFlow(2, aDirectStart, 9, 10, "a-direct.example"), mkMux(3, clk.ms()-50, 1, "a-mux2.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 2, clk.ms(), 0, policy(2), mkMux(1, bMuxStart, 1, "b-mux.example"), mkFlow(2, bDirectStart, 11, 12, "b-direct.example")), rec.push); err != nil {
		t.Fatal(err)
	}

	checkStream(t, rec.batches)
	carriers := map[string]int64{}
	for _, b := range rec.batches {
		for _, s := range b.Flows {
			switch s.Labels.Domain {
			case "a-mux.example", "a-mux-same-batch.example", "b-mux.example", "a-mux2.example":
				if s.Carrier == 0 {
					t.Fatalf("mux flow %s lost its carrier", s.Labels.Domain)
				}
				if prev, ok := carriers[s.Labels.Domain]; ok && prev != s.Carrier {
					t.Fatalf("mux flow %s carrier %d -> %d", s.Labels.Domain, prev, s.Carrier)
				}
				carriers[s.Labels.Domain] = s.Carrier
			case "a-direct.example", "b-direct.example":
				if s.Carrier != 0 {
					t.Fatalf("non-mux flow %s got carrier %d", s.Labels.Domain, s.Carrier)
				}
			}
		}
	}
	if carriers["a-mux.example"] == carriers["b-mux.example"] || carriers["a-mux.example"] == 0 || carriers["b-mux.example"] == 0 {
		t.Fatalf("carrier isolation broken: %+v", carriers)
	}
	if carriers["a-mux.example"] != carriers["a-mux2.example"] || carriers["a-mux.example"] != carriers["a-mux-same-batch.example"] {
		t.Fatalf("same-source carrier remapped: %+v", carriers)
	}
}

func TestMergerStaleSourceReapedAndENOSPCProtected(t *testing.T) {
	t.Run("stale source reaped", func(t *testing.T) {
		clk := &fakeClock{t: time.UnixMilli(5_000_000)}
		m := newMerger()
		m.now = clk.now
		rec := &recorder{t: t, clk: clk, m: m}
		epochA, epochB := "source-a", "source-b"

		if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, clk.ms()-50, 100, 200, "a.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Second)
		if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-30, 50, 60, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Second)
		if err := m.ingest(srcBatch(epochB, 2, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-1030, 55, 65, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		// A goes silent for 7 seconds while B keeps reporting.
		clk.advance(7 * time.Second)
		if err := m.ingest(srcBatch(epochB, 3, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-8030, 60, 70, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		closed := rec.batches[3].Flows[0]
		if closed.ID != 1 || closed.Ended != rec.batches[3].At || !closed.Partial || closed.CanDisconnect {
			t.Fatalf("A's flow not closed by the reaper: %+v", closed)
		}
		if closed.Up != 100 || closed.Down != 200 {
			t.Fatalf("reaped flow bytes changed: %+v", closed)
		}
		if _, ok := m.sources[epochA]; ok {
			t.Fatal("stale source not removed")
		}
		if len(m.owners) != 1 {
			t.Fatalf("owners = %+v", m.owners)
		}
		// B's next batch carries only its own flow.
		clk.advance(time.Second)
		if err := m.ingest(srcBatch(epochB, 4, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-9030, 65, 75, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		if last := rec.batches[4].Flows; len(last) != 1 || last[0].ID != 2 {
			t.Fatalf("ghost of the reaped flow survived: %+v", last)
		}
	})

	t.Run("ENOSPC retries keep the source fresh", func(t *testing.T) {
		clk := &fakeClock{t: time.UnixMilli(6_000_000)}
		m := newMerger()
		m.now = clk.now
		rec := &recorder{t: t, clk: clk, m: m}
		epochA, epochB := "source-a", "source-b"

		if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, clk.ms()-50, 100, 200, "a.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Second)
		if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-30, 50, 60, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		// Ten seconds of ENOSPC: both sources retry their pending batch
		// every second, refreshing lastHeard on every attempt.
		rec.full = true
		aRetry := srcBatch(epochA, 2, clk.ms(), 0, policy(1), mkFlow(1, clk.ms()-1050, 110, 210, "a.example"))
		bRetry := srcBatch(epochB, 2, clk.ms(), 0, policy(2), mkFlow(1, clk.ms()-30, 55, 65, "b.example"))
		for i := 0; i < 10; i++ {
			clk.advance(time.Second)
			if err := m.ingest(aRetry, rec.push); !errors.Is(err, errFull) {
				t.Fatalf("want errFull, got %v", err)
			}
			if err := m.ingest(bRetry, rec.push); !errors.Is(err, errFull) {
				t.Fatalf("want errFull, got %v", err)
			}
		}
		// Storage recovers; B posts first.
		rec.full = false
		clk.advance(time.Second)
		if err := m.ingest(bRetry, rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		if _, ok := m.sources[epochA]; !ok {
			t.Fatal("A falsely reaped during ENOSPC")
		}
		emitted := rec.batches[len(rec.batches)-1].Flows
		if len(emitted) != 2 || emitted[0].ID != 1 || emitted[0].Ended != 0 || emitted[0].Up != 100 {
			t.Fatalf("A's flow not preserved across the outage: %+v", emitted)
		}
		// A's retry now commits with its own bytes intact.
		clk.advance(time.Second)
		if err := m.ingest(aRetry, rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		fs := finalStates(rec.batches)
		if fs[1].Up != 110 || fs[1].Down != 210 || fs[1].Ended != 0 {
			t.Fatalf("A bytes lost across the outage: %+v", fs[1])
		}
		if fs[2].Up != 55 || fs[2].Down != 65 {
			t.Fatalf("B bytes wrong: %+v", fs[2])
		}
	})
}

func TestMergerClockSkewAndAgentRestartSeq(t *testing.T) {
	t.Run("clock skew stays monotonic", func(t *testing.T) {
		base := time.UnixMilli(7_000_000)
		clk := &fakeClock{t: base}
		m := newMerger()
		m.now = clk.now
		rec := &recorder{t: t, clk: clk, m: m}

		if err := m.ingest(srcBatch("source-a", 1, base.Add(500*time.Millisecond).UnixMilli(), 0, policy(1), mkFlow(1, base.UnixMilli(), 10, 20, "a.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		clk.advance(400 * time.Millisecond)
		if err := m.ingest(srcBatch("source-b", 1, clk.ms(), 0, policy(2), mkFlow(1, base.UnixMilli(), 30, 40, "b.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		wantAt := base.Add(500 * time.Millisecond).UnixMilli()
		if rec.batches[0].At != wantAt || rec.batches[1].At != wantAt {
			t.Fatalf("skewed At = %d then %d, want %d both times", rec.batches[0].At, rec.batches[1].At, wantAt)
		}
	})

	t.Run("agent restart accepts a running Xray", func(t *testing.T) {
		clk := &fakeClock{t: time.UnixMilli(8_000_000)}
		m := newMerger()
		m.now = clk.now
		rec := &recorder{t: t, clk: clk, m: m}

		if err := m.ingest(srcBatch("source-a", 42, clk.ms(), 7, policy(1), mkFlow(1, clk.ms()-1000, 10, 20, "a.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		clk.advance(time.Second)
		if err := m.ingest(srcBatch("source-a", 43, clk.ms(), 9, policy(1), mkFlow(1, clk.ms()-2000, 15, 25, "a.example")), rec.push); err != nil {
			t.Fatal(err)
		}
		checkStream(t, rec.batches)
		if rec.batches[0].Seq != 1 || rec.batches[0].Skipped != 0 {
			t.Fatalf("restart baseline = seq %d skipped %d", rec.batches[0].Seq, rec.batches[0].Skipped)
		}
		if rec.batches[1].Seq != 2 || rec.batches[1].Skipped != 2 {
			t.Fatalf("restart delta = seq %d skipped %d, want seq 2 skipped 2", rec.batches[1].Seq, rec.batches[1].Skipped)
		}
	})
}

func TestMergerPolicyPrefersNewestSource(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(9_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"

	aStart := clk.ms() - 50
	if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, aStart, 10, 20, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	bStart := clk.ms() - 30
	if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2), mkFlow(1, bStart, 30, 40, "b.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochA, 2, clk.ms(), 0, policy(1), mkFlow(1, aStart, 15, 25, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 2, clk.ms(), 0, policy(2), mkFlow(1, bStart, 35, 45, "b.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	checkStream(t, rec.batches)
	want := []string{policy(1), policy(2), policy(2), policy(2)}
	for i, b := range rec.batches {
		if b.Policy != want[i] {
			t.Fatalf("batch %d policy = %q, want %q", i, b.Policy, want[i])
		}
	}
	if m.newestEpoch != epochB || m.policy != policy(2) {
		t.Fatalf("newest = %q policy = %q", m.newestEpoch, m.policy)
	}
}

func TestMergerCapacityCapNoGaps(t *testing.T) {
	clk := &fakeClock{t: time.UnixMilli(10_000_000)}
	m := newMerger()
	m.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m}
	epochA, epochB := "source-a", "source-b"

	// A saturates the merger with MaxFlows-1 live flows.
	aFlows := make([]meter.Sample, 0, meter.MaxFlows-1)
	for i := int64(1); i < meter.MaxFlows; i++ {
		aFlows = append(aFlows, mkFlow(i, clk.ms()-1000, 1, 1, "a.example"))
	}
	if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), aFlows...), rec.push); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.batches[0].Flows); got != meter.MaxFlows-1 {
		t.Fatalf("first emission carries %d flows", got)
	}

	// B opens two flows: one fits exactly, one is capped and counted.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 1, clk.ms(), 0, policy(2),
		mkFlow(1, clk.ms()-30, 2, 2, "b-fit.example"),
		mkFlow(2, clk.ms()-30, 3, 3, "b-dropped.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.batches[1].Flows); got != meter.MaxFlows {
		t.Fatalf("second emission carries %d flows, want %d", got, meter.MaxFlows)
	}
	if rec.batches[1].Skipped != 1 {
		t.Fatalf("skipped = %d, want 1", rec.batches[1].Skipped)
	}

	// The dropped flow is silently ignored: no skipped re-count, no ID, no gap.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 2, clk.ms(), 0, policy(2),
		mkFlow(1, clk.ms()-1030, 4, 4, "b-fit.example"),
		mkFlow(2, clk.ms()-1030, 6, 6, "b-dropped.example"),
		mkFlow(3, clk.ms()-1030, 7, 7, "b-dropped2.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	if rec.batches[2].Skipped != 2 {
		t.Fatalf("skipped = %d, want 2", rec.batches[2].Skipped)
	}
	if len(rec.batches[2].Flows) != meter.MaxFlows {
		t.Fatalf("third emission carries %d flows", len(rec.batches[2].Flows))
	}
	for _, b := range rec.batches {
		for _, s := range b.Flows {
			if s.Labels.Domain == "b-dropped.example" || s.Labels.Domain == "b-dropped2.example" {
				t.Fatalf("capped flow leaked into the unified stream: %+v", s)
			}
		}
	}

	// The capped flow ends: its entry is released without any emission.
	clk.advance(time.Second)
	if err := m.ingest(srcBatch(epochB, 3, clk.ms(), 0, policy(2),
		mkFlow(1, clk.ms()-2030, 8, 8, "b-fit.example"),
		endAt(mkFlow(2, clk.ms()-2030, 6, 6, "b-dropped.example"), clk.ms()),
		mkFlow(3, clk.ms()-2030, 7, 7, "b-dropped2.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	checkStream(t, rec.batches)
	if rec.batches[3].Skipped != 2 {
		t.Fatalf("ended capped flow re-counted skipped: %d", rec.batches[3].Skipped)
	}
	dropped := m.sources[epochB].dropped
	if !dropped[3] || dropped[2] {
		t.Fatalf("dropped set after end = %+v", dropped)
	}
	fs := finalStates(rec.batches)
	if fs[meter.MaxFlows].Up != 8 || fs[meter.MaxFlows].Labels.Domain != "b-fit.example" {
		t.Fatalf("B's tracked flow = %+v", fs[meter.MaxFlows])
	}
}

func TestMergerRejectsBadSequences(t *testing.T) {
	epochA := "source-a"
	cases := []struct {
		name string
		bad  func(clk *fakeClock) meter.Batch
	}{
		{"sequence jumps", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 4, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 160, 260, "a.example")))
		}},
		{"sequence regresses", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 1, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 160, 260, "a.example")))
		}},
		{"skipped regresses", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 3, policy(1), partial(mkFlow(1, clk.ms()-1050, 160, 260, "a.example")))
		}},
		{"live flow vanishes", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1))
		}},
		{"uplink regresses", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 100, 260, "a.example")))
		}},
		{"downlink regresses", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 160, 200, "a.example")))
		}},
		{"partial reverts", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1), mkFlow(1, clk.ms()-1050, 160, 260, "a.example"))
		}},
		{"labels change", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 160, 260, "changed.example")))
		}},
		{"started changes", func(clk *fakeClock) meter.Batch {
			return srcBatch(epochA, 3, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-999, 160, 260, "a.example")))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := &fakeClock{t: time.UnixMilli(11_000_000)}
			m := newMerger()
			m.now = clk.now
			rec := &recorder{t: t, clk: clk, m: m}

			if err := m.ingest(srcBatch(epochA, 1, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-50, 100, 200, "a.example"))), rec.push); err != nil {
				t.Fatal(err)
			}
			clk.advance(time.Second)
			if err := m.ingest(srcBatch(epochA, 2, clk.ms(), 5, policy(1), partial(mkFlow(1, clk.ms()-1050, 150, 250, "a.example"))), rec.push); err != nil {
				t.Fatal(err)
			}
			before := m.snapshot()
			pushes := rec.pushes
			if err := m.ingest(tc.bad(clk), rec.push); !errors.Is(err, errBadBatch) {
				t.Fatalf("want errBadBatch, got %v", err)
			}
			if after := m.snapshot(); !reflect.DeepEqual(before, after) {
				t.Fatal("rejected batch mutated committed state")
			}
			if rec.pushes != pushes {
				t.Fatal("rejected batch was pushed")
			}
			// The stream still advances with a well-formed batch.
			clk.advance(time.Second)
			if err := m.ingest(srcBatch(epochA, 3, clk.ms(), 6, policy(1), partial(mkFlow(1, clk.ms()-2050, 160, 260, "a.example"))), rec.push); err != nil {
				t.Fatal(err)
			}
			checkStream(t, rec.batches)
			if last := rec.batches[len(rec.batches)-1]; last.Seq != 3 || last.Skipped != 6 {
				t.Fatalf("recovery batch = seq %d skipped %d", last.Seq, last.Skipped)
			}
		})
	}
}

func TestMergerRestartPersistence(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	clk := &fakeClock{t: time.UnixMilli(12_000_000)}
	m1, err := openMerger(dir)
	if err != nil {
		t.Fatal(err)
	}
	m1.now = clk.now
	rec := &recorder{t: t, clk: clk, m: m1}
	epochA := "source-a"
	aStart := clk.ms() - 50
	if err := m1.ingest(srcBatch(epochA, 1, clk.ms(), 0, policy(1), mkFlow(1, aStart, 500, 1000, "a.example")), rec.push); err != nil {
		t.Fatal(err)
	}
	// Simulate agent restart while Xray keeps running and closes flow 1.
	clk.advance(10 * time.Second)
	m2, err := openMerger(dir)
	if err != nil {
		t.Fatal(err)
	}
	m2.now = clk.now
	rec.m = m2
	if m2.epoch != m1.epoch || m2.seq != 1 {
		t.Fatalf("restored epoch/seq = %s/%d, want %s/1", m2.epoch, m2.seq, m1.epoch)
	}
	// Disconnect routing still works right after reload.
	got := m2.translateDisconnects(epochA, []meter.Disconnect{{Epoch: m2.epoch, ID: 1, Expires: clk.ms() + 5000}})
	if len(got) != 1 || got[0].Epoch != epochA || got[0].ID != 1 {
		t.Fatalf("post-restart disconnect = %+v", got)
	}
	if err := m2.ingest(srcBatch(epochA, 2, clk.ms(), 0, policy(1), endAt(mkFlow(1, aStart, 621, 1073, "a.example"), clk.ms())), rec.push); err != nil {
		t.Fatal(err)
	}
	checkStream(t, rec.batches)
	if len(rec.batches) != 2 || rec.batches[1].Epoch != m1.epoch || rec.batches[1].Seq != 2 {
		t.Fatalf("stream broke across restart: %+v", rec.batches)
	}
	fs := finalStates(rec.batches)
	if fs[1].Up != 621 || fs[1].Down != 1073 || fs[1].Ended == 0 {
		t.Fatalf("post-restart final flow = %+v", fs[1])
	}
}
