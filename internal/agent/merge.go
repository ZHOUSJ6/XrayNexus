package agent

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"xraynexus/internal/meter"
)

// During a graceful configuration switch the supervisor runs the new Xray
// process alongside the draining old one, so the collector briefly receives
// batches from two registries whose epochs, sequences, flow IDs and mux
// carriers are independent. The merger folds both streams into one: a single
// unified epoch, one strictly consecutive sequence, one flow ID space and one
// carrier space. Every emitted batch upholds the central invariants (see
// internal/central delta.go): live flows never vanish or regress, new flow
// IDs are strictly consecutive, counters are monotonic and byte totals equal
// the exact sum of the sources. The central service needs no changes at all.

var errBadBatch = errors.New("invalid source batch sequence")

// flowOwner maps a unified flow ID back to the Xray process and its local ID.
type flowOwner struct {
	epoch   string
	localID int64
}

// sourceState is the last committed view of one Xray process.
type sourceState struct {
	lastSeq     int64
	lastSkipped int64
	lastHeard   time.Time
	policy      string
	// flows holds live flows keyed by LOCAL flow ID; values are the last
	// committed unified samples (unified ID, remapped carrier, Ended == 0).
	flows    map[int64]meter.Sample
	carriers map[int64]int64
	// dropped holds local flow IDs skipped at the MaxFlows capacity cap so
	// their later samples are silently ignored without re-counting skipped
	// or consuming unified IDs. Entries are released once the flow ends.
	dropped map[int64]bool
}

type merger struct {
	mu          sync.Mutex
	dir         *os.File
	now         func() time.Time
	staleAfter  time.Duration
	epoch       string
	seq         int64
	nextID      int64
	nextCarrier int64
	lastAt      int64
	skipped     int64
	policy      string
	// newestEpoch is the source epoch most recently introduced; its policy
	// hash wins so a draining old Xray never flips the reported policy back.
	newestEpoch string
	sources     map[string]*sourceState
	owners      map[int64]flowOwner
}

type persistedSource struct {
	LastSeq     int64                  `json:"last_seq"`
	LastSkipped int64                  `json:"last_skipped"`
	Policy      string                 `json:"policy,omitempty"`
	Flows       map[int64]meter.Sample `json:"flows,omitempty"`
	Carriers    map[int64]int64        `json:"carriers,omitempty"`
	Dropped     []int64                `json:"dropped,omitempty"`
}

type persistedMerger struct {
	Epoch       string                     `json:"epoch"`
	Seq         int64                      `json:"seq"`
	NextID      int64                      `json:"next_id"`
	NextCarrier int64                      `json:"next_carrier"`
	LastAt      int64                      `json:"last_at"`
	Skipped     int64                      `json:"skipped"`
	Policy      string                     `json:"policy,omitempty"`
	NewestEpoch string                     `json:"newest_epoch,omitempty"`
	Sources     map[string]persistedSource `json:"sources,omitempty"`
}

func newMerger() *merger {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return &merger{
		now:        time.Now,
		staleAfter: 6 * time.Second,
		epoch:      hex.EncodeToString(raw[:]),
		sources:    make(map[string]*sourceState),
		owners:     make(map[int64]flowOwner),
	}
}

// openMerger restores the unified stream state from the locked queue directory
// so restarting the agent while Xray keeps running preserves the unified epoch,
// sequence and live-flow mapping without double-counting active streams.
func openMerger(dir *os.File) (*merger, error) {
	m := newMerger()
	m.dir = dir
	if dir == nil {
		return m, nil
	}
	entries, err := os.ReadDir(dir.Name())
	if err != nil {
		return nil, err
	}
	for _, f := range entries {
		if strings.HasPrefix(f.Name(), ".merger-") && f.Type().IsRegular() {
			if err := os.Remove(filepath.Join(dir.Name(), f.Name())); err != nil {
				return nil, err
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir.Name(), "merger.json"))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var saved persistedMerger
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, err
	}
	if len(saved.Epoch) != 32 || saved.Seq < 0 || saved.NextID < 0 || saved.NextCarrier < 0 || saved.Skipped < 0 {
		return nil, errors.New("corrupt merger state")
	}
	now := m.now()
	m.epoch = saved.Epoch
	m.seq = saved.Seq
	m.nextID = saved.NextID
	m.nextCarrier = saved.NextCarrier
	m.lastAt = saved.LastAt
	m.skipped = saved.Skipped
	m.policy = saved.Policy
	m.newestEpoch = saved.NewestEpoch
	for epoch, ps := range saved.Sources {
		st := &sourceState{
			lastSeq:     ps.LastSeq,
			lastSkipped: ps.LastSkipped,
			lastHeard:   now,
			policy:      ps.Policy,
			flows:       make(map[int64]meter.Sample, len(ps.Flows)),
			carriers:    make(map[int64]int64, len(ps.Carriers)),
			dropped:     make(map[int64]bool, len(ps.Dropped)),
		}
		for localID, sample := range ps.Flows {
			st.flows[localID] = sample
			m.owners[sample.ID] = flowOwner{epoch: epoch, localID: localID}
		}
		for localC, unifiedC := range ps.Carriers {
			st.carriers[localC] = unifiedC
		}
		for _, id := range ps.Dropped {
			st.dropped[id] = true
		}
		m.sources[epoch] = st
	}
	return m, nil
}

func stageMergerFile(dir *os.File, state persistedMerger) (string, error) {
	data, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	temp, err := os.CreateTemp(dir.Name(), ".merger-")
	if err != nil {
		return "", err
	}
	name := temp.Name()
	if _, err = temp.Write(data); err == nil {
		err = temp.Sync()
	}
	if e := temp.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// Ingest atomically merges an incoming Xray batch into the unified stream,
// encodes it, and calls push(encoded). If push returns an error (e.g. ENOSPC
// or errFull), NO committed merger state is mutated so the Xray can safely
// retry the exact same batch later. Holding m.mu across push also guarantees
// strict FIFO seq ordering in the disk queue when two Xray processes post
// concurrently.
//
// Return values:
//   - errBadBatch (400): out-of-order or regressing counters from one source
//   - push's error (503): storage failed; caller withholds 204
//   - nil: either committed or an idempotent duplicate (b.Seq == src.lastSeq)
func (m *merger) ingest(b meter.Batch, push func([]byte) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()

	src, exists := m.sources[b.Epoch]
	if exists {
		// Liveness heartbeat first, deliberately not part of the committed
		// state below: a source retrying the same batch through a prolonged
		// ENOSPC must never be falsely reaped.
		src.lastHeard = now
		if b.Seq == src.lastSeq {
			return nil // idempotent duplicate; never re-push
		}
		if b.Seq != src.lastSeq+1 || b.Skipped < src.lastSkipped {
			return errBadBatch
		}
		present := make(map[int64]bool, len(b.Flows))
		for _, s := range b.Flows {
			present[s.ID] = true
			if src.dropped[s.ID] {
				continue
			}
			prev, ok := src.flows[s.ID]
			if !ok {
				continue
			}
			candLabels := s.Labels
			if s.Carrier > 0 {
				mapped, ok := src.carriers[s.Carrier]
				if !ok {
					return errBadBatch
				}
				candLabels.Carrier = mapped
			}
			if prev.Labels != candLabels || prev.Started != s.Started ||
				prev.Up > s.Up || prev.Down > s.Down || prev.Partial && !s.Partial {
				return errBadBatch
			}
		}
		for localID := range src.flows {
			if !present[localID] {
				return errBadBatch // a live flow silently vanished
			}
		}
	} else if b.Seq < 1 {
		return errBadBatch
	}

	// Candidate values, committed only after push succeeds.
	outAt := max(b.At, m.lastAt)
	outSeq := m.seq + 1
	outSkipped := m.skipped
	if exists {
		outSkipped += b.Skipped - src.lastSkipped
	} else if b.Seq == 1 {
		outSkipped += b.Skipped
	} // else: the agent restarted while this Xray kept running; its earlier
	// drops are unknown to this merger, so keep the unified baseline as-is.

	outPolicy, candNewest := m.policy, m.newestEpoch
	if !exists || b.Epoch == m.newestEpoch {
		candNewest = b.Epoch
		outPolicy = b.Policy
	}

	// Continuing and cached flows first: a brand-new flow may be dropped at
	// the capacity cap, a live one never.
	outFlows := make([]meter.Sample, 0, len(b.Flows)+len(m.owners))
	var reapedEpochs []string
	var reapedOwners []int64
	for otherEpoch, other := range m.sources {
		if otherEpoch == b.Epoch {
			continue
		}
		if now.Sub(other.lastHeard) > m.staleAfter {
			// The process stopped reporting: close its flows so central
			// releases them instead of holding them live forever.
			reapedEpochs = append(reapedEpochs, otherEpoch)
			if otherEpoch == candNewest {
				candNewest = b.Epoch
				outPolicy = b.Policy
			}
			for _, sample := range other.flows {
				closed := sample
				closed.Ended = outAt
				closed.Partial = true
				closed.CanDisconnect = false
				outFlows = append(outFlows, closed)
				reapedOwners = append(reapedOwners, sample.ID)
			}
			continue
		}
		for _, sample := range other.flows {
			outFlows = append(outFlows, sample)
		}
	}

	candNextID, candNextCarrier := m.nextID, m.nextCarrier
	var srcCarriers map[int64]int64
	newCarriers := make(map[int64]int64)
	nextSrcFlows := make(map[int64]meter.Sample)
	nextSrcDropped := make(map[int64]bool)
	wasDropped := make(map[int64]bool)
	if exists {
		srcCarriers = src.carriers
		for id := range src.dropped {
			wasDropped[id] = true
			nextSrcDropped[id] = true
		}
	}
	var removedOwners []int64
	addedOwners := make(map[int64]flowOwner)

	// First pass over b.Flows: flows already tracked for this source.
	for _, s := range b.Flows {
		if wasDropped[s.ID] {
			// Already skipped at the cap: every later sample of the flow,
			// including its end, stays silent. Release the entry once the
			// flow ends so the map cannot grow unboundedly.
			if s.Ended != 0 {
				delete(nextSrcDropped, s.ID)
			}
			continue
		}
		if !exists {
			continue
		}
		prev, ok := src.flows[s.ID]
		if !ok {
			continue
		}
		sample := s
		sample.ID = prev.ID
		sample.Carrier = prev.Carrier
		outFlows = append(outFlows, sample)
		if sample.Ended == 0 {
			nextSrcFlows[s.ID] = sample
		} else {
			removedOwners = append(removedOwners, prev.ID)
		}
	}

	// Second pass: brand-new flows, capped by MaxFlows.
	for _, s := range b.Flows {
		if wasDropped[s.ID] {
			continue
		}
		if exists {
			if _, tracked := src.flows[s.ID]; tracked {
				continue
			}
		}
		if len(outFlows) >= meter.MaxFlows {
			outSkipped++
			if s.Ended == 0 {
				nextSrcDropped[s.ID] = true
			}
			continue
		}
		candNextID++
		sample := s
		sample.ID = candNextID
		if s.Carrier > 0 {
			if mapped, ok := srcCarriers[s.Carrier]; ok {
				sample.Carrier = mapped
			} else if mapped, ok := newCarriers[s.Carrier]; ok {
				sample.Carrier = mapped
			} else {
				candNextCarrier++
				newCarriers[s.Carrier] = candNextCarrier
				sample.Carrier = candNextCarrier
			}
		}
		outFlows = append(outFlows, sample)
		if sample.Ended == 0 {
			nextSrcFlows[s.ID] = sample
			addedOwners[candNextID] = flowOwner{epoch: b.Epoch, localID: s.ID}
		}
	}

	sort.Slice(outFlows, func(i, j int) bool { return outFlows[i].ID < outFlows[j].ID })
	out := meter.Batch{Policy: outPolicy, Epoch: m.epoch, Seq: outSeq, At: outAt, Skipped: outSkipped, Flows: outFlows}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return err
	}
	// Stage the post-commit merger snapshot BEFORE pushing the batch so an
	// ENOSPC failure stops here without queuing an unrecorded frame, and the
	// final rename after push needs no new disk blocks.
	var staged string
	if m.dir != nil {
		reaped := make(map[string]bool, len(reapedEpochs))
		for _, ep := range reapedEpochs {
			reaped[ep] = true
		}
		savedSources := make(map[string]persistedSource, len(m.sources)+1)
		for ep, st := range m.sources {
			if ep == b.Epoch || reaped[ep] {
				continue
			}
			var dropped []int64
			for id := range st.dropped {
				dropped = append(dropped, id)
			}
			savedSources[ep] = persistedSource{
				LastSeq:     st.lastSeq,
				LastSkipped: st.lastSkipped,
				Policy:      st.policy,
				Flows:       st.flows,
				Carriers:    st.carriers,
				Dropped:     dropped,
			}
		}
		mergedCarriers := make(map[int64]int64, len(srcCarriers)+len(newCarriers))
		for k, v := range srcCarriers {
			mergedCarriers[k] = v
		}
		for k, v := range newCarriers {
			mergedCarriers[k] = v
		}
		var dropped []int64
		for id := range nextSrcDropped {
			dropped = append(dropped, id)
		}
		savedSources[b.Epoch] = persistedSource{
			LastSeq:     b.Seq,
			LastSkipped: b.Skipped,
			Policy:      b.Policy,
			Flows:       nextSrcFlows,
			Carriers:    mergedCarriers,
			Dropped:     dropped,
		}
		var err error
		staged, err = stageMergerFile(m.dir, persistedMerger{
			Epoch:       m.epoch,
			Seq:         outSeq,
			NextID:      candNextID,
			NextCarrier: candNextCarrier,
			LastAt:      outAt,
			Skipped:     outSkipped,
			Policy:      outPolicy,
			NewestEpoch: candNewest,
			Sources:     savedSources,
		})
		if err != nil {
			return err
		}
		defer os.Remove(staged)
	}

	// Encode appends one newline; trim it so queued bytes match the framing
	// internal/meter produces and label bytes stay verbatim.
	if err := push(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})); err != nil {
		return err // storage failed; committed state untouched, safe to retry
	}
	if staged != "" {
		if err := os.Rename(staged, filepath.Join(m.dir.Name(), "merger.json")); err != nil {
			return err
		}
		_ = m.dir.Sync()
	}

	// Commit.
	m.seq = outSeq
	m.nextID = candNextID
	m.nextCarrier = candNextCarrier
	m.lastAt = outAt
	m.skipped = outSkipped
	m.policy = outPolicy
	m.newestEpoch = candNewest
	for _, epoch := range reapedEpochs {
		delete(m.sources, epoch)
	}
	for _, id := range reapedOwners {
		delete(m.owners, id)
	}
	if !exists {
		src = &sourceState{carriers: make(map[int64]int64)}
		m.sources[b.Epoch] = src
	}
	src.lastSeq = b.Seq
	src.lastSkipped = b.Skipped
	src.lastHeard = now
	src.policy = b.Policy
	src.flows = nextSrcFlows
	src.dropped = nextSrcDropped
	for local, unified := range newCarriers {
		src.carriers[local] = unified
	}
	for _, id := range removedOwners {
		delete(m.owners, id)
	}
	for id, owner := range addedOwners {
		m.owners[id] = owner
	}
	return nil
}

// translateDisconnects filters and maps central disconnect commands (addressed
// by unified epoch & unified flow ID) to the specific source Xray epoch and
// its local flow ID. Commands for other epochs or unknown flows are dropped.
func (m *merger) translateDisconnects(sourceEpoch string, cmds []meter.Disconnect) []meter.Disconnect {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []meter.Disconnect
	for _, cmd := range cmds {
		if cmd.Epoch != m.epoch {
			continue
		}
		owner, ok := m.owners[cmd.ID]
		if ok && owner.epoch == sourceEpoch {
			out = append(out, meter.Disconnect{Epoch: sourceEpoch, ID: owner.localID, Expires: cmd.Expires})
		}
	}
	return out
}
