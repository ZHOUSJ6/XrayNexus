package meter

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"time"
)

// DeltaV1 is negotiated on a successful full snapshot. A delta always refers
// to the previous ACK in the same epoch, never to the last attempted send.
const DeltaHeader = "X-Nexus-Batch"
const DeltaV1 = "delta-v1"

type Delta struct {
	Epoch   string   `json:"e"`
	Seq     int64    `json:"s"`
	At      int64    `json:"t"`
	Skipped int64    `json:"k,omitempty"`
	Policy  string   `json:"p,omitempty"`
	Added   []Sample `json:"a,omitempty"`
	Changes []byte   `json:"c,omitempty"`
	Digest  []byte   `json:"h"`
}

// Digest matches the canonical content used by batch_receipts, including on
// retransmission as an uncompressed full frame after an ambiguous ACK.
func (b Batch) Digest() [32]byte {
	raw, _ := json.Marshal(b) // only strings, integers and booleans
	return sha256.Sum256(raw)
}

const (
	canDisconnect = 1 << iota
	cancelled
	partial
	ended
)

func flags(s Sample) uint64 {
	var f uint64
	if s.CanDisconnect {
		f |= canDisconnect
	}
	if s.Cancelled {
		f |= cancelled
	}
	if s.Partial {
		f |= partial
	}
	if s.Ended != 0 {
		f |= ended
	}
	return f
}

// Sorted surviving IDs form a prefix of the new snapshot. Each changed row
// encodes (number of unchanged live rows skipped, flags, up increment, down
// increment, optional end timestamp). New IDs include their labels once.
func Difference(prev, b Batch) (Delta, bool) {
	if prev.Epoch != b.Epoch || prev.Seq+1 != b.Seq || prev.Seq < 1 {
		return Delta{}, false
	}
	var buf []byte
	i, skip := 0, 0
	for _, old := range prev.Flows {
		if old.Ended != 0 {
			continue
		}
		if i >= len(b.Flows) {
			return Delta{}, false
		}
		s := b.Flows[i]
		i++
		if s == old {
			skip++
			continue
		}
		if s.ID != old.ID || s.Started != old.Started || s.Labels != old.Labels || s.Up < old.Up || s.Down < old.Down {
			return Delta{}, false
		}
		buf = binary.AppendUvarint(buf, uint64(skip)<<4|flags(s))
		buf = binary.AppendUvarint(buf, uint64(s.Up-old.Up))
		buf = binary.AppendUvarint(buf, uint64(s.Down-old.Down))
		if s.Ended != 0 {
			buf = binary.AppendUvarint(buf, uint64(s.Ended))
		}
		skip = 0
	}
	sum := b.Digest()
	return Delta{Epoch: b.Epoch, Seq: b.Seq, At: b.At, Policy: b.Policy, Skipped: b.Skipped, Added: b.Flows[i:], Changes: buf, Digest: sum[:]}, true
}

// Header lets the receiver locate and lock the matching durable cursor
// before decoding any references. No connection state lives in the HTTP tier.
func (d Delta) Header(now time.Time) (Batch, bool) {
	b := Batch{Epoch: d.Epoch, Seq: d.Seq, At: d.At, Policy: d.Policy, Skipped: d.Skipped, Flows: []Sample{}}
	return b, d.Seq > 1 && len(d.Digest) == sha256.Size && len(d.Added) <= MaxFlows && len(d.Changes) <= MaxFlows*32 && b.Validate(now) == nil
}

func (d Delta) Expand(live []Sample, now time.Time) (Batch, bool) {
	b, ok := d.Header(now)
	if !ok || len(live)+len(d.Added) > MaxFlows {
		return Batch{}, false
	}
	b.Flows = append(b.Flows, live...)
	rest := d.Changes
	read := func() (uint64, bool) {
		v, n := binary.Uvarint(rest)
		if n <= 0 {
			return 0, false
		}
		rest = rest[n:]
		return v, true
	}
	i := 0
	for len(rest) > 0 {
		tag, ok := read()
		if !ok || tag>>4 >= uint64(len(live)-i) {
			return Batch{}, false
		}
		i += int(tag >> 4)
		s := &b.Flows[i]
		i++
		up, ok1 := read()
		down, ok2 := read()
		if !ok1 || !ok2 || up > 1<<55 || down > 1<<55 {
			return Batch{}, false
		}
		s.Up += int64(up)
		s.Down += int64(down)
		s.CanDisconnect = tag&canDisconnect != 0
		s.Cancelled = tag&cancelled != 0
		s.Partial = tag&partial != 0
		if tag&ended != 0 {
			end, ok := read()
			if !ok || end == 0 || end > uint64(b.At) {
				return Batch{}, false
			}
			s.Ended = int64(end)
		}
	}
	b.Flows = append(b.Flows, d.Added...)
	return b, b.Validate(now) == nil
}
