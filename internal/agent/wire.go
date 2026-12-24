package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"log"
	"time"

	"xraynexus/internal/meter"
)

// Owned by forward only. Losing this in-memory cache simply sends the next
// queued full snapshot; durable queue entries are never patches.
type batchSender struct {
	base                      meter.Batch
	gzip                      *gzip.Writer
	nextLog                   time.Time
	raw, wire, frames, deltas int64
}

type frame struct {
	body              []byte
	delta, compressed bool
}

func (s *batchSender) encode(raw []byte, b meter.Batch) frame {
	f := frame{body: raw}
	if s.base.Seq == 0 {
		return f
	} // old receiver or first contact
	// Periodic full checkpoints bound the lifetime of the delta chain.
	if b.Seq%900 != 0 && len(s.base.Flows) > 0 {
		if d, ok := meter.Difference(s.base, b); ok {
			if compact, err := json.Marshal(d); err == nil && len(compact) < len(raw) {
				f.body = compact
				f.delta = true
			}
		}
	}
	if len(f.body) >= 320 {
		var dst bytes.Buffer
		if s.gzip == nil {
			s.gzip, _ = gzip.NewWriterLevel(&dst, gzip.BestSpeed)
		} else {
			s.gzip.Reset(&dst)
		}
		_, err := s.gzip.Write(f.body)
		if closeErr := s.gzip.Close(); err == nil && closeErr == nil && dst.Len()+32 < len(f.body) {
			f.body = dst.Bytes()
			f.compressed = true
		}
	}
	return f
}

func (s *batchSender) acknowledged(raw int, f frame) {
	s.frames++
	if f.delta {
		s.deltas++
	}
	s.raw += int64(raw)
	s.wire += int64(len(f.body))
	now := time.Now()
	if s.nextLog.IsZero() {
		s.nextLog = now.Add(time.Minute)
	}
	if !now.Before(s.nextLog) {
		// Successful HTTP bodies only. Not a network-interface or billing counter.
		log.Printf("meter acknowledged frames=%d deltas=%d snapshot_bytes=%d body_bytes=%d", s.frames, s.deltas, s.raw, s.wire)
		s.frames, s.deltas, s.raw, s.wire = 0, 0, 0, 0
		s.nextLog = now.Add(time.Hour)
	}
}
