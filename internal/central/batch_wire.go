package central

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"xraynexus/internal/meter"
)

// Both limits apply even if the body is chunked or contains concatenated
// gzip members. Reading to EOF also checks the trailer before accepting data.
func decodeFrame(w http.ResponseWriter, r *http.Request) (meter.Batch, *meter.Delta, bool) {
	var b meter.Batch
	var body io.Reader = http.MaxBytesReader(w, r.Body, meter.MaxBody)
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return b, nil, false
		}
		defer gz.Close()
		body = http.MaxBytesReader(w, gz, meter.MaxBody)
	default:
		return b, nil, false
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	switch r.Header.Get(meter.DeltaHeader) {
	case "":
		ok := dec.Decode(&b) == nil && dec.Decode(new(any)) == io.EOF && b.Validate(time.Now()) == nil
		return b, nil, ok
	case meter.DeltaV1:
		var d meter.Delta
		if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF {
			return b, nil, false
		}
		head, ok := d.Header(time.Now())
		return head, &d, ok
	default:
		return b, nil, false
	}
}

// The transaction has already locked the node. In particular an ACK lost
// after commit can't apply increments twice: retry with the full snapshot
// and use the existing canonical receipt check.
func expandFrame(prev cursor, d *meter.Delta) (meter.Batch, [32]byte, error) {
	if prev.Epoch != d.Epoch || prev.Seq+1 != d.Seq || len(prev.Live) > meter.MaxFlows {
		return meter.Batch{}, [32]byte{}, errSequence
	}
	live := make([]meter.Sample, len(prev.Live))
	for i := range prev.Live {
		live[i] = prev.Live[i].Sample
	}
	b, ok := d.Expand(live, time.Now())
	if !ok {
		return meter.Batch{}, [32]byte{}, errSequence
	}
	sum := b.Digest()
	if !bytes.Equal(sum[:], d.Digest) {
		return meter.Batch{}, [32]byte{}, errConflict
	}
	return b, sum, nil
}
