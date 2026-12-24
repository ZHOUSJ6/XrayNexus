package central

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
	"xraynexus/internal/meter"
)

func gzipFrame(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDeltaValidation(t *testing.T) {
	now := time.Now()
	first := meter.Sample{ID: 1, Started: now.UnixMilli() - 100, Labels: meter.Labels{Network: "tcp", Domain: "foo&bar.test"}, Up: 2, Down: 3, CanDisconnect: true}
	prev := meter.Batch{Epoch: strings.Repeat("a", 32), Seq: 1, At: now.UnixMilli() - 10, Flows: []meter.Sample{first}}
	for i := 2; i <= 5; i++ {
		s := first
		s.ID = int64(i)
		prev.Flows = append(prev.Flows, s)
	}
	prev.Flows[1].Ended = prev.At
	b := prev
	b.Seq++
	b.At++
	b.Skipped++
	b.Policy = strings.Repeat("b", 32)
	b.Flows = []meter.Sample{first, prev.Flows[2], prev.Flows[3], prev.Flows[4], first}
	b.Flows[1].Up += 1 << 45
	b.Flows[1].Partial = true
	b.Flows[1].CanDisconnect = false
	b.Flows[3].Ended = b.At
	b.Flows[3].Cancelled = true
	b.Flows[3].Down += 90
	b.Flows[4].ID = 6
	b.Flows[4].Network = "udp"
	d, ok := meter.Difference(prev, b)
	if !ok {
		t.Fatal("no delta")
	}
	raw, _ := json.Marshal(d)
	compressed := gzipFrame(t, raw)
	read := func(data []byte) (meter.Batch, *meter.Delta, bool) {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(data))
		r.Header.Set(meter.DeltaHeader, meter.DeltaV1)
		r.Header.Set("Content-Encoding", "gzip")
		return decodeFrame(httptest.NewRecorder(), r)
	}
	head, patch, ok := read(compressed)
	if !ok || head.Seq != b.Seq {
		t.Fatal("bad frame")
	}
	base := cursor{Epoch: prev.Epoch, Seq: prev.Seq}
	for _, s := range prev.Flows {
		if s.Ended == 0 {
			base.Live = append(base.Live, liveFlow{Sample: s})
		}
	}
	got, sum, err := expandFrame(base, patch)
	if err != nil || sum != b.Digest() || !reflect.DeepEqual(got, b) {
		t.Fatal("incorrect reconstruction", err)
	}
	for _, bad := range [][]byte{compressed[:len(compressed)-1], gzipFrame(t, append(raw, '{')), gzipFrame(t, append(raw, bytes.Repeat([]byte{' '}, meter.MaxBody)...))} {
		if _, _, ok := read(bad); ok {
			t.Fatal("invalid compressed input accepted")
		}
	}
	for _, bad := range [][]byte{nil, {0x80}, {1, 1}, {255, 127, 1, 1}, {8, 1, 2, 0}, bytes.Repeat([]byte{0xff}, 20)} {
		corrupt := d
		corrupt.Changes = bad
		if _, _, err = expandFrame(base, &corrupt); err == nil {
			t.Fatal("bad counters accepted")
		}
	}
	base.Live[0].Down++
	if _, _, err = expandFrame(base, &d); err == nil {
		t.Fatal("accepted stale base")
	}
	if _, _, err = expandFrame(cursor{}, &d); err == nil {
		t.Fatal("no baseline")
	}
}
