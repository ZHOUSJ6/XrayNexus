package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"xraynexus/internal/meter"
)

func fixture(n int) meter.Batch {
	b := meter.Batch{Epoch: strings.Repeat("c", 32), Seq: 1, At: time.Now().UnixMilli(), Policy: strings.Repeat("a", 32), Flows: []meter.Sample{}}
	for i := 1; i <= n; i++ {
		b.Flows = append(b.Flows, meter.Sample{Labels: meter.Labels{Source: "192.0.2.1", SourcePort: uint16(1000 + i), User: strings.Repeat("f", 32), Network: "tcp", Inbound: "vless-in", Outbound: "ss2022-out", Domain: fmt.Sprintf("example-%d.test", i), TargetPort: 443}, Started: b.At - 12000 + int64(i), ID: int64(i), CanDisconnect: true, Up: 221, Down: 52317})
	}
	return b
}
func unpack(t *testing.T, f frame) []byte {
	t.Helper()
	if !f.compressed {
		return f.body
	}
	gz, err := gzip.NewReader(bytes.NewReader(f.body))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func TestWireSavings(t *testing.T) {
	for _, n := range []int{100, 1922, 4096} {
		for _, active := range []int{0, 9, n} {
			prev := fixture(n)
			b := prev
			b.Seq++
			b.At += 1000
			b.Flows = append([]meter.Sample(nil), prev.Flows...)
			for i := 0; i < active; i++ {
				b.Flows[i].Down += int64(i*1367 + 15)
				b.Flows[i].Up += int64(i + 20)
			}
			raw, _ := json.Marshal(b)
			s := batchSender{base: prev}
			f := s.encode(raw, b)
			var d meter.Delta
			if !f.delta || json.Unmarshal(unpack(t, f), &d) != nil {
				t.Fatal("missing delta")
			}
			got, ok := d.Expand(prev.Flows, time.Now())
			if !ok || !reflect.DeepEqual(got, b) {
				t.Fatal("lossy delta")
			}
			t.Logf("%d flows / %d changed: %d -> %d bytes (%.2f%% smaller)", n, active, len(raw), len(f.body), 100-100*float64(len(f.body))/float64(len(raw)))
			if len(f.body)*10 > len(raw) || active == 0 && len(f.body) > 200 {
				t.Fatal("wire budget exceeded")
			}
			b.Seq = 900
			s.base.Seq = 899
			raw, _ = json.Marshal(b)
			f = s.encode(raw, b)
			if f.delta || !f.compressed || !bytes.Equal(unpack(t, f), raw) {
				t.Fatal("checkpoint")
			}
		}
	}
}

func TestWireNegotiationAndRecovery(t *testing.T) {
	q := openTestQueue(t, filepath.Join(t.TempDir(), "queue"), 1<<20)
	var count int
	var full []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		data, _ := io.ReadAll(r.Body)
		delta := r.Header.Get(meter.DeltaHeader) == meter.DeltaV1
		if delta != (count == 3 || count == 4 || count == 6) {
			t.Errorf("request %d delta=%v", count, delta)
		}
		if !delta && !bytes.Equal(data, full) {
			t.Error("full retry changed")
		}
		switch count {
		case 3: // committed but the acknowledgement was lost
			return
		case 4:
			w.WriteHeader(409)
			return
		case 6: // server downgraded
			w.WriteHeader(400)
			return
		}
		if count >= 2 && count <= 5 {
			w.Header().Set(meter.DeltaHeader, meter.DeltaV1)
		}
		var b meter.Batch
		json.Unmarshal(full, &b)
		json.NewEncoder(w).Encode(map[string]any{"seq": b.Seq, "epoch": b.Epoch, "disconnect": []meter.Disconnect{{ID: 1}}})
	}))
	defer srv.Close()
	a, err := New(q, srv.URL, "nx_"+strings.Repeat("a", 43))
	if err != nil {
		t.Fatal(err)
	}
	b := fixture(10)
	for seq := 1; seq <= 5; seq++ {
		b.Seq = int64(seq)
		b.At++
		b.Flows[0].Up++
		full, _ = json.Marshal(b)
		if err = q.Push(full); err != nil {
			t.Fatal(err)
		}
		if seq == 3 {
			if a.send(t.Context()) == nil || q.size == 0 || a.sender.base.Seq != 2 {
				t.Fatal("unacknowledged change advanced cursor")
			}
		}
		if err = a.send(t.Context()); err != nil || q.size != 0 || len(*a.commands.Load()) != 1 {
			t.Fatal(seq, err)
		}
	}
	if count != 8 {
		t.Fatal(count)
	}
}
