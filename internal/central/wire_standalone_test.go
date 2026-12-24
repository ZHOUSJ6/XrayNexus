//go:build standalone

package central

import (
	"strings"
	"testing"
	"time"
	"xraynexus/internal/meter"
	"xraynexus/internal/supervisor"
)

func TestLocalDeltaAndDirectory(t *testing.T) {
	f := newLocalFixture(t)
	b := meter.Batch{Epoch: strings.Repeat("d", 32), Seq: 1, At: time.Now().UnixMilli(), Flows: []meter.Sample{{ID: 1, Started: time.Now().UnixMilli() - 100, Labels: meter.Labels{Network: "tcp"}, Up: 24, Down: 7}}}
	path := "/api/v2/batches"
	if f.call(path, b, 200).Header().Get(meter.DeltaHeader) != meter.DeltaV1 {
		t.Fatal("no negotiation")
	}
	next := b
	next.Seq++
	next.At++
	next.Flows = append([]meter.Sample(nil), b.Flows...)
	next.Flows[0].Down += 91
	next.Flows[0].Ended = next.At
	d, _ := meter.Difference(b, next)
	f.call(path, d, 200, meter.DeltaHeader, meter.DeltaV1)
	f.call(path, d, 409, meter.DeltaHeader, meter.DeltaV1)
	f.call(path, next, 200)
	var up, down int
	if err := f.db.QueryRow("SELECT sum(uplink),sum(downlink) FROM traffic_node_hour").Scan(&up, &down); err != nil || up != 24 || down != 98 {
		t.Fatal(up, down, err)
	}
	r := supervisor.Report{State: "running", Fingerprint: strings.Repeat("f", 64), Clients: []supervisor.ClientBinding{{InboundTag: "vless", Protocol: "vless", UserID: localSubject}}}
	path = "/api/v2/control"
	res := f.call(path, r, 200)
	job := localDecodeTest[supervisor.Job](t, res)
	if res.Header().Get("X-Nexus-Directory") != "stored" || job.Policy == nil {
		t.Fatal("missing directory ack")
	}
	r.Clients = nil
	f.call(path, r, 204, "X-Nexus-Directory", "cached", "X-Nexus-Policy", job.Policy.Hash())
	var count int
	if err := f.db.QueryRow("SELECT count(*) FROM node_clients").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	r.Fingerprint = strings.Repeat("1", 64)
	f.call(path, r, 409, "X-Nexus-Directory", "cached")
}
