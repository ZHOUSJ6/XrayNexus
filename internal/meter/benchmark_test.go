package meter

import (
	"fmt"
	"testing"
)

// Isolate the forwarding callbacks from snapshot allocation and encoding.
// These microbenchmarks are not a proxy throughput measurement.
func BenchmarkAccounting(b *testing.B) {
	f := new(Flow)
	b.ReportAllocs()
	for b.Loop() {
		f.Upload(4096)
		f.Download(16384)
	}
}
func BenchmarkSnapshot(b *testing.B) {
	for _, size := range []int{16, 256, 4096} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			reg := New(nil, MaxFlows)
			for i := range size {
				f := reg.Start(Labels{Network: "tcp", Inbound: "local", Outbound: "direct", Domain: "api.openai.com", Source: fmt.Sprintf("2001:db8::%x", i+1), SourcePort: uint16(20000 + i), TargetPort: 443})
				f.Upload(4096)
				f.Download(65536)
			}
			b.ReportAllocs()
			for b.Loop() {
				if len(reg.capture().Flows) != size {
					b.Fatal("missing flow")
				}
			}
		})
	}
}
