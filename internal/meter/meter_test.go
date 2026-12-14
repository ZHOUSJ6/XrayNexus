package meter

import (
	"sync"
	"testing"
	"time"
)

func TestFlowIsolation(t *testing.T) {
	reg := New([]byte("0123456789abcdef0123456789abcdef"), 2)
	if reg.User("") != "" || reg.User("one") == reg.User("two") || New(nil, 2).User("login") != "" {
		t.Fatal("pseudonym boundary")
	}
	l := Labels{Network: "tcp", Source: "2001:db8::1"}
	a, b := reg.Start(l), reg.Start(l)
	if reg.Start(l) != nil {
		t.Fatal("expected full queue")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				a.Upload(3)
				b.Download(7)
			}
		})
	}
	for range 100 {
		reg.capture()
	}
	wg.Wait()
	a.End()
	a.End()
	batch := reg.capture()
	if err := batch.Validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	if batch.Skipped != 1 || batch.Flows[0].Up != 12000 || batch.Flows[1].Down != 28000 || batch.Flows[1].Up != 0 || len(reg.retire) != 1 {
		t.Fatal("wrong snapshot", batch)
	}
	for _, bad := range []string{"1.2.3.400", "x", "fe80::1%en0"} {
		batch.Flows[0].Source = bad
		if batch.Validate(time.Now()) == nil {
			t.Fatal("bad IP", bad)
		}
	}
}
